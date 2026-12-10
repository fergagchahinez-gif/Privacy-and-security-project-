#!/usr/bin/env python3
"""
Exercise 06 - Secure Medical Document Exchange (educational simulation)

Sender:    Dr. Alice  -> signs with RSA-PSS/SHA-256 (her private key)
Recipient: Dr. Bob    -> receives AES-256-GCM ciphertext + AES key wrapped
                         with RSA-OAEP/SHA-256/MGF1-SHA-256 (his public key)

Only synthetic data is used. Requires:  pip install cryptography
"""

import base64
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "keys"
ALICE_DIR = KEYS_DIR / "alice"          # Alice's private area
BOB_DIR = KEYS_DIR / "bob"              # Bob's private area
DOCUMENT_FILE = BASE_DIR / "medical_report.txt"
PACKAGE_FILE = BASE_DIR / "medical_package.json"
RECOVERED_FILE = BASE_DIR / "recovered_report.txt"

RSA_KEY_SIZE = 3072                      # >= 3072 bits recommended today
AES_KEY_BITS = 256
NONCE_SIZE = 12                          # 96-bit nonce for GCM

# In a real system the passphrases would come from a vault/HSM or the user,
# never from source code. Environment variables are used here for the demo.
ALICE_PASSPHRASE = os.environ.get("ALICE_PASSPHRASE", "alice-demo-passphrase").encode()
BOB_PASSPHRASE = os.environ.get("BOB_PASSPHRASE", "bob-demo-passphrase").encode()

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def fingerprint(public_key) -> str:
    """SHA-256 fingerprint of a public key (DER/SubjectPublicKeyInfo)."""
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def write_private_key(path: Path, key, passphrase: bytes) -> None:
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    path.write_bytes(pem)
    try:
        os.chmod(path, 0o600)            # owner read/write only (POSIX)
    except OSError:
        pass


def write_public_key(path: Path, key) -> None:
    pem = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem)


def load_private_key(path: Path, passphrase: bytes):
    return serialization.load_pem_private_key(path.read_bytes(), password=passphrase)


def load_public_key(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def build_aad(header: dict) -> bytes:
    """Canonical encoding of the package header, authenticated by AES-GCM."""
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


# ---------------------------------------------------------------------------
# Step 1 - Key generation and public-key distribution
# ---------------------------------------------------------------------------
def generate_keys() -> dict:
    ALICE_DIR.mkdir(parents=True, exist_ok=True)
    BOB_DIR.mkdir(parents=True, exist_ok=True)

    alice_priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    bob_priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)

    # Private keys stay in their owner's directory, encrypted with a passphrase.
    write_private_key(ALICE_DIR / "alice_private.pem", alice_priv, ALICE_PASSPHRASE)
    write_private_key(BOB_DIR / "bob_private.pem", bob_priv, BOB_PASSPHRASE)

    # Public keys are "distributed": each party receives the OTHER party's public key.
    write_public_key(ALICE_DIR / "alice_public.pem", alice_priv.public_key())
    write_public_key(BOB_DIR / "bob_public.pem", bob_priv.public_key())
    write_public_key(ALICE_DIR / "bob_public_received.pem", bob_priv.public_key())
    write_public_key(BOB_DIR / "alice_public_trusted.pem", alice_priv.public_key())

    # Bob records Alice's fingerprint, as if verified out of band
    # (phone call, in person, or via the hospital PKI / certificate).
    alice_fp = fingerprint(alice_priv.public_key())
    (BOB_DIR / "alice_fingerprint.txt").write_text(alice_fp + "\n")

    print(f"[1] Key pairs generated successfully (RSA-{RSA_KEY_SIZE}).")
    print(f"    Private keys encrypted at rest; public keys exchanged.")
    print(f"    Alice's public key fingerprint (SHA-256): {alice_fp[:32]}...")
    return {"alice_fp": alice_fp}


# ---------------------------------------------------------------------------
# Steps 2-6 - Sender side (Dr. Alice)
# ---------------------------------------------------------------------------
def alice_send(document_path: Path, package_path: Path) -> None:
    print("\n--- Sender side: Dr. Alice ---")

    # [2] Document preparation
    document = document_path.read_bytes()
    print(f"[2] Original medical document loaded: {document_path.name} ({len(document)} bytes).")

    # [3] Digital signature over the ORIGINAL plaintext (RSA-PSS + SHA-256)
    alice_priv = load_private_key(ALICE_DIR / "alice_private.pem", ALICE_PASSPHRASE)
    signature = alice_priv.sign(document, PSS, hashes.SHA256())
    print("[3] Digital signature created by Dr. Alice (RSA-PSS, SHA-256).")

    # [4] Hybrid encryption: fresh AES-256 key + fresh 96-bit nonce
    aes_key = AESGCM.generate_key(bit_length=AES_KEY_BITS)
    nonce = os.urandom(NONCE_SIZE)

    header = {
        "version": 1,
        "sender": "Dr. Alice",
        "recipient": "Dr. Bob",
        "filename": document_path.name,
        "enc_alg": "AES-256-GCM",
        "key_wrap_alg": "RSA-OAEP-SHA256-MGF1-SHA256",
        "sig_alg": "RSA-PSS-SHA256",
    }
    aad = build_aad(header)              # header is authenticated, not encrypted
    ciphertext = AESGCM(aes_key).encrypt(nonce, document, aad)  # ct || 16-byte tag
    print("[4] Document encrypted with AES-256-GCM (fresh key, fresh 96-bit nonce).")

    # [5] Wrap the AES key with Bob's public key (RSA-OAEP, SHA-256, MGF1-SHA-256)
    bob_pub = load_public_key(ALICE_DIR / "bob_public_received.pem")
    wrapped_key = bob_pub.encrypt(aes_key, OAEP)
    del aes_key                          # the clear AES key is never stored
    print("[5] AES key encrypted with Dr. Bob's RSA public key (RSA-OAEP).")

    # [6] Package creation
    package = {
        "header": header,
        "nonce": b64e(nonce),
        "wrapped_key": b64e(wrapped_key),
        "ciphertext": b64e(ciphertext),
        "signature": b64e(signature),
    }
    package_path.write_text(json.dumps(package, indent=2))
    print(f"[6] Secure package saved: {package_path.name}")


# ---------------------------------------------------------------------------
# Steps 6-7 - Recipient side (Dr. Bob)
# ---------------------------------------------------------------------------
def bob_receive(package_path: Path, alice_pub_path: Path = None, out_path: Path = None,
                tamper_plaintext: bool = False) -> bool:
    """Return True only if decryption AND signature verification succeed."""
    print("\n--- Recipient side: Dr. Bob ---")
    alice_pub_path = alice_pub_path or (BOB_DIR / "alice_public_trusted.pem")

    try:
        package = json.loads(package_path.read_text())
        header = package["header"]
        nonce = b64d(package["nonce"])
        wrapped_key = b64d(package["wrapped_key"])
        ciphertext = b64d(package["ciphertext"])
        signature = b64d(package["signature"])
    except (ValueError, KeyError) as exc:
        print(f"[X] Malformed package: {exc}")
        return False

    if len(nonce) != NONCE_SIZE:
        print("[X] Invalid nonce length. Package rejected.")
        return False

    # Unwrap AES key with Bob's PRIVATE key
    bob_priv = load_private_key(BOB_DIR / "bob_private.pem", BOB_PASSPHRASE)
    try:
        aes_key = bob_priv.decrypt(wrapped_key, OAEP)
    except ValueError:
        print("[X] AES key unwrapping FAILED (wrong recipient or corrupted key).")
        return False
    print("AES key recovered successfully.")

    # Authenticated decryption (verifies the GCM tag over ciphertext + header)
    try:
        document = AESGCM(aes_key).decrypt(nonce, ciphertext, build_aad(header))
    except InvalidTag:
        print("[X] Document decryption FAILED: authentication tag invalid.")
        print("    The ciphertext, nonce or header was modified. Nothing is released.")
        return False
    print("Document decrypted successfully (GCM tag valid).")

    if tamper_plaintext:                 # simulate an alteration after decryption
        document = document.replace(b"20 mg", b"80 mg")
        print("    [simulation] recovered document altered: '20 mg' -> '80 mg'")

    # Check that the key we trust for Alice is the one verified out of band
    alice_pub = load_public_key(alice_pub_path)
    expected_fp = (BOB_DIR / "alice_fingerprint.txt").read_text().strip()
    if fingerprint(alice_pub) != expected_fp:
        print("[X] Alice's public key does NOT match the trusted fingerprint.")
        print("    Possible key substitution attack. Package rejected.")
        return False

    # Signature verification with Alice's PUBLIC key
    try:
        alice_pub.verify(signature, document, PSS, hashes.SHA256())
    except InvalidSignature:
        print("Signature verification: INVALID")
        print("The document must NOT be trusted (altered or not signed by Dr. Alice).")
        return False

    print("Signature verification: VALID")
    print("The document is authentic and has not been modified.")
    if out_path:
        out_path.write_bytes(document)
        print(f"Recovered document written to: {out_path.name}")
    return True


# ---------------------------------------------------------------------------
# Step 8 - Tampering tests
# ---------------------------------------------------------------------------
def tampering_tests() -> None:
    print("\n" + "=" * 64)
    print("[8] TAMPERING TESTS")
    print("=" * 64)
    package = json.loads(PACKAGE_FILE.read_text())

    # Test A: flip one byte of the encrypted payload
    print("\nTest A - one byte of the ciphertext is modified")
    ct = bytearray(b64d(package["ciphertext"]))
    ct[10] ^= 0x01
    tampered = dict(package, ciphertext=b64e(bytes(ct)))
    path_a = BASE_DIR / "tampered_ciphertext.json"
    path_a.write_text(json.dumps(tampered, indent=2))
    result_a = bob_receive(path_a)

    # Test B: header changed (e.g. attacker edits the sender field)
    print("\nTest B - package header (AAD) is modified")
    tampered = json.loads(json.dumps(package))
    tampered["header"]["sender"] = "Mallory"
    path_b = BASE_DIR / "tampered_header.json"
    path_b.write_text(json.dumps(tampered, indent=2))
    result_b = bob_receive(path_b)

    # Test C: recovered document altered after decryption
    print("\nTest C - the recovered document is modified after decryption")
    result_c = bob_receive(PACKAGE_FILE, tamper_plaintext=True)

    # Test D: attacker re-signs with their own key and substitutes Alice's public key
    print("\nTest D - attacker substitutes Alice's public key")
    mallory = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake_pub = BASE_DIR / "mallory_public.pem"
    write_public_key(fake_pub, mallory.public_key())
    result_d = bob_receive(PACKAGE_FILE, alice_pub_path=fake_pub)

    for p in (path_a, path_b, fake_pub):
        p.unlink(missing_ok=True)

    print("\nSummary of tampering tests (expected: all rejected)")
    for name, ok in [("A ciphertext byte flip", result_a),
                     ("B header modification", result_b),
                     ("C altered plaintext", result_c),
                     ("D key substitution", result_d)]:
        print(f"  {name:<25} -> {'ACCEPTED (problem!)' if ok else 'REJECTED (correct)'}")


# ---------------------------------------------------------------------------
def main() -> int:
    if not DOCUMENT_FILE.exists():
        print(f"Missing test document: {DOCUMENT_FILE}")
        return 1
    print("=" * 64)
    print(" Secure Medical Document Exchange - educational simulation")
    print("=" * 64)
    generate_keys()
    alice_send(DOCUMENT_FILE, PACKAGE_FILE)
    ok = bob_receive(PACKAGE_FILE, out_path=RECOVERED_FILE)
    if ok and RECOVERED_FILE.read_bytes() == DOCUMENT_FILE.read_bytes():
        print("Check: recovered document is byte-identical to the original.")
    tampering_tests()
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())

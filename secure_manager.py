#!/usr/bin/env python3
"""
Secure Password and File Integrity Manager  (Exercise 05)
=========================================================
Menu-driven demo of:
  * password protection with a salted, slow key-derivation function
    (PBKDF2-HMAC-SHA256),
  * file integrity checking with SHA-256,
  * the avalanche effect.

Only the Python standard library is used.
Use TEST passwords and TEST files only - never real credentials.
"""
import hashlib
import hmac
import getpass
import json
import os
import secrets

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
PASSWORD_DB = "passwords.json"      # stores: salt, hash, iterations (NO password)
MANIFEST = "manifest.json"          # stores: reference SHA-256 digest per file
ITERATIONS = 600_000                # teaching parameter (>= 600,000 required)
SALT_BYTES = 16                     # 128-bit random salt
CHUNK_SIZE = 64 * 1024              # read files 64 KiB at a time


# ----------------------------------------------------------------------------
# JSON helpers
# ----------------------------------------------------------------------------
def load_json(path: str) -> dict:
    """Load a JSON file; return {} if it does not exist or is unreadable."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        print(f"[!] Could not read {path}; it is empty or corrupted.")
        return {}


def save_json(path: str, data: dict) -> None:
    """Write JSON atomically (temp file + replace) to avoid corrupted files."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


# ----------------------------------------------------------------------------
# Password functions
# ----------------------------------------------------------------------------
def derive_hash(password: str, salt: bytes, iterations: int) -> bytes:
    """PBKDF2-HMAC-SHA256: slow, salted derivation of a 32-byte hash."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               salt, iterations)


def register_password() -> None:
    """Option 1: derive and store salt + hash + iterations (never the password)."""
    username = input("Test username: ").strip()
    if not username:
        print("[!] Username cannot be empty.")
        return

    password = getpass.getpass("Test password: ")
    if not password:
        print("[!] Password cannot be empty.")
        return
    if getpass.getpass("Confirm password: ") != password:
        print("[!] Passwords do not match.")
        return

    salt = secrets.token_bytes(SALT_BYTES)          # unique random salt
    digest = derive_hash(password, salt, ITERATIONS)

    records = load_json(PASSWORD_DB)
    records[username] = {                           # only these 3 values are saved
        "salt": salt.hex(),
        "hash": digest.hex(),
        "iterations": ITERATIONS,
    }
    save_json(PASSWORD_DB, records)
    try:
        os.chmod(PASSWORD_DB, 0o600)                # owner-only access (POSIX)
    except OSError:
        pass
    print(f"[+] Record for '{username}' saved ({ITERATIONS:,} iterations).")


def verify_password() -> None:
    """Option 2: recompute the hash with the stored salt and compare securely."""
    records = load_json(PASSWORD_DB)
    if not records:
        print("[!] No password records found. Register a password first (option 1).")
        return

    username = input("Username: ").strip()
    record = records.get(username)
    if record is None:
        print(f"[!] No record for user '{username}'.")
        return

    password = getpass.getpass("Password: ")
    salt = bytes.fromhex(record["salt"])
    stored = bytes.fromhex(record["hash"])
    candidate = derive_hash(password, salt, record["iterations"])

    # Constant-time comparison: avoids timing side channels
    if hmac.compare_digest(candidate, stored):
        print("[+] Password correct.")
    else:
        print("[-] Password incorrect.")


# ----------------------------------------------------------------------------
# File integrity functions
# ----------------------------------------------------------------------------
def sha256_file(path: str) -> str:
    """SHA-256 of a file, read in chunks (works for very large files)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def ask_existing_file() -> str | None:
    """Ask for a path and check that it is a readable file."""
    path = input("File path: ").strip().strip('"')
    if not os.path.isfile(path):
        print(f"[!] File not found: {path}")
        return None
    return path


def calculate_file_hash() -> None:
    """Option 3: compute the SHA-256 digest and save it in the manifest."""
    path = ask_existing_file()
    if path is None:
        return
    try:
        digest = sha256_file(path)
    except OSError as e:
        print(f"[!] Cannot read file: {e}")
        return

    manifest = load_json(MANIFEST)
    manifest[os.path.abspath(path)] = {
        "filename": os.path.basename(path),
        "sha256": digest,
    }
    save_json(MANIFEST, manifest)
    print(f"[+] SHA-256: {digest}")
    print(f"[+] Reference saved in {MANIFEST}.")


def verify_file_integrity() -> None:
    """Option 4: recompute the digest and compare with the saved reference."""
    path = ask_existing_file()
    if path is None:
        return

    manifest = load_json(MANIFEST)
    entry = manifest.get(os.path.abspath(path))
    if entry is None:
        print("[!] No reference digest for this file. Use option 3 first.")
        return

    current = sha256_file(path)
    print(f"Reference : {entry['sha256']}")
    print(f"Current   : {current}")
    if hmac.compare_digest(current, entry["sha256"]):
        print("[+] File UNCHANGED.")
    else:
        print("[-] File MODIFIED (or corrupted)!")


# ----------------------------------------------------------------------------
# Avalanche effect
# ----------------------------------------------------------------------------
def count_different_bits(a: bytes, b: bytes) -> int:
    """Hamming distance: number of bit positions where a and b differ."""
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def avalanche_demo() -> None:
    """Option 5: two messages differing by one character -> very different hashes."""
    m1 = input("Message 1 [default: 'Hello World']: ") or "Hello World"
    m2 = input("Message 2 [default: 'Hello Worle' (1 char different)]: ") \
        or "Hello Worle"      # differs from 'Hello World' by one character
    h1 = hashlib.sha256(m1.encode("utf-8")).digest()
    h2 = hashlib.sha256(m2.encode("utf-8")).digest()
    diff = count_different_bits(h1, h2)

    print(f"\nSHA-256('{m1}') = {h1.hex()}")
    print(f"SHA-256('{m2}') = {h2.hex()}")
    print(f"Different bits: {diff} / 256 ({diff / 256 * 100:.1f}%)  "
          "(ideal is about 128, i.e. 50%)")


# ----------------------------------------------------------------------------
# Menu
# ----------------------------------------------------------------------------
MENU = """
===== Secure Password and File Integrity Manager =====
1. Register a password
2. Verify a password
3. Calculate file hash
4. Verify file integrity
5. Demonstrate the avalanche effect
0. Exit
"""

ACTIONS = {
    "1": register_password,
    "2": verify_password,
    "3": calculate_file_hash,
    "4": verify_file_integrity,
    "5": avalanche_demo,
}


def main() -> None:
    while True:
        print(MENU)
        choice = input("Your choice: ").strip()
        if choice == "0":
            print("Goodbye.")
            break
        action = ACTIONS.get(choice)
        if action is None:
            print("[!] Invalid choice. Please enter a number from 0 to 5.")
            continue
        try:
            action()
        except KeyboardInterrupt:
            print("\n[!] Operation cancelled.")


if __name__ == "__main__":
    main()

import os
import json
import hashlib
import secrets
import string
from pathlib import Path
from datetime import datetime
from cryptography.fernet import Fernet
import base64

# ============================================
# Password Manager CLI
# Day 34 — 120 Days of Code | NIT Rourkela
# ============================================

DATA_FILE = "passwords.enc"
KEY_FILE = ".key"
MASTER_FILE = ".master"

def derive_key(master_password: str, salt: bytes) -> bytes:
    key = hashlib.pbkdf2_hmac(
        'sha256',
        master_password.encode(),
        salt,
        100000
    )
    return base64.urlsafe_b64encode(key)

def setup_master():
    print("\n  First time setup — create your master password")
    print("  ⚠️  Remember this password — it cannot be recovered!\n")
    while True:
        pwd = input("  Create master password: ").strip()
        confirm = input("  Confirm master password: ").strip()
        if pwd != confirm:
            print("  ❌ Passwords don't match! Try again.\n")
            continue
        if len(pwd) < 6:
            print("  ❌ Password must be at least 6 characters!\n")
            continue
        break

    salt = os.urandom(16)
    key = derive_key(pwd, salt)
    master_hash = hashlib.sha256(pwd.encode()).hexdigest()

    with open(MASTER_FILE, 'wb') as f:
        f.write(salt + master_hash.encode())

    with open(KEY_FILE, 'wb') as f:
        f.write(key)

    print("\n  ✅ Master password set successfully!")
    return Fernet(key)

def verify_master():
    if not Path(MASTER_FILE).exists():
        return setup_master()

    with open(MASTER_FILE, 'rb') as f:
        data = f.read()

    salt = data[:16]
    stored_hash = data[16:].decode()

    attempts = 3
    while attempts > 0:
        pwd = input("\n  Enter master password: ").strip()
        entered_hash = hashlib.sha256(pwd.encode()).hexdigest()

        if entered_hash == stored_hash:
            key = derive_key(pwd, salt)
            print("  ✅ Access granted!\n")
            return Fernet(key)
        else:
            attempts -= 1
            print(f"  ❌ Wrong password! {attempts} attempts remaining.")

    print("\n  🔒 Too many failed attempts. Exiting.")
    exit()

def load_passwords(fernet):
    if not Path(DATA_FILE).exists():
        return []
    try:
        with open(DATA_FILE, 'rb') as f:
            encrypted = f.read()
        decrypted = fernet.decrypt(encrypted)
        return json.loads(decrypted.decode())
    except Exception:
        return []

def save_passwords(fernet, passwords):
    data = json.dumps(passwords, indent=2).encode()
    encrypted = fernet.encrypt(data)
    with open(DATA_FILE, 'wb') as f:
        f.write(encrypted)

def generate_password(length=16, use_symbols=True):
    chars = string.ascii_letters + string.digits
    if use_symbols:
        chars += "!@#$%^&*()_+-=[]{}|"
    return ''.join(secrets.choice(chars) for _ in range(length))

def add_password(fernet, passwords):
    print("\n  ── Add New Password ──")
    site = input("  Website/App: ").strip()
    username = input("  Username/Email: ").strip()

    gen = input("  Generate password? (yes/no): ").strip().lower()
    if gen == 'yes':
        length = int(input("  Length (default 16): ").strip() or 16)
        symbols = input("  Include symbols? (yes/no): ").strip().lower() == 'yes'
        password = generate_password(length, symbols)
        print(f"  Generated: {password}")
    else:
        password = input("  Password: ").strip()

    notes = input("  Notes (optional): ").strip()

    entry = {
        'id': len(passwords) + 1,
        'site': site,
        'username': username,
        'password': password,
        'notes': notes,
        'created': datetime.now().strftime('%Y-%m-%d %H:%M')
    }

    passwords.append(entry)
    save_passwords(fernet, passwords)
    print(f"\n  ✅ Password for {site} saved!")

def view_passwords(passwords, show_pwd=False):
    if not passwords:
        print("\n  No passwords saved yet!")
        return

    print(f"\n  ── All Passwords ({len(passwords)}) ──")
    for p in passwords:
        pwd_display = p['password'] if show_pwd else '••••••••'
        print(f"\n  [{p['id']}] {p['site']}")
        print(f"      Username : {p['username']}")
        print(f"      Password : {pwd_display}")
        if p['notes']:
            print(f"      Notes    : {p['notes']}")
        print(f"      Added    : {p['created']}")

def search_password(passwords):
    query = input("\n  Search (site/username): ").strip().lower()
    results = [p for p in passwords if
               query in p['site'].lower() or
               query in p['username'].lower()]

    if not results:
        print(f"  No results for '{query}'")
        return

    print(f"\n  Found {len(results)} result(s):")
    for p in results:
        print(f"\n  [{p['id']}] {p['site']}")
        print(f"      Username : {p['username']}")
        print(f"      Password : {p['password']}")
        if p['notes']:
            print(f"      Notes    : {p['notes']}")

def delete_password(fernet, passwords):
    view_passwords(passwords)
    if not passwords:
        return

    try:
        pid = int(input("\n  Enter ID to delete: ").strip())
        entry = next((p for p in passwords if p['id'] == pid), None)
        if not entry:
            print("  ❌ ID not found!")
            return

        confirm = input(f"  Delete {entry['site']}? (yes/no): ").strip().lower()
        if confirm == 'yes':
            passwords.remove(entry)
            save_passwords(fernet, passwords)
            print(f"  ✅ Deleted {entry['site']}")
    except ValueError:
        print("  ❌ Invalid ID!")

def password_generator():
    print("\n  ── Password Generator ──")
    length = int(input("  Length (default 16): ").strip() or 16)
    symbols = input("  Include symbols? (yes/no): ").strip().lower() == 'yes'
    count = int(input("  How many to generate? (default 5): ").strip() or 5)

    print(f"\n  Generated {count} passwords:")
    for i in range(count):
        pwd = generate_password(length, symbols)
        strength = "Strong 💪" if length >= 12 and symbols else "Medium 👍"
        print(f"  {i+1}. {pwd}  [{strength}]")

def check_password_strength(passwords):
    if not passwords:
        print("\n  No passwords to check!")
        return

    print("\n  ── Password Strength Report ──")
    weak = []
    for p in passwords:
        pwd = p['password']
        score = 0
        if len(pwd) >= 8: score += 1
        if len(pwd) >= 12: score += 1
        if any(c.isupper() for c in pwd): score += 1
        if any(c.islower() for c in pwd): score += 1
        if any(c.isdigit() for c in pwd): score += 1
        if any(c in "!@#$%^&*()" for c in pwd): score += 1

        if score <= 2:
            label = "Weak ❌"
            weak.append(p['site'])
        elif score <= 4:
            label = "Medium ⚠️"
        else:
            label = "Strong ✅"

        print(f"  {p['site']:<25} {label}")

    if weak:
        print(f"\n  ⚠️  Weak passwords found for: {', '.join(weak)}")
        print("  Consider updating them!")

def main():
    print("=" * 55)
    print("  🔐 Password Manager — Day 34 of 120")
    print("=" * 55)

    fernet = verify_master()
    passwords = load_passwords(fernet)

    while True:
        print("\n  ── Menu ──")
        print("  1. Add password")
        print("  2. View all passwords")
        print("  3. View with passwords visible")
        print("  4. Search passwords")
        print("  5. Delete password")
        print("  6. Generate password")
        print("  7. Check password strength")
        print("  8. Exit")

        choice = input("\n  Choose (1-8): ").strip()

        if choice == '1': add_password(fernet, passwords)
        elif choice == '2': view_passwords(passwords, show_pwd=False)
        elif choice == '3': view_passwords(passwords, show_pwd=True)
        elif choice == '4': search_password(passwords)
        elif choice == '5': delete_password(fernet, passwords)
        elif choice == '6': password_generator()
        elif choice == '7': check_password_strength(passwords)
        elif choice == '8':
            print("\n  🔒 Locked. Goodbye!")
            break
        else:
            print("  ❌ Invalid choice!")

main()
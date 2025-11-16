#!/usr/bin/env python3
"""Quick test of the salt fix"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from app.config.db_config import DatabaseManager
from app.common.utils import b64e, b64d, sha256_hex
import os

# Initialize database
db = DatabaseManager()
if not db.connect():
    print("[-] Failed to connect to database")
    sys.exit(1)

# Clean up test user first
try:
    cursor = db.connection.cursor()
    cursor.execute("DELETE FROM users WHERE email = 'test@test.com'")
    db.connection.commit()
    cursor.close()
    print("[*] Cleaned up existing test user")
except Exception as e:
    print(f"[*] Could not clean up: {e}")

# Test registration
password = "testpass123"
email = "test@test.com"
username = "testuser"

# Step 1: Request salt (server generates new salt for new user)
existing_salt = db.get_salt(email)
if existing_salt is None:
    salt = os.urandom(16)
    print(f"[+] Generated new salt for registration")
else:
    salt = existing_salt
    print(f"[+] Retrieved existing salt for user")

# Step 2: Compute password hash with salt
pwd_hash = sha256_hex(salt + password.encode())
print(f"[+] Computed password hash: {pwd_hash[:16]}...")

# Step 3: Register user
if db.register_user(email, username, salt, pwd_hash):
    print(f"[+] User registered successfully")
else:
    print(f"[-] User already exists")

# Step 4: Test login with same password
# Retrieve salt for user
stored_salt = db.get_salt(email)
if stored_salt is None:
    print(f"[-] User not found during login!")
    sys.exit(1)

print(f"[+] Retrieved salt for login")

# Compute hash with retrieved salt
login_hash = sha256_hex(stored_salt + password.encode())
print(f"[+] Computed login hash: {login_hash[:16]}...")

# Verify credentials
valid, username_ret = db.verify_credentials(email, login_hash)
if valid:
    print(f"[+] Login successful as {username_ret}!")
    print(f"\n[SUCCESS] Salt fix is working correctly!")
else:
    print(f"[-] Login failed: Invalid credentials")
    print(f"    Registration hash: {pwd_hash}")
    print(f"    Login hash:        {login_hash}")
    print(f"    Match: {pwd_hash == login_hash}")

db.disconnect()

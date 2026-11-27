#!/usr/bin/env python3
"""
SentinelIQ Secret Encryption Utility
Encrypts sensitive keys and connection strings at rest using Fernet (AES-128-CBC + HMAC-SHA256).
"""
import sys
import argparse
from app.core.crypto import SecretCipher


def main():
    parser = argparse.ArgumentParser(description="Encrypt sensitive secrets for SentinelIQ")
    parser.add_argument("--gen-key", action="store_true", help="Generate a new random master encryption key")
    parser.add_argument("--key", type=str, help="Master encryption key (or set SENTINEL_MASTER_KEY env var)")
    parser.add_argument("--encrypt", type=str, help="Plaintext secret string to encrypt")
    parser.add_argument("--decrypt", type=str, help="Encrypted token to decrypt")

    args = parser.parse_args()

    if args.gen_key:
        new_key = SecretCipher.generate_master_key()
        print(f"Generated Master Key:\n{new_key}")
        print("\nSave this key securely as SENTINEL_MASTER_KEY in your deployment environment.")
        return

    cipher = SecretCipher(master_key=args.key)

    if args.encrypt:
        token = cipher.encrypt(args.encrypt)
        print(f"Encrypted Secret:\n{token}")
        return

    if args.decrypt:
        plaintext = cipher.decrypt(args.decrypt)
        print(f"Decrypted Secret:\n{plaintext}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()

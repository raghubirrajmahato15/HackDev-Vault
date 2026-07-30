#!/usr/bin/env python3
"""
HackDev-Vault
=============

Encrypted local CLI password manager using AES-256-GCM and PBKDF2 key
derivation. Supports multiple named vault profiles, TOTP (2FA) code
generation, password-strength warnings on add, clipboard copy with
auto-clear, and encrypted export/import.

Thin CLI entrypoint - the actual implementation lives in the
hackdev_vault/ package (crypto.py, vault.py, totp.py, strength.py,
clipboard.py, cli.py).
"""
import sys

from hackdev_vault.cli import main

if __name__ == "__main__":
    sys.exit(main())

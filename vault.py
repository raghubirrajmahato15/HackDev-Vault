#!/usr/bin/env python3
"""HackDev-Vault: an encrypted local CLI password manager.

Uses AES-256-GCM for authenticated encryption of the entries blob and
PBKDF2-HMAC-SHA256 for deriving the encryption key from the user's master
password. The vault is stored as a single JSON file on disk containing only
the random salt and the AEAD nonce+ciphertext -- never the derived key or
plaintext master password.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import logging
import os
import secrets
import string
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

LOGGER = logging.getLogger("hackdev_vault")

DEFAULT_VAULT_PATH = Path.home() / ".hackdev" / "vault.enc"
PBKDF2_ITERATIONS = 480_000
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # AES-256


class VaultError(Exception):
    """Base exception for vault-related failures."""


class VaultExistsError(VaultError):
    """Raised when attempting to init a vault that already exists."""


class VaultNotFoundError(VaultError):
    """Raised when attempting to open a vault file that does not exist."""


class VaultDecryptionError(VaultError):
    """Raised when the master password is wrong or the vault is corrupted."""


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the master password and salt via PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(master_password.encode("utf-8"))


def _encrypt_entries(entries: dict[str, Any], master_password: str) -> dict[str, str]:
    """Encrypt the entries dict as one JSON blob and return the on-disk record fields."""
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(NONCE_SIZE)
    plaintext = json.dumps(entries).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return {
        "salt": _b64encode(salt),
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
    }


def _decrypt_entries(record: dict[str, str], master_password: str) -> dict[str, Any]:
    """Decrypt the on-disk record back into the entries dict.

    Raises VaultDecryptionError if the master password is wrong or the data
    has been corrupted/tampered with.
    """
    try:
        salt = _b64decode(record["salt"])
        nonce = _b64decode(record["nonce"])
        ciphertext = _b64decode(record["ciphertext"])
    except (KeyError, ValueError) as exc:
        raise VaultDecryptionError("Vault file is malformed or corrupted.") from exc

    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise VaultDecryptionError(
            "Incorrect master password or corrupted vault"
        ) from exc

    try:
        return json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VaultDecryptionError("Vault contents are corrupted.") from exc


def load_vault_file(vault_path: Path) -> dict[str, str]:
    """Read the raw JSON record from disk."""
    if not vault_path.exists():
        raise VaultNotFoundError(
            f"Vault not found at {vault_path}. Run 'init' to create one."
        )
    try:
        with vault_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        raise VaultError(f"Failed to read vault file: {exc}") from exc


def save_vault_file(vault_path: Path, record: dict[str, str]) -> None:
    """Write the raw JSON record to disk, creating parent directories as needed."""
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = vault_path.with_suffix(vault_path.suffix + ".tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(record, fh)
        os.replace(tmp_path, vault_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def unlock_vault(vault_path: Path, master_password: str) -> dict[str, Any]:
    """Load and decrypt the vault, returning the entries dict."""
    record = load_vault_file(vault_path)
    return _decrypt_entries(record, master_password)


def save_vault_entries(
    vault_path: Path, entries: dict[str, Any], master_password: str
) -> None:
    """Encrypt the entries dict and persist it to disk."""
    record = _encrypt_entries(entries, master_password)
    save_vault_file(vault_path, record)


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    if length < 4:
        raise ValueError("Password length must be at least 4 characters.")
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _prompt_new_master_password() -> str:
    while True:
        pw1 = getpass.getpass("New master password: ")
        pw2 = getpass.getpass("Confirm master password: ")
        if not pw1:
            print("Master password cannot be empty. Try again.", file=sys.stderr)
            continue
        if pw1 != pw2:
            print("Passwords do not match. Try again.", file=sys.stderr)
            continue
        return pw1


def cmd_init(args: argparse.Namespace) -> int:
    vault_path: Path = args.vault_path
    if vault_path.exists() and not args.force:
        LOGGER.error(
            "Vault already exists at %s. Use --force to overwrite.", vault_path
        )
        return 1
    master_password = _prompt_new_master_password()
    save_vault_entries(vault_path, {}, master_password)
    LOGGER.info("Initialized new vault at %s", vault_path)
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    vault_path: Path = args.vault_path
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except VaultNotFoundError as exc:
        LOGGER.error(str(exc))
        return 1
    except VaultDecryptionError as exc:
        LOGGER.error(str(exc))
        return 1
    except VaultError as exc:
        LOGGER.error(str(exc))
        return 1

    if args.generate:
        secret_value = generate_password(length=args.length, use_symbols=not args.no_symbols)
        LOGGER.info("Generated a new password for entry '%s'", args.name)
    else:
        secret_value = getpass.getpass(f"Secret value for '{args.name}': ")
        if not secret_value:
            LOGGER.error("Secret value cannot be empty.")
            return 1

    entries[args.name] = {
        "username": args.username,
        "password": secret_value,
        "notes": args.notes,
        "created": datetime.now(timezone.utc).isoformat(),
    }

    try:
        save_vault_entries(vault_path, entries, master_password)
    except VaultError as exc:
        LOGGER.error("Failed to save vault: %s", exc)
        return 1

    LOGGER.info("Entry '%s' saved.", args.name)
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault_path: Path = args.vault_path
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    entry = entries.get(args.name)
    if entry is None:
        LOGGER.error("No entry found named '%s'.", args.name)
        return 1

    # Intentional direct print of the secret -- this is the tool's purpose.
    # Never routed through logging.
    print(f"Name:     {args.name}")
    print(f"Username: {entry.get('username') or ''}")
    print(f"Password: {entry.get('password') or ''}")
    print(f"Notes:    {entry.get('notes') or ''}")
    print(f"Created:  {entry.get('created') or ''}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault_path: Path = args.vault_path
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    if not entries:
        print("(vault is empty)")
        return 0

    print(f"{'NAME':<30} {'CREATED':<30}")
    for name, entry in sorted(entries.items()):
        created = entry.get("created", "")
        print(f"{name:<30} {created:<30}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    vault_path: Path = args.vault_path
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    if args.name not in entries:
        LOGGER.error("No entry found named '%s'.", args.name)
        return 1

    del entries[args.name]

    try:
        save_vault_entries(vault_path, entries, master_password)
    except VaultError as exc:
        LOGGER.error("Failed to save vault: %s", exc)
        return 1

    LOGGER.info("Entry '%s' deleted.", args.name)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    try:
        password = generate_password(length=args.length, use_symbols=not args.no_symbols)
    except ValueError as exc:
        LOGGER.error(str(exc))
        return 1
    print(password)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hackdev-vault",
        description=(
            "HackDev-Vault: encrypted local CLI password manager using "
            "AES-256-GCM and PBKDF2 key derivation."
        ),
    )
    parser.add_argument(
        "--vault-path",
        type=Path,
        default=DEFAULT_VAULT_PATH,
        help=f"Path to the vault file (default: {DEFAULT_VAULT_PATH})",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose (debug) logging.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser("init", help="Create a new vault.")
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite an existing vault."
    )
    p_init.set_defaults(func=cmd_init)

    p_add = subparsers.add_parser("add", help="Add a new entry to the vault.")
    p_add.add_argument("name", help="Name/identifier for the entry.")
    p_add.add_argument("--username", default=None, help="Optional username.")
    p_add.add_argument("--notes", default=None, help="Optional notes.")
    p_add.add_argument(
        "--generate",
        action="store_true",
        help="Auto-generate the secret value instead of prompting for it.",
    )
    p_add.add_argument(
        "--length",
        type=int,
        default=20,
        help="Length of the auto-generated password (default: 20).",
    )
    p_add.add_argument(
        "--no-symbols",
        action="store_true",
        help="Exclude symbols from the auto-generated password.",
    )
    p_add.set_defaults(func=cmd_add)

    p_get = subparsers.add_parser("get", help="Retrieve an entry from the vault.")
    p_get.add_argument("name", help="Name/identifier of the entry to retrieve.")
    p_get.set_defaults(func=cmd_get)

    p_list = subparsers.add_parser("list", help="List entry names and creation dates.")
    p_list.set_defaults(func=cmd_list)

    p_delete = subparsers.add_parser("delete", help="Delete an entry from the vault.")
    p_delete.add_argument("name", help="Name/identifier of the entry to delete.")
    p_delete.set_defaults(func=cmd_delete)

    p_generate = subparsers.add_parser(
        "generate", help="Generate a secure random password (standalone, no vault access)."
    )
    p_generate.add_argument(
        "--length", type=int, default=20, help="Password length (default: 20)."
    )
    p_generate.add_argument(
        "--no-symbols", action="store_true", help="Exclude symbols from the generated password."
    )
    p_generate.set_defaults(func=cmd_generate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130
    except VaultError as exc:
        LOGGER.error(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())

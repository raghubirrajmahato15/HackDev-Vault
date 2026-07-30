"""Command-line interface for HackDev-Vault."""

from __future__ import annotations

import argparse
import getpass
import logging
import secrets
import string
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .clipboard import ClipboardError, copy_to_clipboard, schedule_clipboard_clear
from .strength import is_weak
from .totp import generate_totp
from .vault import (
    ImportConflictError,
    VaultDecryptionError,
    VaultError,
    VaultExistsError,
    VaultNotFoundError,
    DEFAULT_VAULT_DIR,
    export_vault,
    import_vault,
    init_vault,
    make_entry,
    save_vault_entries,
    unlock_vault,
    vault_path_for_profile,
)

LOGGER = logging.getLogger("hackdev_vault")


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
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


def _resolve_vault_path(args: argparse.Namespace) -> Path:
    if args.vault_path:
        return Path(args.vault_path)
    return vault_path_for_profile(args.profile)


def cmd_init(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
    master_password = _prompt_new_master_password()
    try:
        init_vault(vault_path, master_password, force=args.force)
    except VaultExistsError as exc:
        LOGGER.error(str(exc))
        return 1
    LOGGER.info("Initialized new vault (profile '%s') at %s", args.profile, vault_path)
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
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

    weak, reason = is_weak(secret_value)
    if weak:
        LOGGER.warning("Password for '%s' looks weak (%s). Storing it anyway.", args.name, reason)

    entries[args.name] = make_entry(
        username=args.username, password=secret_value, notes=args.notes, totp_secret=args.totp_secret
    )

    try:
        save_vault_entries(vault_path, entries, master_password)
    except VaultError as exc:
        LOGGER.error("Failed to save vault: %s", exc)
        return 1

    LOGGER.info("Entry '%s' saved.", args.name)
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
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

    password = entry.get("password") or ""

    if args.copy:
        try:
            copy_to_clipboard(password)
            LOGGER.info("Password copied to clipboard.")
            if args.clear_after > 0:
                schedule_clipboard_clear(password, args.clear_after)
                LOGGER.info("Clipboard will be cleared in %d second(s).", args.clear_after)
        except ClipboardError as exc:
            LOGGER.error(str(exc))
        return 0

    # Intentional direct print of the secret -- this is the tool's purpose.
    print(f"Name:     {args.name}")
    print(f"Username: {entry.get('username') or ''}")
    print(f"Password: {password}")
    print(f"Notes:    {entry.get('notes') or ''}")
    print(f"Created:  {entry.get('created') or ''}")
    if entry.get("totp_secret"):
        print("TOTP:     (secret stored - run 'totp {}' for the current code)".format(args.name))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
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
        print(f"{name:<30} {entry.get('created', ''):<30}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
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


def cmd_totp(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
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
    secret = entry.get("totp_secret")
    if not secret:
        LOGGER.error("Entry '%s' has no TOTP secret stored.", args.name)
        return 1

    try:
        code, remaining = generate_totp(secret)
    except Exception as exc:  # noqa: BLE001 - malformed base32 secret, report clearly
        LOGGER.error("Could not generate a TOTP code: %s", exc)
        return 1

    print(f"{code}  ({remaining}s remaining)")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    try:
        password = generate_password(length=args.length, use_symbols=not args.no_symbols)
    except ValueError as exc:
        LOGGER.error(str(exc))
        return 1
    weak, reason = is_weak(password)
    if weak:
        LOGGER.warning("Generated password looks weak (%s) - consider a longer length.", reason)
    print(password)
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
    master_password = getpass.getpass("Master password: ")
    try:
        entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    export_vault(entries, master_password, Path(args.out))
    LOGGER.info("Exported %d entries to %s", len(entries), args.out)
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    vault_path = _resolve_vault_path(args)
    master_password = getpass.getpass("Master password: ")
    try:
        existing_entries = unlock_vault(vault_path, master_password)
    except (VaultNotFoundError, VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    try:
        merged, conflicts = import_vault(Path(args.in_), master_password, existing_entries, overwrite=args.overwrite)
    except ImportConflictError as exc:
        LOGGER.error("%s. Re-run with --overwrite to replace them.", exc)
        return 1
    except (VaultDecryptionError, VaultError) as exc:
        LOGGER.error(str(exc))
        return 1

    save_vault_entries(vault_path, merged, master_password)
    if conflicts:
        LOGGER.info("Imported %d entries (%d overwritten).", len(merged) - (len(existing_entries) - len(conflicts)), len(conflicts))
    else:
        LOGGER.info("Imported into vault; %d total entries now.", len(merged))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hackdev-vault",
        description="HackDev-Vault: encrypted local CLI password manager using AES-256-GCM and PBKDF2.",
    )
    parser.add_argument("--profile", default="default", help="Named vault profile (default: 'default').")
    parser.add_argument("--vault-path", type=str, default=None, help=f"Explicit vault file path, overriding --profile (profiles live under {DEFAULT_VAULT_DIR}).")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser("init", help="Create a new vault.")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_add = subparsers.add_parser("add", help="Add a new entry.")
    p_add.add_argument("name")
    p_add.add_argument("--username", default=None)
    p_add.add_argument("--notes", default=None)
    p_add.add_argument("--totp-secret", default=None, help="Base32 TOTP secret to store alongside this entry.")
    p_add.add_argument("--generate", action="store_true")
    p_add.add_argument("--length", type=int, default=20)
    p_add.add_argument("--no-symbols", action="store_true")
    p_add.set_defaults(func=cmd_add)

    p_get = subparsers.add_parser("get", help="Retrieve an entry.")
    p_get.add_argument("name")
    p_get.add_argument("--copy", action="store_true", help="Copy the password to the clipboard instead of printing it.")
    p_get.add_argument("--clear-after", type=int, default=20, help="Seconds before the clipboard is cleared (0 to disable, default: 20).")
    p_get.set_defaults(func=cmd_get)

    p_list = subparsers.add_parser("list", help="List entry names.")
    p_list.set_defaults(func=cmd_list)

    p_delete = subparsers.add_parser("delete", help="Delete an entry.")
    p_delete.add_argument("name")
    p_delete.set_defaults(func=cmd_delete)

    p_totp = subparsers.add_parser("totp", help="Show the current TOTP code for an entry.")
    p_totp.add_argument("name")
    p_totp.set_defaults(func=cmd_totp)

    p_generate = subparsers.add_parser("generate", help="Generate a secure random password (no vault access).")
    p_generate.add_argument("--length", type=int, default=20)
    p_generate.add_argument("--no-symbols", action="store_true")
    p_generate.set_defaults(func=cmd_generate)

    p_export = subparsers.add_parser("export", help="Export the vault to an encrypted backup file.")
    p_export.add_argument("--out", required=True)
    p_export.set_defaults(func=cmd_export)

    p_import = subparsers.add_parser("import", help="Import entries from an encrypted backup file.")
    p_import.add_argument("--in", dest="in_", required=True)
    p_import.add_argument("--overwrite", action="store_true", help="Overwrite existing entries with the same name.")
    p_import.set_defaults(func=cmd_import)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s: %(message)s")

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

"""
Core vault operations: multi-profile file paths, load/save, unlock, and
encrypted export/import. Every entry may optionally carry a `totp_secret`
alongside its username/password/notes, still inside the same encrypted blob.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import DecryptionError, decrypt_blob, encrypt_blob

DEFAULT_VAULT_DIR = Path.home() / ".hackdev" / "vaults"
BACKUP_FORMAT_VERSION = 1

_SAFE_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class VaultError(Exception):
    """Base exception for vault-related failures."""


class VaultExistsError(VaultError):
    pass


class VaultNotFoundError(VaultError):
    pass


class VaultDecryptionError(VaultError):
    pass


class ImportConflictError(VaultError):
    def __init__(self, conflicting_names: list[str]) -> None:
        self.conflicting_names = conflicting_names
        super().__init__(f"{len(conflicting_names)} entry name(s) already exist: {', '.join(conflicting_names)}")


def vault_path_for_profile(profile: str, base_dir: Path | None = None) -> Path:
    """Resolve the vault file path for a named profile.

    Profile names are restricted to a safe filename character set so a
    profile name can never be used to escape `base_dir` via path traversal
    (e.g. "../../etc/passwd").
    """
    if not _SAFE_PROFILE_RE.match(profile):
        raise VaultError(
            f"Invalid profile name '{profile}': only letters, digits, '.', '_', and '-' are allowed."
        )
    base = base_dir or DEFAULT_VAULT_DIR
    return base / f"{profile}.enc"


def load_vault_file(vault_path: Path) -> dict[str, str]:
    if not vault_path.exists():
        raise VaultNotFoundError(f"Vault not found at {vault_path}. Run 'init' to create one.")
    try:
        with vault_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (ValueError, OSError) as exc:
        raise VaultError(f"Failed to read vault file: {exc}") from exc


def save_vault_file(vault_path: Path, record: dict[str, str]) -> None:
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
    record = load_vault_file(vault_path)
    try:
        return decrypt_blob(record, master_password)
    except DecryptionError as exc:
        raise VaultDecryptionError(str(exc)) from exc


def save_vault_entries(vault_path: Path, entries: dict[str, Any], master_password: str) -> None:
    record = encrypt_blob(entries, master_password)
    save_vault_file(vault_path, record)


def init_vault(vault_path: Path, master_password: str, force: bool = False) -> None:
    if vault_path.exists() and not force:
        raise VaultExistsError(f"Vault already exists at {vault_path}. Use --force to overwrite.")
    save_vault_entries(vault_path, {}, master_password)


def _entry_checksum(entries: dict[str, Any]) -> str:
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def make_entry(
    username: str | None,
    password: str,
    notes: str | None = None,
    totp_secret: str | None = None,
    tags: list[str] | None = None,
    category: str | None = None,
    favorite: bool = False,
    custom_fields: dict[str, str] | None = None,
) -> dict[str, Any]:
    entry = {
        "username": username,
        "password": password,
        "notes": notes,
        "totp_secret": totp_secret,
        "created": datetime.now(timezone.utc).isoformat(),
    }
    if tags is not None:
        entry["tags"] = list(tags)
    if category is not None:
        entry["category"] = category
    entry["favorite"] = bool(favorite)
    if custom_fields is not None:
        entry["custom_fields"] = dict(custom_fields)
    return entry


def export_vault(entries: dict[str, Any], master_password: str, out_path: Path) -> None:
    """Re-encrypt the vault's entries into a portable single-file backup,
    with a version marker so future format changes can be detected."""
    payload = {
        "version": BACKUP_FORMAT_VERSION,
        "entries": entries,
        "checksum": _entry_checksum(entries),
    }
    record = encrypt_blob(payload, master_password)
    save_vault_file(out_path, record)


def import_vault(
    in_path: Path,
    master_password: str,
    existing_entries: dict[str, Any],
    overwrite: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Decrypt a backup file and merge it into `existing_entries`.

    Returns (merged_entries, conflicting_names). If there are conflicts and
    `overwrite` is False, raises ImportConflictError instead of merging
    anything - the caller must explicitly pass --overwrite to force it.
    """
    record = load_vault_file(in_path)
    try:
        payload = decrypt_blob(record, master_password)
    except DecryptionError as exc:
        raise VaultDecryptionError(str(exc)) from exc

    if not isinstance(payload, dict) or "entries" not in payload:
        raise VaultError("Backup file is not a valid HackDev-Vault export.")

    if payload.get("checksum") is not None and payload.get("checksum") != _entry_checksum(payload["entries"]):
        raise VaultError("Backup file has been tampered with or is corrupted.")

    imported_entries = payload["entries"]
    conflicts = [name for name in imported_entries if name in existing_entries]

    if conflicts and not overwrite:
        raise ImportConflictError(conflicts)

    merged = dict(existing_entries)
    merged.update(imported_entries)
    return merged, conflicts

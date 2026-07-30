"""
Core cryptographic primitives: PBKDF2-HMAC-SHA256 key derivation and
AES-256-GCM authenticated encryption of an arbitrary JSON-serializable blob.

The derived key and plaintext master password are never written to disk or
logged - a fresh key is derived on every unlock from the stored salt.
"""

from __future__ import annotations

import base64
import json
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 480_000
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # AES-256


class CryptoError(Exception):
    """Base exception for crypto-layer failures."""


class DecryptionError(CryptoError):
    """Raised when the master password is wrong or data has been corrupted/tampered with."""


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def derive_key(master_password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, iterations=iterations)
    return kdf.derive(master_password.encode("utf-8"))


def encrypt_blob(data: Any, master_password: str) -> dict[str, str]:
    """Serialize `data` as JSON and AES-256-GCM encrypt it, returning the
    on-disk record fields (salt, nonce, ciphertext - all base64)."""
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(NONCE_SIZE)
    plaintext = json.dumps(data).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return {"salt": b64encode(salt), "nonce": b64encode(nonce), "ciphertext": b64encode(ciphertext)}


def decrypt_blob(record: dict[str, str], master_password: str) -> Any:
    """Decrypt an on-disk record back into the original JSON-deserialized data.

    Raises DecryptionError on a wrong master password or corrupted/tampered data.
    """
    try:
        salt = b64decode(record["salt"])
        nonce = b64decode(record["nonce"])
        ciphertext = b64decode(record["ciphertext"])
    except (KeyError, ValueError) as exc:
        raise DecryptionError("Vault file is malformed or corrupted.") from exc

    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise DecryptionError("Incorrect master password or corrupted vault") from exc

    try:
        return json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DecryptionError("Vault contents are corrupted.") from exc

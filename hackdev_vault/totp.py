"""
TOTP (RFC 6238) code generation, implemented directly from HMAC/hashlib
rather than depending on `pyotp` - this is a small, well-specified
algorithm (HOTP per RFC 4226, TOTP layers a time-derived counter on top per
RFC 6238) and implementing it ourselves keeps the vault's dependency
footprint to just `cryptography`, which it already needs for AES-GCM.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

DEFAULT_PERIOD = 30
DEFAULT_DIGITS = 6


def _hotp(secret_bytes: bytes, counter: int, digits: int = DEFAULT_DIGITS) -> str:
    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, counter_bytes, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = digest[offset:offset + 4]
    code_int = struct.unpack(">I", truncated)[0] & 0x7FFFFFFF
    code = code_int % (10 ** digits)
    return str(code).zfill(digits)


def _decode_secret(base32_secret: str) -> bytes:
    normalized = base32_secret.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    return base64.b32decode(normalized + padding)


def generate_totp(
    base32_secret: str,
    for_time: float | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
) -> tuple[str, int]:
    """Return (code, seconds_remaining) for the given base32-encoded TOTP secret.

    `for_time` defaults to the current time; pass an explicit value for
    deterministic testing against known RFC 6238 test vectors.
    """
    now = for_time if for_time is not None else time.time()
    counter = int(now // period)
    seconds_remaining = period - int(now % period)
    secret_bytes = _decode_secret(base32_secret)
    code = _hotp(secret_bytes, counter, digits=digits)
    return code, seconds_remaining

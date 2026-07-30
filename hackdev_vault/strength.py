"""
Lightweight password-strength warning for `add`/`generate` - a much simpler
check than HackDev-PassAudit's dedicated scoring engine, since here it's
just a non-blocking warning, not the tool's core purpose.
"""

from __future__ import annotations

import math
from collections import Counter

COMMON_WEAK_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "abc123", "111111",
    "letmein", "admin", "welcome", "monkey", "dragon", "password1",
    "123123", "iloveyou", "trustno1", "sunshine", "master", "shadow",
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_weak(password: str, min_length: int = 12, min_entropy_bits: float = 40.0) -> tuple[bool, str]:
    """Return (is_weak, reason). Never raises."""
    if not password:
        return True, "empty password"
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return True, "matches a common weak password"
    if len(password) < min_length:
        return True, f"shorter than the recommended {min_length} characters"
    total_entropy_bits = shannon_entropy(password) * len(password)
    if total_entropy_bits < min_entropy_bits:
        return True, f"low entropy ({total_entropy_bits:.0f} bits)"
    return False, ""

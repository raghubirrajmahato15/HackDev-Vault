import base64

from hackdev_vault.totp import generate_totp

# RFC 6238 Appendix B test vector: ASCII secret "12345678901234567890",
# SHA-1, 8-digit codes, 30s step.
RFC_SECRET_B32 = base64.b32encode(b"12345678901234567890").decode()


def test_generate_totp_matches_rfc6238_vector_at_t59():
    code, _ = generate_totp(RFC_SECRET_B32, for_time=59, digits=8)
    assert code == "94287082"


def test_generate_totp_matches_rfc6238_vector_at_t1111111109():
    code, _ = generate_totp(RFC_SECRET_B32, for_time=1111111109, digits=8)
    assert code == "07081804"


def test_generate_totp_matches_rfc6238_vector_at_t1111111111():
    code, _ = generate_totp(RFC_SECRET_B32, for_time=1111111111, digits=8)
    assert code == "14050471"


def test_generate_totp_default_six_digits():
    code, remaining = generate_totp(RFC_SECRET_B32, for_time=59)
    assert len(code) == 6
    assert 0 <= remaining <= 30


def test_generate_totp_seconds_remaining_decreases_within_period():
    # Both timestamps fall within the same 30s period (990-1019), so
    # remaining should strictly decrease as time advances within it.
    _, remaining_early = generate_totp(RFC_SECRET_B32, for_time=991)
    _, remaining_late = generate_totp(RFC_SECRET_B32, for_time=1019)
    assert remaining_late < remaining_early


def test_generate_totp_accepts_lowercase_and_spaced_secret():
    spaced = " ".join([RFC_SECRET_B32[i:i + 4] for i in range(0, len(RFC_SECRET_B32), 4)]).lower()
    code, _ = generate_totp(spaced, for_time=59, digits=8)
    assert code == "94287082"

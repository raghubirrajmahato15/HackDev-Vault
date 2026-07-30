from hackdev_vault.strength import is_weak


def test_is_weak_flags_common_password():
    weak, reason = is_weak("password")
    assert weak is True
    assert "common" in reason


def test_is_weak_flags_short_password():
    weak, reason = is_weak("Ab1!")
    assert weak is True


def test_is_weak_flags_empty_password():
    weak, reason = is_weak("")
    assert weak is True


def test_is_weak_false_for_strong_random_password():
    weak, reason = is_weak("xK9#mQ2vL7pZ4rT!8wNc3fG")
    assert weak is False
    assert reason == ""

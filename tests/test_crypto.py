import pytest

from hackdev_vault.crypto import DecryptionError, decrypt_blob, encrypt_blob


def test_encrypt_decrypt_round_trip():
    data = {"entries": {"github": {"password": "hunter2"}}}
    record = encrypt_blob(data, "correct horse battery staple")
    decrypted = decrypt_blob(record, "correct horse battery staple")
    assert decrypted == data


def test_wrong_password_raises_decryption_error():
    record = encrypt_blob({"a": 1}, "right-password")
    with pytest.raises(DecryptionError):
        decrypt_blob(record, "wrong-password")


def test_corrupted_ciphertext_raises_decryption_error():
    record = encrypt_blob({"a": 1}, "pw")
    record["ciphertext"] = record["ciphertext"][:-4] + "AAAA"
    with pytest.raises(DecryptionError):
        decrypt_blob(record, "pw")


def test_malformed_record_raises_decryption_error():
    with pytest.raises(DecryptionError):
        decrypt_blob({"salt": "not-valid-base64!!"}, "pw")


def test_encrypt_produces_different_ciphertext_each_time():
    record1 = encrypt_blob({"a": 1}, "pw")
    record2 = encrypt_blob({"a": 1}, "pw")
    assert record1["ciphertext"] != record2["ciphertext"]
    assert record1["salt"] != record2["salt"]

import tempfile
from pathlib import Path

import pytest

from hackdev_vault.vault import (
    ImportConflictError,
    VaultDecryptionError,
    VaultError,
    VaultExistsError,
    export_vault,
    import_vault,
    init_vault,
    make_entry,
    save_vault_entries,
    save_vault_file,
    unlock_vault,
    vault_path_for_profile,
)


def test_init_and_unlock_round_trip():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "test.enc"
        init_vault(vault_path, "master-pw")
        entries = unlock_vault(vault_path, "master-pw")
        assert entries == {}


def test_init_refuses_to_overwrite_without_force():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "test.enc"
        init_vault(vault_path, "pw1")
        with pytest.raises(VaultExistsError):
            init_vault(vault_path, "pw2")
        init_vault(vault_path, "pw2", force=True)  # should succeed with force
        entries = unlock_vault(vault_path, "pw2")
        assert entries == {}


def test_wrong_master_password_raises_clean_error():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "test.enc"
        init_vault(vault_path, "correct-password")
        with pytest.raises(VaultDecryptionError):
            unlock_vault(vault_path, "wrong-password")


def test_add_and_retrieve_entry():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "test.enc"
        init_vault(vault_path, "master-pw")
        entries = unlock_vault(vault_path, "master-pw")
        entries["github"] = make_entry(username="bob", password="hunter2", notes="work account")
        save_vault_entries(vault_path, entries, "master-pw")

        reopened = unlock_vault(vault_path, "master-pw")
        assert reopened["github"]["username"] == "bob"
        assert reopened["github"]["password"] == "hunter2"


def test_multi_profile_isolation():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        path_a = vault_path_for_profile("work", base_dir=base)
        path_b = vault_path_for_profile("personal", base_dir=base)
        assert path_a != path_b

        init_vault(path_a, "work-password")
        init_vault(path_b, "personal-password")

        entries_a = unlock_vault(path_a, "work-password")
        entries_a["office"] = make_entry(username="bob", password="worksecret")
        save_vault_entries(path_a, entries_a, "work-password")

        # The personal vault must remain empty and use a totally different password.
        entries_b = unlock_vault(path_b, "personal-password")
        assert entries_b == {}
        with pytest.raises(VaultDecryptionError):
            unlock_vault(path_b, "work-password")


def test_vault_path_for_profile_rejects_path_traversal():
    with pytest.raises(VaultError):
        vault_path_for_profile("../../etc/passwd")


def test_export_import_round_trip_preserves_entries():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "vault.enc"
        backup_path = Path(d) / "backup.enc"
        init_vault(vault_path, "pw")
        entries = unlock_vault(vault_path, "pw")
        entries["site1"] = make_entry(username="alice", password="p1")
        save_vault_entries(vault_path, entries, "pw")

        export_vault(entries, "pw", backup_path)

        new_vault_path = Path(d) / "restored.enc"
        init_vault(new_vault_path, "pw")
        restored_entries = unlock_vault(new_vault_path, "pw")
        merged, conflicts = import_vault(backup_path, "pw", restored_entries)
        assert conflicts == []
        assert merged["site1"]["username"] == "alice"


def test_import_reports_conflicts_without_overwrite():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "vault.enc"
        backup_path = Path(d) / "backup.enc"
        init_vault(vault_path, "pw")
        entries = {"site1": make_entry(username="alice", password="p1")}
        save_vault_entries(vault_path, entries, "pw")
        export_vault(entries, "pw", backup_path)

        existing = {"site1": make_entry(username="someone-else", password="different")}
        with pytest.raises(ImportConflictError) as exc_info:
            import_vault(backup_path, "pw", existing, overwrite=False)
        assert "site1" in exc_info.value.conflicting_names


def test_import_overwrites_when_requested():
    with tempfile.TemporaryDirectory() as d:
        vault_path = Path(d) / "vault.enc"
        backup_path = Path(d) / "backup.enc"
        init_vault(vault_path, "pw")
        entries = {"site1": make_entry(username="alice", password="new-value")}
        save_vault_entries(vault_path, entries, "pw")
        export_vault(entries, "pw", backup_path)

        existing = {"site1": make_entry(username="old", password="old-value")}
        merged, conflicts = import_vault(backup_path, "pw", existing, overwrite=True)
        assert conflicts == ["site1"]
        assert merged["site1"]["password"] == "new-value"


def test_make_entry_supports_tags_category_and_custom_fields():
    entry = make_entry(
        username="alice",
        password="s3cr3t",
        tags=["work", "dev"],
        category="infra",
        favorite=True,
        custom_fields={"url": "https://example.com"},
    )
    assert entry["tags"] == ["work", "dev"]
    assert entry["category"] == "infra"
    assert entry["favorite"] is True
    assert entry["custom_fields"]["url"] == "https://example.com"


def test_import_rejects_tampered_backup_checksum():
    with tempfile.TemporaryDirectory() as d:
        backup_path = Path(d) / "backup.enc"
        payload = {
            "version": 1,
            "entries": {"site1": make_entry(username="alice", password="p1")},
            "checksum": "bad-checksum",
        }
        from hackdev_vault.crypto import encrypt_blob

        save_vault_file(backup_path, encrypt_blob(payload, "pw"))

        with pytest.raises(VaultError):
            import_vault(backup_path, "pw", {})

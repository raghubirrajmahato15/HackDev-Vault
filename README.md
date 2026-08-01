# HackDev-Vault

[![Test](https://github.com/raghubirrajmahato15/HackDev-Vault/actions/workflows/test.yml/badge.svg)](https://github.com/raghubirrajmahato15/HackDev-Vault/actions/workflows/test.yml)

Encrypted CLI password manager using AES-256-GCM and PBKDF2 key derivation. Part of the **HackDev**
cybersecurity toolkit.

All entries are stored in a local JSON file, encrypted as one unit with AES-256-GCM. The encryption
key is never stored — it is derived fresh from your master password and a random per-vault salt
every time the vault is unlocked, using PBKDF2-HMAC-SHA256 with a high iteration count.

## Features

- AES-256-GCM authenticated encryption; PBKDF2-HMAC-SHA256 key derivation (480,000 iterations)
- **Multiple named vault profiles** (`--profile work`, `--profile personal`, ...), each with its own
  independent master password and file under `~/.hackdev/vaults/`
- **TOTP (2FA) code generation**: `add --totp-secret` stores a base32 TOTP secret alongside an
  entry; `totp <name>` derives and prints the current 6-digit code and seconds remaining, using an
  RFC 6238 implementation built directly on `hmac`/`hashlib` (verified against the official RFC 6238
  test vectors — no extra dependency beyond what the vault already needs)
- **Password-strength warning on `add`/`generate`**: a lightweight entropy + common-password check
  warns (never blocks) if the value you're storing looks weak
- **Clipboard integration**: `get --copy` copies the password instead of printing it, and
  auto-clears the clipboard after `--clear-after` seconds (default 20) — but only if the clipboard
  still holds that exact value, so it won't stomp on something else you copied in the meantime
- **Encrypted export/import**: `export --out backup.enc` re-encrypts your vault into a portable
  single-file backup (with a version marker); `import --in backup.enc` restores it, refusing to
  silently overwrite same-named entries unless `--overwrite` is passed
- **Advanced entry metadata**: tag entries, mark favorites, store category information, and attach
  arbitrary custom fields such as URLs or API references
- **Search and editing**: use `search`, `list --query`, `list --tag`, `list --favorite`, and the new
  `edit` command to manage entries more effectively
- **JSON output mode**: `get --json` and `list --json` provide structured output for scripting and automation
- **Tamper-protected backups**: exports include a checksum so corrupted or altered backups are rejected
- Built-in cryptographically secure password generator (`secrets` module)
- Master password prompts hidden via `getpass` — never passed as CLI args
- Clean error handling for wrong master password / corrupted vault
- No plaintext secrets or derived keys ever written to disk or logs

## Installation

```bash
git clone https://github.com/raghubirrajmahato15/HackDev-Vault.git
cd HackDev-Vault
pip install -r requirements.txt
```

Requires Python 3.10+ and `cryptography`. `pyperclip` is only needed for `get --copy`.

## Usage examples

```bash
# Create a new vault (default profile)
python vault.py init

# Create a separate profile with its own master password
python vault.py --profile work init

# Add an entry, with a TOTP secret for 2FA codes
python vault.py add github --username raghubirrajmahato15 --totp-secret JBSWY3DPEHPK3PXP

# Add a richer entry with tags, category, favorites, and custom fields
python vault.py add infra --username admin --password 'S3cr3t!123' --tag work --tag infra --category admin --favorite --custom-field url=https://example.com

# Add an entry with an auto-generated password (warns if it's still weak)
python vault.py add aws-root --username admin --generate --length 24

# Retrieve an entry (prints to stdout)
python vault.py get github

# Retrieve an entry as JSON for scripting
python vault.py get github --json

# Search or list entries by query, tag, category, or favorite status
python vault.py list --query github
python vault.py search --tag work --favorite

# Edit an existing entry
python vault.py edit github --notes 'Updated account' --tag personal --remove-tag oldtag

# Copy the password to the clipboard instead, auto-clearing after 30s
python vault.py get github --copy --clear-after 30

# Get the current TOTP code
python vault.py totp github

# List entries in the 'work' profile
python vault.py --profile work list

# Delete an entry
python vault.py delete aws-root

# Export the default profile to a portable encrypted backup
python vault.py export --out my-vault-backup.enc

# Import it into another profile, overwriting name conflicts
python vault.py --profile new-machine import --in my-vault-backup.enc --overwrite

# Generate a standalone password without touching any vault
python vault.py generate --length 16
```

## CLI reference

| Command | Key flags | Description |
|---|---|---|
| (global) | `--profile NAME` (default `default`) | Select a named vault profile |
| (global) | `--vault-path PATH` | Explicit vault file, overriding `--profile` |
| (global) | `-v, --verbose` | Enable debug-level logging |
| `init` | `--force` | Create a new vault; `--force` overwrites an existing one |
| `add` | `name`, `--username`, `--notes`, `--totp-secret`, `--generate`, `--length N`, `--no-symbols`, `--password`, `--tag`, `--category`, `--favorite`, `--custom-field` | Add an entry; warns if the password looks weak and supports richer metadata |
| `get` | `name`, `--copy`, `--clear-after N`, `--json` | Print an entry, or copy its password to the clipboard; supports JSON output |
| `list` | `--query`, `--tag`, `--category`, `--favorite`, `--json` | List matching entries with optional search and filtering |
| `search` | `--query`, `--tag`, `--category`, `--favorite`, `--json` | Search entries by value and metadata |
| `edit` | `name`, `--username`, `--notes`, `--password`, `--totp-secret`, `--tag`, `--remove-tag`, `--category`, `--favorite`, `--no-favorite`, `--custom-field` | Update an existing entry |
| `delete` | `name` | Remove an entry |
| `totp` | `name` | Print the current TOTP code + seconds remaining |
| `generate` | `--length N`, `--no-symbols` | Print a standalone generated password |
| `export` | `--out PATH` | Export the vault to a portable encrypted backup |
| `import` | `--in PATH`, `--overwrite` | Import entries from a backup, with conflict detection |

## Project layout

```
vault.py                    Thin CLI entrypoint
hackdev_vault/
  crypto.py                   PBKDF2 key derivation + AES-256-GCM encrypt/decrypt
  vault.py                     Multi-profile paths, load/save, export/import
  totp.py                       RFC 6238 TOTP code generation (hmac/hashlib only)
  strength.py                    Lightweight password-strength warning
  clipboard.py                    Copy + auto-clear
  cli.py                            argparse wiring
tests/                      pytest suite
```

## Testing

```bash
pip install -r requirements.txt
pytest -q
```

Covers full encrypt/decrypt round-trips, wrong-master-password producing the clean error, multi-
profile isolation (different profiles never interfere and reject each other's passwords), TOTP
code generation verified against three official RFC 6238 test vectors, weak-password detection,
export/import round-trips including conflict detection and forced overwrite, and clipboard
auto-clear behavior (mocked, no real OS clipboard needed in CI).

## Security notes

- **Crypto design**: a random 16-byte salt plus a single AES-256-GCM ciphertext covering the entire
  entries blob. The AES key is derived on every unlock via PBKDF2-HMAC-SHA256 (480,000 iterations)
  from the master password and stored salt — never persisted itself. AES-GCM provides both
  confidentiality and tamper detection.
- **The export/import backup format uses the same AES-256-GCM/PBKDF2 scheme** as the live vault,
  re-deriving a fresh key from the master password you supply at export time — a backup file is
  exactly as strong as the master password protecting it, and carries no additional secrets beyond
  what the live vault already has.
- **Master password loss is unrecoverable.** There is no reset, backdoor, or recovery mechanism.
- **This is a personal-use tool, not an audited enterprise product.** No formal security review or
  penetration testing has been performed. It does not implement secure memory wiping, hardware-backed
  key storage, or protection against a compromised local machine.
- Back up your vault file(s) separately — losing the file loses your data even if you remember the
  master password.

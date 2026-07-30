# HackDev-Vault

Encrypted CLI password manager using AES-256-GCM and PBKDF2 key derivation.

HackDev-Vault is a lightweight, dependency-minimal command-line password
manager. All entries are stored in a single local JSON file, encrypted as one
unit with AES-256-GCM. The encryption key is never stored — it is derived
fresh from your master password and a random per-vault salt every time the
vault is unlocked, using PBKDF2-HMAC-SHA256 with a high iteration count. This
is part of the [HackDev](https://github.com/raghubirrajmahato15) cybersecurity
toolkit.

## Features

- AES-256-GCM authenticated encryption (confidentiality + tamper detection)
- PBKDF2-HMAC-SHA256 key derivation with 480,000 iterations
- Single encrypted vault file, default `~/.hackdev/vault.enc`, path overridable
- `init`, `add`, `get`, `list`, `delete` subcommands for vault management
- Built-in cryptographically secure password generator (`secrets` module)
- Master password prompts hidden via `getpass` — never passed as CLI args
- Clean error handling for wrong master password / corrupted vault
- No plaintext secrets or derived keys ever written to disk or logs

## Installation

```bash
git clone https://github.com/raghubirrajmahato15/HackDev-Vault.git
cd HackDev-Vault
python -m venv .venv
source .venv/bin/activate    # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Requires Python 3.10+.

## Usage examples

```bash
# Create a new vault (prompts for a master password twice)
python vault.py init

# Add an entry, typing the secret value interactively
python vault.py add github --username raghubirrajmahato15 --notes "personal account"

# Add an entry with an auto-generated 24-character password (no symbols)
python vault.py add aws-root --username admin --generate --length 24 --no-symbols

# Retrieve an entry (prints username/password/notes/created date to stdout)
python vault.py get github

# List all entry names and their creation dates (no secrets shown)
python vault.py list

# Delete an entry
python vault.py delete aws-root

# Generate a standalone password without touching the vault
python vault.py generate --length 16

# Use a custom vault location
python vault.py --vault-path /path/to/my_vault.enc init
```

## CLI reference

| Command | Arguments / Flags | Description |
|---|---|---|
| (global) | `--vault-path PATH` | Path to the vault file (default: `~/.hackdev/vault.enc`) |
| (global) | `-v, --verbose` | Enable debug-level logging |
| `init` | `--force` | Create a new vault; `--force` overwrites an existing one |
| `add` | `name`, `--username`, `--notes`, `--generate`, `--length N` (default 20), `--no-symbols` | Add an entry; prompts for the secret unless `--generate` is set |
| `get` | `name` | Print a single entry's fields to stdout |
| `list` | — | Print entry names and creation dates only |
| `delete` | `name` | Remove an entry from the vault |
| `generate` | `--length N` (default 20), `--no-symbols` | Print a standalone generated password |

## Security notes

- **Crypto design**: Each vault holds a random 16-byte salt and a single
  AES-256-GCM ciphertext covering the entire entries blob (encrypt-once,
  decrypt-once for simplicity). The AES key is derived on every unlock via
  PBKDF2-HMAC-SHA256 with 480,000 iterations from the master password and the
  stored salt — the derived key itself is never persisted. AES-GCM provides
  both confidentiality and integrity: any tampering with the ciphertext causes
  decryption to fail with an `InvalidTag` error rather than silently returning
  corrupted data.
- **Master password loss is unrecoverable.** There is no password reset,
  backdoor, or recovery mechanism. If you forget your master password, the
  vault and all entries inside it are permanently inaccessible.
- **This is a personal-use tool, not an audited enterprise product.** It has
  not undergone formal security review or penetration testing. It does not
  implement features like secure memory wiping, hardware-backed key storage,
  multi-user access control, or protection against a compromised local
  machine (e.g., malware/keyloggers). Do not rely on it as your sole means of
  protecting highly sensitive credentials without understanding these
  limitations.
- Back up your vault file (`~/.hackdev/vault.enc` by default) separately —
  losing the file loses your data even if you remember the master password.

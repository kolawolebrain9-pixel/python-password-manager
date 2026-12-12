# Python Password Manager (KeyFort)

A zero-dependency, locally encrypted Python password manager featuring **RFC 8439 ChaCha20-Poly1305 AEAD**, memory-hard **`scrypt` key derivation**, built-in **RFC 6238 TOTP 2FA**, a **Password Health Audit**, and a localhost-only **Web UI + CLI**.

## Security Architecture

- **Authenticated Encryption**: Pure-Python **RFC 8439 ChaCha20-Poly1305** AEAD (verified against the official RFC 8439 Section 2.8.2 test vector) with random 96-bit nonces and authenticated headers (`KEYFORT-VAULT-V1`).
- **Memory-Hard KDF**: `hashlib.scrypt` (`N=32768, r=8, p=1`) with unique 128-bit salts on every save and master-password rotation.
- **Zero Plaintext on Disk**: Vault files (`*.kf`) are written atomically (`fsync` + `os.replace`) with owner-only `0600` file permissions.
- **Session & Auto-Lock**: Strictly bound to `127.0.0.1` localhost with random session tokens (`X-Vault-Token`), automatic idle lock (default 5 minutes), and **20-second clipboard auto-clear**.

## Features

- **Password & Passphrase Generator**: Cryptographically secure (`secrets`) random passwords and Diceware-style passphrases with real-time entropy scoring.
- **Built-in 2FA Authenticator (TOTP)**: Accepts Base32 secrets or `otpauth://totp/...` URIs and displays live 6-digit RFC 6238 codes with countdown timers.
- **Security Health Audit**: Calculates a 0–100 vault score and flags weak, reused, stale (>180 days), and non-2FA accounts.
- **Encrypted Backup & Restore**: Download and merge encrypted `.kf` vault backups without ever exposing plaintext.
- **Dual Interface**: Local Web UI (`python3 app.py web`) and CLI (`init`, `list`, `generate`, `audit`, `totp`).

## Quick Start

Requires **Python 3.10+** (zero third-party packages required).

```bash
git clone https://github.com/kolawolebrain9-pixel/python-password-manager.git
cd python-password-manager
python3 app.py web
```

Opens at `http://127.0.0.1:8005`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

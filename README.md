# KeyFort Swiss Vault (`python-password-manager`)

A FastAPI localhost-only password manager powered by **Argon2id (64 MiB)** key derivation, **`cryptography` AES-256-GCM** authenticated encryption, **RFC 6238 TOTP 2FA**, **Chrome/Bitwarden CSV import**, **Have I Been Pwned k-Anonymity breach checks**, and a Deep Spruce & Muted Brass 3-pane Swiss Vault UI.

## Security Architecture

- **Authenticated Encryption (`keyfort-v2`)**: Audited `cryptography.hazmat.primitives.ciphers.aead.AESGCM` (AES-256-GCM) with random 96-bit nonces and authenticated headers (`KEYFORT-VAULT-V2`), plus backwards-compatible decryption of legacy `keyfort-v1` (scrypt + ChaCha20-Poly1305) vaults.
- **Memory-Hard KDF**: `argon2-cffi` **Argon2id** (`t=3, m=64 MiB, p=2`) with fresh 128-bit salts on every save and master-password rotation.
- **Zero Plaintext on Disk**: Encrypted `.kf` vault files are written atomically (`fsync` + `os.replace`) with owner-only `0600` file permissions.
- **Localhost Isolation & Auto-Lock**: Strictly bound to `127.0.0.1`, sets `Cache-Control: no-store` on all API routes, issues ephemeral `X-Vault-Token` session headers, auto-locks on idle timeout, and clears sensitive clipboard values after 20 seconds.

## Features

- **3-Pane Swiss Vault UI**: Left navigation rail + middle credential directory + right inspector with live password strength bars, notes, reveal toggle, and 20s clipboard auto-clear.
- **Built-in 2FA Authenticator**: Accepts Base32 secrets or `otpauth://totp/...` URIs and displays live 6-digit RFC 6238 TOTP codes with countdown bars.
- **CSV Migration Importer**: Drag/upload or paste Chrome, Edge, Brave, or Bitwarden CSV exports directly into your encrypted vault.
- **Breach Check (HIBP k-Anonymity)**: Queries Pwned Passwords using only the first 5 characters of a SHA-1 digest so your passwords never leave your machine.
- **FastAPI OpenAPI Docs**: Interactive Pydantic v2 Swagger UI at `/docs`.

## Setup & Run

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py web
```

Opens locally at `http://127.0.0.1:8005` (`http://127.0.0.1:8005/docs`).

## Tests

```bash
.venv/bin/pytest -v tests/test_vault.py
```

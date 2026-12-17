"""Authenticated vault cryptography: Argon2id + AES-256-GCM (V2) & legacy V1 support."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MAGIC_HEADER_V1 = b"KEYFORT-VAULT-V1"
MAGIC_HEADER_V2 = b"KEYFORT-VAULT-V2"

VAULT_CIPHER_SPEC = "Argon2id (64 MiB) + AES-256-GCM"

ARGON2_TIME = 3
ARGON2_MEMORY = 65536  # 64 MiB
ARGON2_PARALLELISM = 2

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key_argon2id(
    master_password: str,
    salt: bytes,
    *,
    time_cost: int = ARGON2_TIME,
    memory_cost: int = ARGON2_MEMORY,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    """Derive a 256-bit key using Argon2id."""
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=max(1, int(time_cost)),
        memory_cost=max(1024, int(memory_cost)),
        parallelism=max(1, int(parallelism)),
        hash_len=32,
        type=Type.ID,
    )


def derive_key_scrypt(
    master_password: str,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytes:
    """Derive a 256-bit key using scrypt (legacy KEYFORT-VAULT-V1)."""
    return hashlib.scrypt(
        master_password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=64 * 1024 * 1024,
        dklen=32,
    )


def seal_vault(
    payload: dict[str, Any],
    master_password: str,
    *,
    time_cost: int = ARGON2_TIME,
    memory_cost: int = ARGON2_MEMORY,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    """Encrypt a JSON-serializable vault dict using Argon2id + AES-256-GCM."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_key_argon2id(
        master_password,
        salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    aad = MAGIC_HEADER_V2 + salt + struct.pack(">III", time_cost, memory_cost, parallelism)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)

    envelope = {
        "format": "keyfort-v2",
        "kdf": {
            "alg": "argon2id",
            "t": time_cost,
            "m": memory_cost,
            "p": parallelism,
        },
        "cipher": "aes-256-gcm",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct_and_tag).decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def _open_v1(envelope: dict[str, Any], master_password: str) -> dict[str, Any]:
    if envelope.get("cipher") != "chacha20-poly1305":
        raise ValueError("Unsupported legacy vault cipher.")
    kdf = envelope.get("kdf") or {}
    scrypt_n = int(kdf.get("n", SCRYPT_N))
    scrypt_r = int(kdf.get("r", SCRYPT_R))
    scrypt_p = int(kdf.get("p", SCRYPT_P))

    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    tag = base64.b64decode(envelope["tag"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    key = derive_key_scrypt(master_password, salt, n=scrypt_n, r=scrypt_r, p=scrypt_p)
    aad = MAGIC_HEADER_V1 + salt + struct.pack(">I", scrypt_n)
    try:
        plaintext = ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as exc:
        raise ValueError(
            "Vault authentication failed: invalid master password or corrupted vault."
        ) from exc
    return json.loads(plaintext.decode("utf-8"))


def _open_v2(envelope: dict[str, Any], master_password: str) -> dict[str, Any]:
    if envelope.get("cipher") != "aes-256-gcm":
        raise ValueError("Unsupported vault cipher.")
    kdf = envelope.get("kdf") or {}
    time_cost = int(kdf.get("t", ARGON2_TIME))
    memory_cost = int(kdf.get("m", ARGON2_MEMORY))
    parallelism = int(kdf.get("p", ARGON2_PARALLELISM))

    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    ct_and_tag = base64.b64decode(envelope["ciphertext"])

    key = derive_key_argon2id(
        master_password,
        salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    aad = MAGIC_HEADER_V2 + salt + struct.pack(">III", time_cost, memory_cost, parallelism)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct_and_tag, aad)
    except InvalidTag as exc:
        raise ValueError(
            "Vault authentication failed: invalid master password or corrupted vault."
        ) from exc
    return json.loads(plaintext.decode("utf-8"))


def open_vault(blob: bytes, master_password: str) -> dict[str, Any]:
    """Verify and decrypt a KeyFort V1 or V2 vault envelope."""
    try:
        envelope = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Vault file is corrupted or not a valid KeyFort file.") from exc

    fmt = envelope.get("format")
    if fmt == "keyfort-v2":
        return _open_v2(envelope, master_password)
    if fmt == "keyfort-v1":
        return _open_v1(envelope, master_password)
    raise ValueError("Unsupported vault format.")

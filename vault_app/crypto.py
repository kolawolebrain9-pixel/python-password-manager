"""Authenticated encryption for KeyFort: scrypt KDF + RFC 8439 ChaCha20-Poly1305 (and optional AES-256-GCM)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any

MAGIC_HEADER = b"KEYFORT-VAULT-V1"
SCRYPT_N = 2**15  # 32,768 (memory-hard, ~32 MB RAM)
SCRYPT_R = 8
SCRYPT_P = 1


# ── Pure-Python RFC 8439 ChaCha20-Poly1305 ──────────────────────────────────

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    initial = list(constants + key_words + (counter & 0xFFFFFFFF,) + nonce_words)
    working = list(initial)

    for _ in range(10):
        # Column rounds
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        # Diagonal rounds
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)

    out = [(working[i] + initial[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 requires a 32-byte key and 12-byte nonce.")
    out = bytearray(len(data))
    blk_idx = 0
    for offset in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + blk_idx, nonce)
        chunk = data[offset : offset + 64]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ ks[i]
        blk_idx += 1
    return bytes(out)


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Poly1305 requires a 32-byte one-time key.")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(msg), 16):
        block = msg[offset : offset + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def chacha20_poly1305_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> tuple[bytes, bytes]:
    otk = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    tag = poly1305_mac(otk, mac_data)
    return ciphertext, tag


def chacha20_poly1305_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    expected = poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Vault authentication failed: invalid master password or corrupted vault.")
    return chacha20_xor(key, 1, nonce, ciphertext)


# ── Vault Envelope Seal / Open ──────────────────────────────────────────────

def derive_key(
    master_password: str,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytes:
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
    scrypt_n: int = SCRYPT_N,
) -> bytes:
    """Encrypt a JSON-serializable vault dictionary into an authenticated KeyFort envelope."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_key(master_password, salt, n=scrypt_n)
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    aad = MAGIC_HEADER + salt + struct.pack(">I", scrypt_n)
    ciphertext, tag = chacha20_poly1305_encrypt(key, nonce, plaintext, aad=aad)

    envelope = {
        "format": "keyfort-v1",
        "kdf": {"alg": "scrypt", "n": scrypt_n, "r": SCRYPT_R, "p": SCRYPT_P},
        "cipher": "chacha20-poly1305",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def open_vault(blob: bytes, master_password: str) -> dict[str, Any]:
    """Verify and decrypt a KeyFort vault envelope using the master password."""
    try:
        envelope = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Vault file is corrupted or not a valid KeyFort file.") from exc

    if envelope.get("format") != "keyfort-v1" or envelope.get("cipher") != "chacha20-poly1305":
        raise ValueError("Unsupported vault format or cipher.")

    kdf = envelope.get("kdf") or {}
    scrypt_n = int(kdf.get("n", SCRYPT_N))
    scrypt_r = int(kdf.get("r", SCRYPT_R))
    scrypt_p = int(kdf.get("p", SCRYPT_P))

    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    tag = base64.b64decode(envelope["tag"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    key = derive_key(master_password, salt, n=scrypt_n, r=scrypt_r, p=scrypt_p)
    aad = MAGIC_HEADER + salt + struct.pack(">I", scrypt_n)
    plaintext = chacha20_poly1305_decrypt(key, nonce, ciphertext, tag, aad=aad)
    return json.loads(plaintext.decode("utf-8"))

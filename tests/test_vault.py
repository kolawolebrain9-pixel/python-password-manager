"""Pytest suite for KeyFort Swiss Vault (Argon2id + AES-256-GCM + FastAPI)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import secrets
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fastapi.testclient import TestClient
import httpx
import pytest

from vault_app.api import create_app
from vault_app.breach import check_password_breach
from vault_app.crypto import (
    MAGIC_HEADER_V1,
    SCRYPT_P,
    SCRYPT_R,
    derive_key_scrypt,
    open_vault,
    seal_vault,
)
from vault_app.generator import evaluate_strength, generate_passphrase, generate_password
from vault_app.importers import parse_credentials_csv
from vault_app.totp import generate_totp


@pytest.fixture()
def client(tmp_path: Path):
    app = create_app(
        vault_path=tmp_path / "test_vault.kf",
        auto_lock_seconds=120,
        kdf_time_cost=1,
        kdf_memory_cost=4096,
    )
    with TestClient(app) as tc:
        yield tc


def test_argon2_aesgcm_roundtrip_and_v1_backwards_compat() -> None:
    payload = {"version": 1, "entries": [{"id": "1", "title": "GitHub", "password": "secret"}]}
    blob = seal_vault(payload, "correct-horse-battery", time_cost=1, memory_cost=4096)
    opened = open_vault(blob, "correct-horse-battery")
    assert opened == payload

    with pytest.raises(ValueError):
        open_vault(blob, "wrong-password")

    # Tampered ciphertext check
    env = json.loads(blob.decode("utf-8"))
    raw_ct = bytearray(base64.b64decode(env["ciphertext"]))
    raw_ct[0] ^= 0xFF
    env["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with pytest.raises(ValueError):
        open_vault(json.dumps(env).encode("utf-8"), "correct-horse-battery")

    # Legacy KEYFORT-VAULT-V1 (scrypt + ChaCha20-Poly1305) backwards compatibility
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    scrypt_n = 1024
    key = derive_key_scrypt("legacy-master-pw", salt, n=scrypt_n, r=SCRYPT_R, p=SCRYPT_P)
    aad = MAGIC_HEADER_V1 + salt + struct.pack(">I", scrypt_n)
    pt = json.dumps({"version": 1, "entries": [{"title": "Legacy"}]}).encode("utf-8")
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    v1_blob = json.dumps(
        {
            "format": "keyfort-v1",
            "kdf": {"alg": "scrypt", "n": scrypt_n, "r": SCRYPT_R, "p": SCRYPT_P},
            "cipher": "chacha20-poly1305",
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "tag": base64.b64encode(ct_tag[-16:]).decode("ascii"),
            "ciphertext": base64.b64encode(ct_tag[:-16]).decode("ascii"),
        }
    ).encode("utf-8")
    dec_v1 = open_vault(v1_blob, "legacy-master-pw")
    assert dec_v1["entries"][0]["title"] == "Legacy"


def test_totp_rfc6238_and_generator() -> None:
    totp = generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", for_time=59)
    assert totp["code"] == "287082"

    pw = generate_password(length=24, exclude_ambiguous=True)
    assert len(pw) == 24
    assert evaluate_strength(pw)["score"] >= 3

    phrase = generate_passphrase(words=5)
    assert len(phrase.split("-")) == 5


def test_csv_importers_chrome_and_bitwarden() -> None:
    chrome_csv = (
        "name,url,username,password,note\n"
        "GitHub,https://github.com,dev@example.com,Strong!Pass99,Work git\n"
        ",,,,\n"
    )
    res_chrome = parse_credentials_csv(chrome_csv)
    assert res_chrome["format"] == "chrome"
    assert len(res_chrome["entries"]) == 1
    assert res_chrome["skipped"] == 1
    assert res_chrome["entries"][0]["title"] == "GitHub"

    bw_csv = (
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        "Finance,1,login,Stripe,Billing,,0,https://dashboard.stripe.com,ops@corp.io,Str1pe!Key,JBSWY3DPEHPK3PXP\n"
    )
    res_bw = parse_credentials_csv(bw_csv)
    assert res_bw["format"] == "bitwarden"
    assert res_bw["entries"][0]["favorite"] is True
    assert res_bw["entries"][0]["totp_secret"] == "JBSWY3DPEHPK3PXP"


def test_hibp_k_anonymity_mocked_and_offline() -> None:
    # SHA-1("password") == 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/range/5BAA6")
        assert request.headers.get("Add-Padding") == "true"
        body = "00000000000000000000000000000000000:1\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9912345\n"
        return httpx.Response(200, text=body)

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        res = check_password_breach("password", client=mock_client)
        assert res["checked"] is True
        assert res["breached"] is True
        assert res["pwned_count"] == 9912345

    def fail_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    with httpx.Client(transport=httpx.MockTransport(fail_handler)) as offline_client:
        off = check_password_breach("anything", client=offline_client)
        assert off["checked"] is False
        assert off["offline"] is True


def test_fastapi_vault_lifecycle_entries_audit_csv_and_backup(client: TestClient) -> None:
    assert client.get("/").status_code == 200
    assert "/api/entries" in client.get("/openapi.json").json()["paths"]

    st = client.get("/api/status")
    assert st.status_code == 200
    assert "no-store" in st.headers.get("cache-control", "")
    assert st.json()["initialized"] is False

    # Initialize
    init_res = client.post("/api/init", json={"master_password": "Vault-Master-Password-2026"})
    assert init_res.status_code == 201
    token = init_res.json()["token"]
    headers = {"X-Vault-Token": token}

    # Create entry with TOTP
    created = client.post(
        "/api/entries",
        headers=headers,
        json={
            "title": "GitHub Engineering",
            "username": "alice@example.com",
            "password": "Unique-Strong-Password!99",
            "url": "https://github.com",
            "category": "Developer",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "favorite": True,
        },
    )
    assert created.status_code == 201
    entry = created.json()
    assert len(entry["totp"]["code"]) == 6

    # CSV Import
    imp = client.post(
        "/api/import/csv",
        headers=headers,
        json={
            "csv_text": "name,url,username,password,note\nNotion,https://notion.so,alice@example.com,weak,Workspace\n"
        },
    )
    assert imp.status_code == 200
    assert imp.json()["imported"] == 1

    # Audit
    audit = client.get("/api/audit", headers=headers)
    assert audit.status_code == 200
    assert audit.json()["total_entries"] == 2
    assert isinstance(audit.json()["overall_score"], int)
    assert len(audit.json()["weak"]) >= 1

    # Encrypted Backup Export
    backup = client.get("/api/backup/export", headers=headers)
    assert backup.status_code == 200
    assert b"keyfort-v2" in backup.content

    # Lock -> 401 -> Unlock
    client.post("/api/lock")
    assert client.get("/api/entries", headers=headers).status_code == 401
    unlocked = client.post("/api/unlock", json={"master_password": "Vault-Master-Password-2026"})
    assert unlocked.status_code == 200
    new_headers = {"X-Vault-Token": unlocked.json()["token"]}
    assert len(client.get("/api/entries", headers=new_headers).json()["entries"]) == 2

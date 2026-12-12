"""Cryptographic (RFC 8439 / RFC 6238) and HTTP API tests for python-password-manager."""

from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from vault_app.crypto import (
    chacha20_poly1305_decrypt,
    chacha20_poly1305_encrypt,
    open_vault,
    seal_vault,
)
from vault_app.generator import evaluate_strength, generate_passphrase, generate_password
from vault_app.server import create_server
from vault_app.totp import generate_totp, normalize_totp_secret


class TestCryptoAndTOTP(unittest.TestCase):
    def test_rfc8439_section_2_8_2_test_vector(self) -> None:
        """Verify our pure-Python ChaCha20-Poly1305 matches the official RFC 8439 test vector."""
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        )
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plaintext = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        expected_ct = bytes.fromhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
        )
        expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

        ct, tag = chacha20_poly1305_encrypt(key, nonce, plaintext, aad=aad)
        self.assertEqual(ct, expected_ct)
        self.assertEqual(tag, expected_tag)

        decrypted = chacha20_poly1305_decrypt(key, nonce, ct, tag, aad=aad)
        self.assertEqual(decrypted, plaintext)

        # Tampering 1 bit must fail authentication
        bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
        with self.assertRaises(ValueError):
            chacha20_poly1305_decrypt(key, nonce, bad_ct, tag, aad=aad)

    def test_vault_seal_open_and_tamper_resistance(self) -> None:
        blob = seal_vault({"secret": "my-api-key-999"}, "MasterPass!2026", scrypt_n=2**12)
        # Zero plaintext on disk
        self.assertNotIn(b"my-api-key-999", blob)
        self.assertEqual(open_vault(blob, "MasterPass!2026")["secret"], "my-api-key-999")
        with self.assertRaises(ValueError):
            open_vault(blob, "WrongPassword")

    def test_rfc6238_totp_test_vector(self) -> None:
        # RFC 6238 Appendix B: ASCII seed "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        secret_b32 = base64.b32encode(b"12345678901234567890").decode("ascii")
        res = generate_totp(secret_b32, digits=8, for_time=59)
        self.assertEqual(res["code"], "94287082")

        uri_secret = normalize_totp_secret(f"otpauth://totp/GitHub:user?secret={secret_b32}&issuer=GitHub")
        self.assertEqual(uri_secret, secret_b32)

    def test_generators_and_strength(self) -> None:
        pw = generate_password(length=24, exclude_ambiguous=True)
        self.assertEqual(len(pw), 24)
        self.assertGreaterEqual(evaluate_strength(pw)["entropy_bits"], 100)
        phrase = generate_passphrase(words=4)
        self.assertEqual(len(phrase.split("-")), 4)


class TestVaultHTTPAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_file = Path(self.tmp.name) / "vault.kf"
        self.server = create_server(
            "127.0.0.1", 0, vault_path=self.vault_file, scrypt_n=2**12
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def _req(
        self, method: str, path: str, body: dict | None = None, token: str | None = None
    ) -> tuple[int, dict]:
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["X-Vault-Token"] = token
        req = Request(f"{self.base}{path}", data=data, method=method, headers=headers)
        with urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_full_vault_lifecycle(self) -> None:
        # Unauthenticated request rejected
        with self.assertRaises(HTTPError) as ctx:
            self._req("GET", "/api/entries")
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

        # Init vault
        status, init_res = self._req("POST", "/api/init", {"master_password": "UltraSecure#2026"})
        self.assertEqual(status, 201)
        token = init_res["token"]

        # Add entries (including reused weak password + TOTP)
        self._req(
            "POST",
            "/api/entries",
            {
                "title": "GitHub",
                "username": "brain",
                "password": "password123",
                "totp_secret": "JBSWY3DPEHPK3PXP",
            },
            token=token,
        )
        self._req(
            "POST",
            "/api/entries",
            {"title": "Old Forum", "username": "brain", "password": "password123"},
            token=token,
        )

        # Verify zero plaintext written to disk
        raw_disk = self.vault_file.read_bytes()
        self.assertNotIn(b"password123", raw_disk)
        self.assertNotIn(b"JBSWY3DPEHPK3PXP", raw_disk)

        # Audit flags weak & reused passwords
        _, audit = self._req("GET", "/api/audit", token=token)
        self.assertEqual(audit["weak_count"], 2)
        self.assertEqual(audit["reused_count"], 2)
        self.assertEqual(audit["with_2fa_count"], 1)

        # Rotate master password, lock, and unlock with new password
        self._req(
            "POST",
            "/api/change-master",
            {"current_password": "UltraSecure#2026", "new_password": "NewMasterKey#2027"},
            token=token,
        )
        self._req("POST", "/api/lock", {}, token=token)

        _, unlock_res = self._req("POST", "/api/unlock", {"master_password": "NewMasterKey#2027"})
        new_token = unlock_res["token"]
        _, list_res = self._req("GET", "/api/entries", token=new_token)
        self.assertEqual(len(list_res["entries"]), 2)
        gh = next(e for e in list_res["entries"] if e["title"] == "GitHub")
        self.assertEqual(len(gh["totp"]["code"]), 6)


if __name__ == "__main__":
    unittest.main()

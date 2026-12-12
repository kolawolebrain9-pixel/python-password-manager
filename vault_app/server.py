"""Localhost-only HTTP server and token-authenticated REST API for KeyFort."""

from __future__ import annotations

import base64
import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .generator import evaluate_strength, generate_passphrase, generate_password
from .vault import DEFAULT_CATEGORIES, VaultManager

STATIC_DIR = Path(__file__).parent / "static"


class VaultHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], manager: VaultManager) -> None:
        self.manager = manager
        super().__init__(server_address, VaultRequestHandler)


class VaultRequestHandler(BaseHTTPRequestHandler):
    server: VaultHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        status: int = HTTPStatus.OK,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        self._send_bytes(
            json.dumps(payload).encode("utf-8"),
            "application/json; charset=utf-8",
            status=status,
        )

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _require_auth(self) -> bool:
        token = self.headers.get("X-Vault-Token")
        if not self.server.manager.verify_session(token):
            self._send_json(
                {"error": "Vault is locked or session expired."},
                status=HTTPStatus.UNAUTHORIZED,
            )
            return False
        return True

    def _serve_static(self, rel_path: str) -> None:
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        target = (STATIC_DIR / clean).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        ctype, _ = mimetypes.guess_type(str(target))
        self._send_bytes(target.read_bytes(), ctype or "application/octet-stream")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        mgr = self.server.manager

        if path == "/api/status":
            st = mgr.status()
            st["categories"] = list(DEFAULT_CATEGORIES)
            self._send_json(st)
            return

        if path == "/api/generate":
            mode = query.get("mode", ["password"])[0]
            if mode == "passphrase":
                pw = generate_passphrase(
                    words=int(query.get("words", ["4"])[0]),
                    separator=query.get("sep", ["-"])[0],
                    capitalize=query.get("cap", ["1"])[0] != "0",
                    include_number=query.get("num", ["1"])[0] != "0",
                )
            else:
                pw = generate_password(
                    length=int(query.get("length", ["20"])[0]),
                    use_upper=query.get("upper", ["1"])[0] != "0",
                    use_lower=query.get("lower", ["1"])[0] != "0",
                    use_digits=query.get("digits", ["1"])[0] != "0",
                    use_symbols=query.get("symbols", ["1"])[0] != "0",
                    exclude_ambiguous=query.get("no_ambig", ["0"])[0] == "1",
                )
            self._send_json({"password": pw, "strength": evaluate_strength(pw)})
            return

        # Authenticated endpoints below
        if not self._require_auth():
            return

        if path == "/api/entries":
            entries = mgr.list_entries(
                search=query.get("search", [None])[0],
                category=query.get("category", [None])[0],
                favorites_only=query.get("favorites", ["0"])[0] == "1",
            )
            self._send_json({"entries": entries})
            return

        if path == "/api/audit":
            self._send_json(mgr.run_audit())
            return

        if path == "/api/backup":
            blob = mgr.export_encrypted_blob()
            self._send_bytes(
                blob,
                "application/octet-stream",
                extra_headers={
                    "Content-Disposition": 'attachment; filename="keyfort-backup.kf"'
                },
            )
            return

        self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        mgr = self.server.manager

        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        try:
            if path == "/api/init":
                token = mgr.initialize(str(body.get("master_password", "")))
                self._send_json({"token": token, "status": mgr.status()}, status=HTTPStatus.CREATED)
                return

            if path == "/api/unlock":
                token = mgr.unlock(str(body.get("master_password", "")))
                self._send_json({"token": token, "status": mgr.status()})
                return

            if path == "/api/lock":
                mgr.lock()
                self._send_json({"locked": True})
                return

            if not self._require_auth():
                return

            if path == "/api/entries":
                entry = mgr.create_entry(body)
                self._send_json(entry, status=HTTPStatus.CREATED)
                return

            if path == "/api/change-master":
                mgr.change_master_password(
                    str(body.get("current_password", "")),
                    str(body.get("new_password", "")),
                )
                self._send_json({"updated": True})
                return

            if path == "/api/restore":
                b64 = str(body.get("vault_base64", ""))
                pw = str(body.get("master_password", ""))
                if "," in b64 and b64.startswith("data:"):
                    b64 = b64.split(",", 1)[1]
                added = mgr.import_encrypted_blob(base64.b64decode(b64), pw)
                self._send_json({"imported": added})
                return

        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.UNAUTHORIZED)
            return

        self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_update()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_update()

    def _handle_update(self) -> None:
        if not self._require_auth():
            return
        path = urlparse(self.path).path
        m = re.fullmatch(r"/api/entries/([A-Za-z0-9-]+)", path)
        if not m:
            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
            return
        try:
            body = self._read_json()
            updated = self.server.manager.update_entry(m.group(1), body)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        if not updated:
            self._send_json({"error": "Entry not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._send_json(updated)

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._require_auth():
            return
        path = urlparse(self.path).path
        m = re.fullmatch(r"/api/entries/([A-Za-z0-9-]+)", path)
        if not m:
            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
            return
        if not self.server.manager.delete_entry(m.group(1)):
            self._send_json({"error": "Entry not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._send_json({"deleted": True})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8005,
    vault_path: str | Path = "data/vault.kf",
    auto_lock_seconds: int = 300,
    scrypt_n: int | None = None,
) -> VaultHTTPServer:
    kwargs: dict[str, Any] = {
        "vault_path": vault_path,
        "auto_lock_seconds": auto_lock_seconds,
    }
    if scrypt_n is not None:
        kwargs["scrypt_n"] = scrypt_n
    mgr = VaultManager(**kwargs)
    return VaultHTTPServer((host, port), manager=mgr)

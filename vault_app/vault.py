"""Encrypted vault manager with atomic file persistence, session tokens, and idle auto-lock."""

from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
import uuid
from typing import Any

from .crypto import (
    ARGON2_MEMORY,
    ARGON2_PARALLELISM,
    ARGON2_TIME,
    VAULT_CIPHER_SPEC,
    open_vault,
    seal_vault,
)
from .generator import audit_vault_entries, evaluate_strength
from .importers import parse_credentials_csv
from .totp import generate_totp, normalize_totp_secret

DEFAULT_CATEGORIES = ("Login", "Finance", "Work", "Social", "Developer", "Wi-Fi", "Secure Note")


def _now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


class VaultManager:
    """Manages an encrypted on-disk vault and an in-memory unlocked session with idle auto-lock."""

    def __init__(
        self,
        vault_path: str | Path = "data/vault.kf",
        *,
        auto_lock_seconds: int = 300,
        kdf_time_cost: int = ARGON2_TIME,
        kdf_memory_cost: int = ARGON2_MEMORY,
        kdf_parallelism: int = ARGON2_PARALLELISM,
    ) -> None:
        self.vault_path = Path(vault_path)
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self.auto_lock_seconds = max(30, int(auto_lock_seconds))
        self.kdf_time_cost = kdf_time_cost
        self.kdf_memory_cost = kdf_memory_cost
        self.kdf_parallelism = kdf_parallelism

        self._lock = threading.RLock()
        self._master_password: str | None = None
        self._data: dict[str, Any] | None = None
        self._session_token: str | None = None
        self._last_activity: float = 0.0

    def exists(self) -> bool:
        return self.vault_path.is_file()

    def _check_auto_lock(self) -> None:
        if self._data is not None and (time.monotonic() - self._last_activity) > self.auto_lock_seconds:
            self.lock()

    def is_unlocked(self) -> bool:
        with self._lock:
            self._check_auto_lock()
            return self._data is not None

    def verify_session(self, token: str | None) -> bool:
        with self._lock:
            self._check_auto_lock()
            if not self._session_token or not token:
                return False
            if secrets.compare_digest(self._session_token, token):
                self._last_activity = time.monotonic()
                return True
            return False

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._check_auto_lock()
            unlocked = self._data is not None
            remaining = (
                max(0, int(self.auto_lock_seconds - (time.monotonic() - self._last_activity)))
                if unlocked
                else 0
            )
            return {
                "initialized": self.exists(),
                "unlocked": unlocked,
                "auto_lock_seconds": self.auto_lock_seconds,
                "lock_in_seconds": remaining,
                "cipher_spec": VAULT_CIPHER_SPEC,
                "vault_path": str(self.vault_path),
            }

    def _atomic_save(self) -> None:
        assert self._data is not None and self._master_password is not None
        blob = seal_vault(
            self._data,
            self._master_password,
            time_cost=self.kdf_time_cost,
            memory_cost=self.kdf_memory_cost,
            parallelism=self.kdf_parallelism,
        )
        fd, tmp_name = tempfile.mkstemp(dir=str(self.vault_path.parent), prefix=".vault_", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, self.vault_path)
            os.chmod(self.vault_path, 0o600)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    # ── Lifecycle ───────────────────────────────────────────────────────────

    def initialize(self, master_password: str) -> str:
        if len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters long.")
        with self._lock:
            if self.exists():
                raise ValueError("Vault is already initialized. Please unlock it instead.")
            self._master_password = master_password
            self._data = {"version": 1, "created_at": _now_iso(), "entries": []}
            self._atomic_save()
            self._session_token = secrets.token_urlsafe(32)
            self._last_activity = time.monotonic()
            return self._session_token

    def unlock(self, master_password: str) -> str:
        with self._lock:
            if not self.exists():
                raise ValueError("Vault does not exist yet. Create a master password first.")
            blob = self.vault_path.read_bytes()
            data = open_vault(blob, master_password)
            if not isinstance(data.get("entries"), list):
                raise ValueError("Vault payload is malformed.")
            self._master_password = master_password
            self._data = data
            self._session_token = secrets.token_urlsafe(32)
            self._last_activity = time.monotonic()
            return self._session_token

    def lock(self) -> None:
        with self._lock:
            self._master_password = None
            self._data = None
            self._session_token = None
            self._last_activity = 0.0

    def change_master_password(self, current_password: str, new_password: str) -> None:
        if len(new_password) < 8:
            raise ValueError("New master password must be at least 8 characters long.")
        with self._lock:
            self._require_unlocked()
            assert self._master_password is not None
            if not secrets.compare_digest(current_password, self._master_password):
                raise ValueError("Current master password is incorrect.")
            self._master_password = new_password
            self._atomic_save()

    def export_encrypted_blob(self) -> bytes:
        with self._lock:
            self._require_unlocked()
            return self.vault_path.read_bytes()

    def import_encrypted_blob(self, blob: bytes, master_password: str) -> int:
        """Verify an encrypted backup blob with its password and merge entries into the active vault."""
        imported = open_vault(blob, master_password)
        inc_entries = imported.get("entries")
        if not isinstance(inc_entries, list):
            raise ValueError("Backup vault has no entries list.")
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            existing_ids = {e["id"] for e in self._data["entries"]}
            added = 0
            for item in inc_entries:
                if not isinstance(item, dict) or not item.get("title"):
                    continue
                entry = dict(item)
                if not entry.get("id") or entry["id"] in existing_ids:
                    entry["id"] = str(uuid.uuid4())
                existing_ids.add(entry["id"])
                self._data["entries"].append(entry)
                added += 1
            self._atomic_save()
            return added

    def import_csv_text(self, csv_text: str) -> dict[str, Any]:
        parsed = parse_credentials_csv(csv_text)
        now = _now_iso()
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            imported = 0
            for item in parsed["entries"]:
                entry = {
                    "id": str(uuid.uuid4()),
                    "title": item["title"],
                    "username": item["username"],
                    "password": item["password"],
                    "url": item["url"],
                    "category": item["category"],
                    "notes": item["notes"],
                    "totp_secret": item["totp_secret"],
                    "favorite": item["favorite"],
                    "created_at": now,
                    "updated_at": now,
                    "password_updated_at": now,
                }
                self._data["entries"].append(entry)
                imported += 1
            if imported > 0:
                self._atomic_save()
            return {
                "imported": imported,
                "skipped": parsed["skipped"],
                "format": parsed["format"],
            }

    def _require_unlocked(self) -> None:
        self._check_auto_lock()
        if self._data is None:
            raise PermissionError("Vault is locked.")
        self._last_activity = time.monotonic()

    # ── Entries CRUD ────────────────────────────────────────────────────────

    def _enrich_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        out = dict(entry)
        out["strength"] = evaluate_strength(entry.get("password", ""))
        if entry.get("totp_secret"):
            try:
                out["totp"] = generate_totp(entry["totp_secret"])
            except ValueError:
                out["totp"] = None
        else:
            out["totp"] = None
        return out

    def list_entries(
        self,
        *,
        search: str | None = None,
        category: str | None = None,
        favorites_only: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            items = list(self._data["entries"])

        if favorites_only:
            items = [e for e in items if e.get("favorite")]
        if category and category.lower() != "all":
            items = [e for e in items if e.get("category", "").lower() == category.lower()]
        if search and search.strip():
            q = search.strip().lower()
            items = [
                e
                for e in items
                if q in e.get("title", "").lower()
                or q in e.get("username", "").lower()
                or q in e.get("url", "").lower()
                or q in e.get("category", "").lower()
                or q in e.get("notes", "").lower()
            ]

        items.sort(key=lambda e: (not bool(e.get("favorite")), e.get("title", "").lower()))
        return [self._enrich_entry(e) for e in items]

    def get_entry(self, entry_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            for e in self._data["entries"]:
                if e["id"] == entry_id:
                    return self._enrich_entry(e)
            return None

    def create_entry(self, data: dict[str, Any]) -> dict[str, Any]:
        title = str(data.get("title", "")).strip()
        if not title:
            raise ValueError("Entry title is required.")
        totp_raw = str(data.get("totp_secret", "")).strip()
        totp_clean = normalize_totp_secret(totp_raw) if totp_raw else ""

        now = _now_iso()
        entry = {
            "id": str(uuid.uuid4()),
            "title": title,
            "username": str(data.get("username", "")).strip(),
            "password": str(data.get("password", "")),
            "url": str(data.get("url", "")).strip(),
            "category": str(data.get("category", "Login")).strip() or "Login",
            "notes": str(data.get("notes", "")).strip(),
            "totp_secret": totp_clean,
            "favorite": bool(data.get("favorite", False)),
            "created_at": now,
            "updated_at": now,
            "password_updated_at": now,
        }

        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            self._data["entries"].append(entry)
            self._atomic_save()
            return self._enrich_entry(entry)

    def update_entry(self, entry_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            for entry in self._data["entries"]:
                if entry["id"] != entry_id:
                    continue
                if "title" in data:
                    t = str(data["title"]).strip()
                    if not t:
                        raise ValueError("Entry title cannot be empty.")
                    entry["title"] = t
                if "username" in data:
                    entry["username"] = str(data["username"]).strip()
                if "password" in data:
                    new_pw = str(data["password"])
                    if new_pw != entry.get("password"):
                        entry["password_updated_at"] = _now_iso()
                    entry["password"] = new_pw
                if "url" in data:
                    entry["url"] = str(data["url"]).strip()
                if "category" in data:
                    entry["category"] = str(data["category"]).strip() or "Login"
                if "notes" in data:
                    entry["notes"] = str(data["notes"]).strip()
                if "totp_secret" in data:
                    raw = str(data["totp_secret"]).strip()
                    entry["totp_secret"] = normalize_totp_secret(raw) if raw else ""
                if "favorite" in data:
                    entry["favorite"] = bool(data["favorite"])
                entry["updated_at"] = _now_iso()
                self._atomic_save()
                return self._enrich_entry(entry)
            return None

    def delete_entry(self, entry_id: str) -> bool:
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            before = len(self._data["entries"])
            self._data["entries"] = [e for e in self._data["entries"] if e["id"] != entry_id]
            if len(self._data["entries"]) < before:
                self._atomic_save()
                return True
            return False

    def run_audit(self) -> dict[str, Any]:
        with self._lock:
            self._require_unlocked()
            assert self._data is not None
            return audit_vault_entries(self._data["entries"])

"""FastAPI localhost-only backend for KeyFort Swiss Vault."""

from __future__ import annotations

import base64
from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, Response

from .breach import check_password_breach
from .crypto import ARGON2_MEMORY, ARGON2_TIME
from .generator import evaluate_strength, generate_passphrase, generate_password
from .schemas import (
    BreachCheckRequest,
    ChangeMasterPasswordRequest,
    CsvImportRequest,
    EncryptedBackupImportRequest,
    EntryCreate,
    EntryUpdate,
    GenerateRequest,
    MasterPasswordRequest,
)
from .vault import DEFAULT_CATEGORIES, VaultManager

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    vault_path: str | Path | None = None,
    *,
    auto_lock_seconds: int = 300,
    kdf_time_cost: int | None = None,
    kdf_memory_cost: int | None = None,
) -> FastAPI:
    resolved_vault = Path(
        vault_path or os.environ.get("KEYFORT_VAULT", "data/vault.kf")
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.manager = VaultManager(
            vault_path=resolved_vault,
            auto_lock_seconds=auto_lock_seconds,
            kdf_time_cost=kdf_time_cost if kdf_time_cost is not None else ARGON2_TIME,
            kdf_memory_cost=kdf_memory_cost if kdf_memory_cost is not None else ARGON2_MEMORY,
        )
        try:
            yield
        finally:
            app.state.manager.lock()

    app = FastAPI(
        title="KeyFort Swiss Vault API",
        version="2.0.0",
        description="Localhost-only Argon2id + AES-256-GCM password manager with TOTP 2FA, CSV import, and HIBP breach check.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def no_store_api_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    def get_manager(request: Request) -> VaultManager:
        return request.app.state.manager

    def require_session(
        request: Request,
        x_vault_token: str | None = Header(default=None, alias="X-Vault-Token"),
    ) -> VaultManager:
        mgr = get_manager(request)
        if not mgr.verify_session(x_vault_token):
            raise HTTPException(
                status_code=401,
                detail="Vault is locked or session expired. Unlock to continue.",
            )
        return mgr

    # ── Static Assets ───────────────────────────────────────────────────────

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/styles.css", include_in_schema=False)
    def serve_css() -> FileResponse:
        return FileResponse(STATIC_DIR / "styles.css", media_type="text/css")

    @app.get("/app.js", include_in_schema=False)
    def serve_js() -> FileResponse:
        return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript")

    @app.get("/favicon.ico", include_in_schema=False)
    def serve_favicon() -> Response:
        return Response(status_code=204)

    # ── Public Status & Auth Gate ───────────────────────────────────────────

    @app.get("/api/health")
    def health(request: Request) -> dict[str, Any]:
        st = get_manager(request).status()
        return {"status": "ok", "initialized": st["initialized"], "unlocked": st["unlocked"]}

    @app.get("/api/status")
    def status(request: Request) -> dict[str, Any]:
        return {
            **get_manager(request).status(),
            "categories": list(DEFAULT_CATEGORIES),
        }

    @app.post("/api/init", status_code=201)
    def initialize_vault(payload: MasterPasswordRequest, request: Request) -> dict[str, Any]:
        mgr = get_manager(request)
        try:
            token = mgr.initialize(payload.master_password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"token": token, "status": mgr.status()}

    @app.post("/api/unlock")
    def unlock_vault(payload: MasterPasswordRequest, request: Request) -> dict[str, Any]:
        mgr = get_manager(request)
        try:
            token = mgr.unlock(payload.master_password)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return {"token": token, "status": mgr.status()}

    @app.post("/api/lock")
    def lock_vault(request: Request) -> dict[str, Any]:
        mgr = get_manager(request)
        mgr.lock()
        return {"status": mgr.status()}

    @app.post("/api/master-password")
    def rotate_master_password(
        payload: ChangeMasterPasswordRequest,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            mgr.change_master_password(payload.current_password, payload.new_password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"updated": True}

    # ── Entries CRUD ────────────────────────────────────────────────────────

    @app.get("/api/entries")
    def list_entries(
        q: str | None = Query(None),
        category: str | None = Query(None),
        favorites: bool = Query(False),
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        entries = mgr.list_entries(search=q, category=category, favorites_only=favorites)
        return {"entries": entries, "status": mgr.status()}

    @app.post("/api/entries", status_code=201)
    def create_entry(
        payload: EntryCreate,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            return mgr.create_entry(payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/entries/{entry_id}")
    def get_entry(
        entry_id: str,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        entry = mgr.get_entry(entry_id)
        if not entry:
            raise HTTPException(status_code=404, detail="Entry not found.")
        return entry

    @app.patch("/api/entries/{entry_id}")
    def update_entry(
        entry_id: str,
        payload: EntryUpdate,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            updated = mgr.update_entry(entry_id, payload.model_dump(exclude_unset=True))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not updated:
            raise HTTPException(status_code=404, detail="Entry not found.")
        return updated

    @app.delete("/api/entries/{entry_id}")
    def delete_entry(
        entry_id: str,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        if not mgr.delete_entry(entry_id):
            raise HTTPException(status_code=404, detail="Entry not found.")
        return {"deleted": True, "id": entry_id}

    # ── Generator, Audit, Breach Check, Importers, Backup ───────────────────

    @app.post("/api/generate")
    def generate_secret(payload: GenerateRequest) -> dict[str, Any]:
        if payload.mode == "passphrase":
            secret = generate_passphrase(
                words=payload.words,
                separator=payload.separator,
                capitalize=payload.capitalize,
                include_number=payload.include_number,
            )
        else:
            secret = generate_password(
                length=payload.length,
                use_upper=payload.use_upper,
                use_lower=payload.use_lower,
                use_digits=payload.use_digits,
                use_symbols=payload.use_symbols,
                exclude_ambiguous=payload.exclude_ambiguous,
            )
        return {"password": secret, "strength": evaluate_strength(secret)}

    @app.get("/api/audit")
    def audit_vault(mgr: VaultManager = Depends(require_session)) -> dict[str, Any]:
        return mgr.run_audit()

    @app.post("/api/breach-check")
    def breach_check(
        payload: BreachCheckRequest,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        target_pw = payload.password
        if payload.entry_id:
            entry = mgr.get_entry(payload.entry_id)
            if not entry:
                raise HTTPException(status_code=404, detail="Entry not found.")
            target_pw = entry.get("password", "")
        if target_pw is None:
            raise HTTPException(status_code=400, detail="Provide 'password' or 'entry_id'.")
        return check_password_breach(target_pw)

    @app.post("/api/import/csv")
    def import_csv(
        payload: CsvImportRequest,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            return mgr.import_csv_text(payload.csv_text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/import/csv-file")
    async def import_csv_file(
        file: UploadFile = File(...),
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        raw = await file.read()
        try:
            text = raw.decode("utf-8", errors="replace")
            return mgr.import_csv_text(text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/backup/export")
    def export_backup(mgr: VaultManager = Depends(require_session)) -> Response:
        blob = mgr.export_encrypted_blob()
        return Response(
            content=blob,
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="keyfort-backup.kf"'},
        )

    @app.post("/api/backup/import")
    def import_backup(
        payload: EncryptedBackupImportRequest,
        mgr: VaultManager = Depends(require_session),
    ) -> dict[str, Any]:
        try:
            blob = base64.b64decode(payload.blob_base64)
            added = mgr.import_encrypted_blob(blob, payload.master_password)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"imported": added}

    return app

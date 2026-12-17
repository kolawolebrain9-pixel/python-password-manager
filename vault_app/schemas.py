"""Pydantic v2 request schemas for KeyFort Vault API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class MasterPasswordRequest(BaseModel):
    master_password: str = Field(..., min_length=1, max_length=256)


class ChangeMasterPasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=256)


class EntryCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=160)
    username: str = Field("", max_length=256)
    password: str = Field("", max_length=1024)
    url: str = Field("", max_length=2048)
    category: str = Field("Login", max_length=64)
    notes: str = Field("", max_length=8192)
    totp_secret: str = Field("", max_length=512)
    favorite: bool = False


class EntryUpdate(BaseModel):
    title: str | None = Field(None, min_length=1, max_length=160)
    username: str | None = Field(None, max_length=256)
    password: str | None = Field(None, max_length=1024)
    url: str | None = Field(None, max_length=2048)
    category: str | None = Field(None, max_length=64)
    notes: str | None = Field(None, max_length=8192)
    totp_secret: str | None = Field(None, max_length=512)
    favorite: bool | None = None


class GenerateRequest(BaseModel):
    mode: Literal["password", "passphrase"] = "password"
    length: int = Field(20, ge=8, le=128)
    words: int = Field(4, ge=3, le=10)
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False
    separator: str = Field("-", max_length=4)
    capitalize: bool = True
    include_number: bool = True


class BreachCheckRequest(BaseModel):
    password: str | None = Field(None, max_length=1024)
    entry_id: str | None = Field(None, max_length=128)


class CsvImportRequest(BaseModel):
    csv_text: str = Field(..., min_length=1)


class EncryptedBackupImportRequest(BaseModel):
    blob_base64: str = Field(..., min_length=1)
    master_password: str = Field(..., min_length=1, max_length=256)

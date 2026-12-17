"""Credential CSV importers for Chrome/Edge/Brave, Bitwarden, and Generic exports."""

from __future__ import annotations

import csv
import io
from typing import Any

from .totp import normalize_totp_secret


def _norm_row(row: dict[str | None, str | None]) -> dict[str, str]:
    return {
        str(k).strip().lower(): (v or "").strip()
        for k, v in row.items()
        if k is not None
    }


def _detect_format(headers: set[str]) -> str:
    if {"login_uri", "login_username", "login_password"} & headers:
        return "bitwarden"
    if {"name", "url", "username", "password"}.issubset(headers):
        return "chrome"
    if {"title", "password"} & headers or {"url", "username", "password"} & headers:
        return "generic"
    raise ValueError(
        "Unrecognized CSV format. Expected Chrome (name,url,username,password,note) "
        "or Bitwarden (name,login_uri,login_username,login_password) columns."
    )


def parse_credentials_csv(csv_text: str) -> dict[str, Any]:
    """Parse browser/password-manager CSV exports into normalized KeyFort entries."""
    clean_text = csv_text.lstrip("\ufeff").strip()
    if not clean_text:
        raise ValueError("CSV input is empty.")

    reader = csv.DictReader(io.StringIO(clean_text))
    if not reader.fieldnames:
        raise ValueError("CSV header row is missing.")

    headers = {h.strip().lower() for h in reader.fieldnames if h and h.strip()}
    fmt = _detect_format(headers)

    entries: list[dict[str, Any]] = []
    skipped = 0

    for raw_row in reader:
        row = _norm_row(raw_row)
        if fmt == "bitwarden":
            item_type = row.get("type", "login").lower()
            title = row.get("name", "")
            url = row.get("login_uri", "")
            username = row.get("login_username", "")
            password = row.get("login_password", "")
            notes = row.get("notes", "")
            category = row.get("folder", "") or ("Secure Note" if item_type == "note" else "Login")
            favorite = row.get("favorite", "").lower() in ("1", "true", "yes")
            raw_totp = row.get("login_totp", "")
        elif fmt == "chrome":
            title = row.get("name", "") or row.get("url", "")
            url = row.get("url", "")
            username = row.get("username", "")
            password = row.get("password", "")
            notes = row.get("note", "") or row.get("notes", "")
            category = "Login"
            favorite = False
            raw_totp = ""
        else:
            title = row.get("title", "") or row.get("name", "") or row.get("url", "")
            url = row.get("url", "")
            username = row.get("username", "")
            password = row.get("password", "")
            notes = row.get("notes", "") or row.get("note", "")
            category = row.get("category", "") or "Login"
            favorite = row.get("favorite", "").lower() in ("1", "true", "yes")
            raw_totp = row.get("otpauth", "") or row.get("totp", "") or row.get("totp_secret", "")

        if not title and not username and not password:
            skipped += 1
            continue

        totp_clean = ""
        if raw_totp:
            try:
                totp_clean = normalize_totp_secret(raw_totp)
            except ValueError:
                totp_clean = ""

        entries.append(
            {
                "title": title or "Imported Entry",
                "username": username,
                "password": password,
                "url": url,
                "category": category,
                "notes": notes,
                "totp_secret": totp_clean,
                "favorite": favorite,
            }
        )

    return {"format": fmt, "entries": entries, "skipped": skipped}

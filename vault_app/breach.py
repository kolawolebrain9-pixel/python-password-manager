"""Privacy-preserving Have I Been Pwned k-Anonymity breach check."""

from __future__ import annotations

import hashlib
from typing import Any

import httpx

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"


def check_password_breach(
    password: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Query HIBP range API using only the first 5 hex chars of the SHA-1 hash."""
    if not password:
        return {
            "checked": True,
            "offline": False,
            "breached": False,
            "pwned_count": 0,
            "prefix": "",
        }

    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]

    try:
        if client is not None:
            resp = client.get(
                f"{HIBP_RANGE_URL}{prefix}",
                headers={"Add-Padding": "true", "User-Agent": "KeyFortVault/2.0"},
            )
            resp.raise_for_status()
            body = resp.text
        else:
            with httpx.Client(timeout=4.0) as local_client:
                resp = local_client.get(
                    f"{HIBP_RANGE_URL}{prefix}",
                    headers={"Add-Padding": "true", "User-Agent": "KeyFortVault/2.0"},
                )
                resp.raise_for_status()
                body = resp.text
    except Exception as exc:  # noqa: BLE001
        return {
            "checked": False,
            "offline": True,
            "breached": False,
            "pwned_count": None,
            "prefix": prefix,
            "error": f"Unable to reach HIBP range service ({type(exc).__name__}).",
        }

    pwned_count = 0
    for line in body.splitlines():
        if ":" not in line:
            continue
        candidate_suffix, count_str = line.split(":", 1)
        if candidate_suffix.strip().upper() == suffix:
            pwned_count = int(count_str.strip())
            break

    return {
        "checked": True,
        "offline": False,
        "breached": pwned_count > 0,
        "pwned_count": pwned_count,
        "prefix": prefix,
    }

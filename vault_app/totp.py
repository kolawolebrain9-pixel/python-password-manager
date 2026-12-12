"""Pure-Python RFC 6238 TOTP (2FA Authenticator) generator and otpauth:// URI parser."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Any
from urllib.parse import parse_qs, urlparse


def normalize_totp_secret(raw: str) -> str:
    """Accept either a Base32 secret or an otpauth://totp/... URI and return cleaned Base32."""
    val = raw.strip()
    if not val:
        return ""
    if val.lower().startswith("otpauth://"):
        parsed = urlparse(val)
        params = parse_qs(parsed.query)
        val = (params.get("secret") or [""])[0]
    cleaned = "".join(val.upper().split()).replace("-", "")
    # Validate Base32
    padded = cleaned + "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        base64.b32decode(padded, casefold=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Invalid Base32 TOTP secret.") from exc
    return cleaned


def generate_totp(
    secret: str,
    *,
    period: int = 30,
    digits: int = 6,
    for_time: float | None = None,
) -> dict[str, Any]:
    """Compute the current RFC 6238 TOTP code and remaining seconds in the period."""
    cleaned = normalize_totp_secret(secret)
    if not cleaned:
        raise ValueError("TOTP secret cannot be empty.")

    padded = cleaned + "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)

    now = time.time() if for_time is None else float(for_time)
    counter = int(now // period)
    remaining = int(period - (now % period))

    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10**digits)).zfill(digits)

    return {
        "code": code,
        "remaining": remaining,
        "period": period,
    }

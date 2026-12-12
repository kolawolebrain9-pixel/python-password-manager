"""Cryptographic password & passphrase generator, entropy scorer, and security health audit."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
import math
import secrets
import string
from typing import Any

AMBIGUOUS_CHARS = set("Il1O0o")

WORDLIST = [
    "amber", "anchor", "atlas", "aurora", "badger", "bamboo", "beacon", "breeze",
    "canyon", "carbon", "cedar", "cipher", "cobalt", "comet", "compass", "copper",
    "coral", "cosmos", "crimson", "crystal", "cypress", "delta", "dynamo", "eclipse",
    "ember", "emerald", "falcon", "fjord", "flint", "forest", "galaxy", "garnet",
    "glacier", "granite", "harbor", "horizon", "indigo", "island", "ivory", "jasper",
    "juniper", "kestrel", "lagoon", "lantern", "laurel", "lotus", "magnet", "maple",
    "marble", "meadow", "mercury", "meteor", "mirage", "monarch", "nebula", "nectar",
    "nimbus", "obsidian", "ocean", "olive", "onyx", "opal", "orbit", "orchid",
    "osprey", "panther", "pebble", "phoenix", "pioneer", "planet", "plasma", "prism",
    "pulsar", "quartz", "quiver", "raven", "redwood", "river", "rocket", "saffron",
    "sapphire", "saturn", "sequoia", "shadow", "sierra", "silver", "solstice", "spark",
    "sphinx", "spruce", "stellar", "summit", "tempest", "thistle", "timber", "titan",
    "topaz", "tundra", "umbra", "valiant", "velvet", "vertex", "voyager", "willow",
    "zephyr", "zenith",
]


def generate_password(
    *,
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    length = max(8, min(128, int(length)))
    pools: list[str] = []
    for enabled, chars in (
        (use_upper, string.ascii_uppercase),
        (use_lower, string.ascii_lowercase),
        (use_digits, string.digits),
        (use_symbols, "!@#$%^&*()-_=+[]{}:;,.?"),
    ):
        if enabled:
            filtered = "".join(c for c in chars if not (exclude_ambiguous and c in AMBIGUOUS_CHARS))
            if filtered:
                pools.append(filtered)

    if not pools:
        pools = [string.ascii_lowercase + string.digits]

    combined = "".join(pools)
    # Guarantee at least one character from each enabled pool
    result = [secrets.choice(p) for p in pools]
    while len(result) < length:
        result.append(secrets.choice(combined))

    # Cryptographic Fisher-Yates shuffle
    for i in range(len(result) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        result[i], result[j] = result[j], result[i]

    return "".join(result)


def generate_passphrase(
    *,
    words: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> str:
    count = max(3, min(10, int(words)))
    chosen = [secrets.choice(WORDLIST) for _ in range(count)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    if include_number:
        idx = secrets.randbelow(count)
        chosen[idx] = f"{chosen[idx]}{secrets.randbelow(90) + 10}"
    return separator.join(chosen)


COMMON_WEAK_SUBSTRINGS = (
    "password", "qwerty", "123456", "admin", "letmein", "welcome", "iloveyou", "abc123", "passw0rd",
)


def evaluate_strength(password: str) -> dict[str, Any]:
    """Estimate entropy in bits (with common-pattern penalties) and assign a strength grade."""
    if not password:
        return {"entropy_bits": 0.0, "score": 0, "label": "Empty"}

    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(not c.isalnum() for c in password):
        pool_size += 32

    pool_size = max(pool_size, 1)
    bits = round(len(password) * math.log2(pool_size), 1)
    # Penalize low unique-character ratio (e.g. "aaaaaaaaaaaa")
    unique_ratio = len(set(password)) / len(password)
    if unique_ratio < 0.45:
        bits = round(bits * unique_ratio * 1.4, 1)
    # Penalize well-known dictionary/leaked password patterns
    low = password.lower()
    if any(pat in low for pat in COMMON_WEAK_SUBSTRINGS):
        bits = min(bits, 28.0)

    if bits < 36:
        label, score = "Weak", 20
    elif bits < 52:
        label, score = "Fair", 45
    elif bits < 70:
        label, score = "Good", 70
    elif bits < 95:
        label, score = "Strong", 88
    else:
        label, score = "Vault-Grade", 100

    return {"entropy_bits": bits, "score": score, "label": label}


def audit_vault_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Run a security health audit across all vault entries."""
    pw_counts = Counter(e.get("password", "") for e in entries if e.get("password"))
    stale_cutoff = datetime.now() - timedelta(days=180)

    weak: list[dict[str, Any]] = []
    reused: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    no_2fa: list[dict[str, Any]] = []

    for e in entries:
        pw = e.get("password", "")
        strength = evaluate_strength(pw)
        if strength["entropy_bits"] < 52:
            weak.append(
                {
                    "id": e["id"],
                    "title": e["title"],
                    "username": e.get("username", ""),
                    "entropy_bits": strength["entropy_bits"],
                    "label": strength["label"],
                }
            )
        if pw and pw_counts[pw] > 1:
            reused.append(
                {
                    "id": e["id"],
                    "title": e["title"],
                    "username": e.get("username", ""),
                    "reuse_count": pw_counts[pw],
                }
            )
        updated_str = e.get("password_updated_at") or e.get("updated_at") or ""
        if updated_str:
            try:
                if datetime.fromisoformat(updated_str) < stale_cutoff:
                    stale.append(
                        {"id": e["id"], "title": e["title"], "updated_at": updated_str}
                    )
            except ValueError:
                pass
        if not e.get("totp_secret"):
            no_2fa.append({"id": e["id"], "title": e["title"]})

    total = len(entries)
    if total == 0:
        overall = 100
    else:
        penalties = (len(weak) * 20) + (len(reused) * 18) + (len(stale) * 8)
        overall = max(0, min(100, round(100 - (penalties / total) * 1.4)))

    return {
        "overall_score": overall,
        "total_entries": total,
        "weak_count": len(weak),
        "reused_count": len(reused),
        "stale_count": len(stale),
        "with_2fa_count": total - len(no_2fa),
        "weak": weak,
        "reused": reused,
        "stale": stale,
        "no_2fa": no_2fa,
    }

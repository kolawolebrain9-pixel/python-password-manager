#!/usr/bin/env python3
"""Unified Local Web UI + CLI entry point for KeyFort Swiss Vault."""

from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys
import threading
import webbrowser


def _ensure_venv() -> None:
    try:
        import argon2  # noqa: F401
        import cryptography  # noqa: F401
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        return
    except ImportError:
        venv_python = Path(__file__).resolve().parent / ".venv" / "bin" / "python"
        if venv_python.exists() and Path(sys.executable).resolve() != venv_python.resolve():
            os.execv(str(venv_python), [str(venv_python), *sys.argv])
        raise


def _prompt_master(prompt_text: str = "Master password: ") -> str:
    pw = getpass.getpass(prompt_text)
    if not pw:
        raise ValueError("Master password cannot be empty.")
    return pw


def cmd_web(args: argparse.Namespace) -> int:
    _ensure_venv()
    import uvicorn
    from vault_app.api import create_app

    url = f"http://127.0.0.1:{args.port}"
    print(f"KeyFort Swiss Vault running locally at {url} (Docs: {url}/docs, vault: {args.vault})")
    if not args.no_browser:
        threading.Timer(0.9, lambda: webbrowser.open(url)).start()

    # Strictly bind to loopback 127.0.0.1
    app = create_app(vault_path=args.vault, auto_lock_seconds=args.auto_lock)
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    _ensure_venv()
    from vault_app.generator import evaluate_strength, generate_passphrase, generate_password

    if args.passphrase:
        pw = generate_passphrase(words=args.words)
    else:
        pw = generate_password(
            length=args.length,
            use_symbols=not args.no_symbols,
            exclude_ambiguous=args.no_ambiguous,
        )
    st = evaluate_strength(pw)
    print(f"{pw}\nStrength: {st['label']} ({st['entropy_bits']} bits)")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    _ensure_venv()
    from vault_app.vault import VaultManager

    mgr = VaultManager(args.vault)
    pw1 = _prompt_master("Create Master Password (min 8 chars): ")
    pw2 = _prompt_master("Confirm Master Password: ")
    if pw1 != pw2:
        raise ValueError("Passwords do not match.")
    mgr.initialize(pw1)
    print(f"Encrypted Argon2id + AES-256-GCM vault created at {args.vault}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    _ensure_venv()
    from vault_app.vault import VaultManager

    mgr = VaultManager(args.vault)
    mgr.unlock(_prompt_master())
    entries = mgr.list_entries(search=args.search)
    if not entries:
        print("Vault is empty.")
        return 0
    for e in entries:
        totp_str = f" | 2FA: {e['totp']['code']} ({e['totp']['remaining']}s)" if e.get("totp") else ""
        print(f"- [{e['category']}] {e['title']} ({e['username'] or 'no user'}){totp_str}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    _ensure_venv()
    from vault_app.vault import VaultManager

    mgr = VaultManager(args.vault)
    mgr.unlock(_prompt_master())
    print(json.dumps(mgr.run_audit(), indent=2))
    return 0


def cmd_totp(args: argparse.Namespace) -> int:
    _ensure_venv()
    from vault_app.totp import generate_totp

    res = generate_totp(args.secret)
    print(f"{res['code']} (expires in {res['remaining']}s)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="KeyFort — Localhost Argon2id + AES-256-GCM Password Manager."
    )
    parser.add_argument("--vault", default="data/vault.kf", help="Path to encrypted vault file.")
    sub = parser.add_subparsers(dest="command")

    p_web = sub.add_parser("web", help="Launch the localhost-only Web UI.")
    p_web.add_argument("--port", type=int, default=8005)
    p_web.add_argument("--auto-lock", type=int, default=300, help="Idle auto-lock seconds.")
    p_web.add_argument("--no-browser", action="store_true")
    p_web.set_defaults(func=cmd_web)

    p_gen = sub.add_parser("generate", help="Generate a cryptographic password or passphrase.")
    p_gen.add_argument("--length", type=int, default=20)
    p_gen.add_argument("--passphrase", action="store_true")
    p_gen.add_argument("--words", type=int, default=4)
    p_gen.add_argument("--no-symbols", action="store_true")
    p_gen.add_argument("--no-ambiguous", action="store_true")
    p_gen.set_defaults(func=cmd_generate)

    p_init = sub.add_parser("init", help="Initialize a new encrypted vault from CLI.")
    p_init.set_defaults(func=cmd_init)

    p_list = sub.add_parser("list", help="List entries in the encrypted vault.")
    p_list.add_argument("--search", default=None)
    p_list.set_defaults(func=cmd_list)

    p_audit = sub.add_parser("audit", help="Run a security health audit on your vault.")
    p_audit.set_defaults(func=cmd_audit)

    p_totp = sub.add_parser("totp", help="Generate a live 2FA TOTP code from a Base32 secret or URI.")
    p_totp.add_argument("secret")
    p_totp.set_defaults(func=cmd_totp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        args = parser.parse_args(["web"])
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

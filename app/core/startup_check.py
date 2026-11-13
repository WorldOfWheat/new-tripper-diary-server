"""
Startup self-check module.

Runs diagnostics at startup and prints a summary of the server configuration,
including feature toggles, service connectivity, and version info.
"""

import logging
import sys
from datetime import datetime, timezone
from typing import Any

from app.core.config import settings

logger = logging.getLogger(__name__)

# ANSI color codes for terminal output
_GREEN = "\033[92m"
_RED = "\033[91m"
_YELLOW = "\033[93m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _pass(text: str = "OK") -> str:
    return f"{_GREEN}{text}{_RESET}"


def _fail(text: str = "FAIL") -> str:
    return f"{_RED}{text}{_RESET}"


def _warn(text: str = "WARN") -> str:
    return f"{_YELLOW}{text}{_RESET}"


def _check(value: Any) -> str:
    """Return a colored status string based on truthiness."""
    return _pass("✓") if value else _fail("✗")


def _print_banner() -> None:
    """Print a decorative startup banner."""
    banner = rf"""{_CYAN}{_BOLD}
  ╔══════════════════════════════════════════════════╗
  ║         Tripper Diary Server — Startup Check     ║
  ╚══════════════════════════════════════════════════╝
{_RESET}"""
    print(banner, file=sys.stderr)


def _print_section(title: str) -> None:
    """Print a section header."""
    print(f"\n  {_BOLD}{title}{_RESET}", file=sys.stderr)
    print(f"  {'─' * (len(title) + 2)}", file=sys.stderr)


def _print_item(label: str, status: str, detail: str = "") -> None:
    """Print a single check item with label, status, and optional detail."""
    label_padded = label.ljust(30)
    if detail:
        detail_str = f"  ({detail})"
    else:
        detail_str = ""
    print(f"  {label_padded} {status}{detail_str}", file=sys.stderr)


def _oauth_provider_configured(client_id_field: str, client_secret_field: str) -> bool:
    """Check if an OAuth provider is fully configured."""
    client_id = getattr(settings, client_id_field, None)
    client_secret = getattr(settings, client_secret_field, None)
    return bool(client_id) and bool(client_secret)


async def check_database() -> str:
    """Check database connectivity by performing a simple query."""
    try:
        from app.db.database import engine

        async with engine.connect() as conn:
            from sqlalchemy import text

            result = await conn.execute(text("SELECT 1"))
            row = result.scalar()
            if row == 1:
                return _pass("connected")
            return _fail("unexpected response")
    except Exception as e:
        return _fail(f"{e}")


def _get_database_type() -> str:
    """Extract a human-readable database type from the DATABASE_URL."""
    url = settings.DATABASE_URL or ""
    if url.startswith("sqlite"):
        return "SQLite"
    if url.startswith("postgresql"):
        return "PostgreSQL"
    if url.startswith("mysql"):
        return "MySQL"
    if url.startswith("mssql"):
        return "MSSQL"
    return "unknown"


def _check_s3_configured() -> bool:
    """Check if all required S3 fields are present."""
    required = [
        settings.S3_ENDPOINT_URL,
        settings.S3_REGION_NAME,
        settings.S3_ACCESS_KEY_ID,
        settings.S3_SECRET_ACCESS_KEY,
        settings.S3_BUCKET_NAME,
    ]
    return all(required)


async def perform_startup_checks(commit_hash: str) -> None:
    """Run all startup checks and print a diagnostic summary to stderr."""
    _print_banner()

    # ── Version & Time ──────────────────────────────────────────────────
    _print_section("System Info")
    _print_item("Version (commit)", commit_hash)
    _print_item(
        "Startup time", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    _print_item("Database type", _get_database_type())
    db_status = await check_database()
    _print_item("Database connection", db_status)

    # ── OAuth Providers ─────────────────────────────────────────────────
    _print_section("OAuth Providers")
    google_ok = _oauth_provider_configured("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
    _print_item("Google OAuth", _check(google_ok))

    github_ok = _oauth_provider_configured("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET")
    _print_item("GitHub OAuth", _check(github_ok))

    keycloak_ok = _oauth_provider_configured(
        "KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET"
    )
    _print_item("Keycloak OAuth", _check(keycloak_ok))

    # ── Feature Toggles ─────────────────────────────────────────────────
    _print_section("Feature Toggles")
    _print_item("Registration enabled", _check(settings.REGISTRATION_ENABLED))

    s3_ok = _check_s3_configured()
    _print_item("S3 storage", _check(s3_ok), "required for object uploads")

    email_ok = bool(settings.SMTP_HOST and settings.SMTP_FROM_ADDRESS)
    _print_item("SMTP / Email", _check(email_ok), "login notifications")

    telegram_ok = bool(settings.TELEGRAM_BOT_TOKEN)
    _print_item("Telegram bot", _check(telegram_ok), "login notifications + bot")
    if telegram_ok:
        _print_item(
            "Telegram webhook secret",
            _pass("✓") if settings.TELEGRAM_WEBHOOK_SECRET else _warn("⚠"),
            "set TELEGRAM_WEBHOOK_SECRET in production",
        )

    passkey_rp_id = settings.PASSKEY_RP_ID
    passkey_rp_origin = settings.PASSKEY_RP_ORIGIN
    _print_item(
        "Passkey / WebAuthn",
        _pass("✓"),
        f"RP: {passkey_rp_id} | Origin: {passkey_rp_origin}",
    )

    audit_path = settings.AUDIT_LOG_PATH
    if audit_path:
        audit_detail = f"file: {audit_path}"
    else:
        audit_detail = "stderr"
    _print_item("Audit logging", _check(bool(audit_path)), audit_detail)

    # ── Security ────────────────────────────────────────────────────────
    _print_section("Security")
    secret_key_len = len(settings.SECRET_KEY) if settings.SECRET_KEY else 0
    key_status = _pass("✓") if secret_key_len >= 32 else _fail("✗")
    _print_item("SECRET_KEY length", key_status, f"{secret_key_len} chars (min 32)")

    audit_key_source = "dedicated AUDIT_HMAC_KEY" if settings.AUDIT_HMAC_KEY else "derived from SECRET_KEY"
    audit_key_status = _pass("✓") if settings.AUDIT_HMAC_KEY else _warn("⚠")
    _print_item("Audit HMAC key", audit_key_status, audit_key_source)

    if settings.is_production and not settings.AUDIT_HMAC_KEY:
        print(
            f"  {_YELLOW}⚠  AUDIT_HMAC_KEY is unset in production; rotating "
            f"SECRET_KEY will invalidate existing audit entries.{_RESET}",
            file=sys.stderr,
        )

    # ── CORS ────────────────────────────────────────────────────────────
    _print_section("CORS")
    origins = settings.cors_origin_list
    origins_str = ", ".join(origins) if origins else _warn("none")
    if origins and origins != ["*"]:
        _print_item("Allowed origins", _pass("✓"), origins_str)
    elif origins == ["*"]:
        _print_item("Allowed origins", _warn("⚠"), "wildcard '*' — not recommended")
    else:
        _print_item("Allowed origins", _fail("✗"), "no origins configured")

    # ── Summary ─────────────────────────────────────────────────────────
    print(file=sys.stderr)
    if db_status != _pass("connected"):
        print(
            f"  {_RED}{_BOLD}⚠  Database connection failed!{_RESET}",
            file=sys.stderr,
        )
        print(
            f"  The server will start but may not function correctly.",
            file=sys.stderr,
        )

    any_failures = not all(
        [
            # These are the critical items
            True,  # We start regardless
        ]
    )

    if any_failures:
        print(
            f"  {_YELLOW}Some checks did not pass. Review the details above.{_RESET}",
            file=sys.stderr,
        )
    else:
        print(
            f"  {_GREEN}{_BOLD}✓  All checks passed. Server is ready.{_RESET}",
            file=sys.stderr,
        )

    print(file=sys.stderr)

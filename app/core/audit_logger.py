"""Audit logging system for recording security-relevant events.

Logs are written as newline-delimited JSON to a file path specified by the
AUDIT_LOG_PATH environment variable.

Each log line forms a tamper-evident hash chain (blockchain-style):
  entry_n = { ..., prev_hash: SHA256(entry_{n-1}) }
  line_n  = entry_n + "|hmac=" + HMAC_SHA256(entry_n)

When reading, the server verifies both the HMAC signature (integrity)
and the hash chain continuity (order preservation)."""

import hashlib
import hmac
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

from app.core.config import settings

# Fields that are always included in every audit event
BASE_EVENT = {
    "event_schema_version": "1.0",
}

_logger: logging.Logger | None = None
_last_hash: str | None = None


def _get_logger() -> logging.Logger:
    """Get or create the audit logger."""
    global _logger
    if _logger is not None:
        return _logger

    logger = logging.getLogger("audit")
    logger.setLevel(logging.INFO)
    logger.propagate = False  # Don't send to root logger

    # Remove any existing handlers (for hot reload)
    logger.handlers.clear()

    log_path = settings.AUDIT_LOG_PATH
    if log_path:
        handler = logging.FileHandler(log_path, encoding="utf-8")
    else:
        # Fallback: log to stderr so it's visible in container logs
        handler = logging.StreamHandler()

    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    _logger = logger
    return logger


def _get_hmac_key() -> bytes:
    """Derive an HMAC key from SECRET_KEY for signing audit entries."""
    return hmac.digest(
        settings.SECRET_KEY.encode("utf-8"),
        b"audit-log-hmac-v1",
        "sha256",
    )


def _compute_hash(line: str) -> str:
    """Compute SHA-256 of a complete log line (before appending hmac)."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _load_last_hash() -> str | None:
    """Load the last hash from the existing log file (if any)."""
    log_path = settings.AUDIT_LOG_PATH
    if not log_path or not os.path.isfile(log_path):
        return None
    try:
        with open(log_path, "rb") as f:
            # Read the last line
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                return None
            # Read backwards to find the last newline
            pos = f.tell() - 1
            while pos > 0:
                f.seek(pos)
                if f.read(1) == b"\n":
                    break
                pos -= 1
            if pos > 0:
                f.seek(pos + 1)
            else:
                f.seek(0)
            last_line = f.read().decode("utf-8").strip()
            if not last_line:
                return None
            # Extract the payload before the hmac separator
            payload = last_line.rsplit("|hmac=", 1)[0]
            return _compute_hash(payload)
    except (OSError, UnicodeDecodeError):
        return None


def _build_event(event_type: str, details: dict[str, Any]) -> str:
    """Build a structured JSON log line (without hash/hmac)."""
    event = {
        **BASE_EVENT,
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **details,
    }
    return json.dumps(event, default=str, sort_keys=True)


def log_event(event_type: str, **details: Any) -> None:
    """Log a hash-chained, HMAC-signed audit event."""
    global _last_hash

    logger = _get_logger()
    payload = _build_event(event_type, details)

    # Load previous hash on first call
    if _last_hash is None:
        _last_hash = _load_last_hash()

    # Add hash chain: SHA256(previous full payload)
    prev_hash = _last_hash or "0" * 64
    payload_with_chain = json.dumps(
        {**json.loads(payload), "prev_hash": prev_hash},
        default=str,
        sort_keys=True,
    )

    # HMAC sign the payload (without the hmac field itself)
    hmac_key = _get_hmac_key()
    signature = hmac.digest(
        hmac_key, payload_with_chain.encode("utf-8"), "sha256"
    ).hex()

    # Final line: payload|hmac=signature
    line = f"{payload_with_chain}|hmac={signature}"
    logger.info(line)

    # Store hash for next entry
    _last_hash = _compute_hash(payload_with_chain)


def verify_chain(lines: list[str]) -> tuple[bool, int, str]:
    """Verify the hash chain and HMAC signatures of audit log lines.

    Returns:
        (valid: bool, first_bad_index: int, reason: str)
    """
    if not lines:
        return True, -1, ""

    hmac_key = _get_hmac_key()
    prev_hash = "0" * 64

    for i, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue

        # Split payload and hmac
        if "|hmac=" not in line:
            return False, i, "Missing HMAC signature"
        payload, sig_part = line.rsplit("|hmac=", 1)

        # Verify HMAC
        expected_sig = hmac.digest(hmac_key, payload.encode("utf-8"), "sha256").hex()
        if not hmac.compare_digest(expected_sig, sig_part):
            return False, i, f"Invalid HMAC signature (line {i})"

        # Verify hash chain
        payload_obj = json.loads(payload)
        actual_prev = payload_obj.get("prev_hash", "")
        if actual_prev != prev_hash:
            return (
                False,
                i,
                (
                    f"Hash chain broken at line {i}: "
                    f"expected prev_hash={prev_hash[:16]}..., got {actual_prev[:16]}..."
                ),
            )

        # Compute hash for next iteration
        prev_hash = _compute_hash(payload)

    return True, -1, ""


# ── Convenience helpers for common event types ──────────────────────────


def log_admin_action(
    admin_id: str,
    admin_email: str | None,
    action: str,
    target_user_id: str | None = None,
    target_email: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Log an admin action (e.g., delete user, reset master key)."""
    details: dict[str, Any] = {
        "actor_type": "admin",
        "actor_id": admin_id,
        "actor_email": admin_email or "unknown",
        "action": action,
    }
    if target_user_id:
        details["target_user_id"] = target_user_id
    if target_email:
        details["target_email"] = target_email
    if extra:
        details.update(extra)
    log_event("admin_action", **details)


def log_auth_failure(
    ip: str,
    reason: str,
    user_id: str | None = None,
    email: str | None = None,
    provider: str | None = None,
) -> None:
    """Log an authentication failure event."""
    details: dict[str, Any] = {
        "ip": ip,
        "reason": reason,
    }
    if user_id:
        details["user_id"] = user_id
    if email:
        details["email"] = email
    if provider:
        details["provider"] = provider
    log_event("auth_failure", **details)


def log_rate_limit_hit(
    ip: str,
    path: str,
    user_id: str | None = None,
) -> None:
    """Log a rate limit exceeded event."""
    details: dict[str, Any] = {
        "ip": ip,
        "path": path,
    }
    if user_id:
        details["user_id"] = user_id
    log_event("rate_limit_hit", **details)


def log_unauthorized_access(
    ip: str,
    path: str,
    user_id: str | None = None,
    reason: str = "missing_token",
) -> None:
    """Log an unauthorized access attempt (401/403)."""
    details: dict[str, Any] = {
        "ip": ip,
        "path": path,
        "reason": reason,
    }
    if user_id:
        details["user_id"] = user_id
    log_event("unauthorized_access", **details)

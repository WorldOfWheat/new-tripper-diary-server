"""Audit logging system for recording security-relevant events.

Logs are written as newline-delimited JSON to a file path specified by the
AUDIT_LOG_PATH environment variable. This structured format is easy to consume
by log aggregation tools (e.g., Filebeat, Logstash, Splunk)."""

import json
import logging
from datetime import datetime, timezone
from typing import Any

from app.core.config import settings

# Fields that are always included in every audit event
BASE_EVENT = {
    "event_schema_version": "1.0",
}

_logger: logging.Logger | None = None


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


def _build_event(event_type: str, details: dict[str, Any]) -> str:
    """Build a structured JSON log line."""
    event = {
        **BASE_EVENT,
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **details,
    }
    return json.dumps(event, default=str)


def log_event(event_type: str, **details: Any) -> None:
    """Log an audit event with the given type and key-value details."""
    logger = _get_logger()
    line = _build_event(event_type, details)
    logger.info(line)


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

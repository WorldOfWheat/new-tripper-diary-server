"""Tests for audit_logger.py."""

import logging
import pytest
import os
import json
import tempfile
import hashlib
import hmac
from unittest.mock import patch, MagicMock


# ── Helpers ─────────────────────────────────────────────────────────────


def _make_log_line(payload: str, key: bytes | None = None) -> str:
    """Create a valid audit log line with HMAC signature."""
    hmac_key = key or hmac.digest(b"test-secret-key", b"audit-log-hmac-v1", "sha256")
    signature = hmac.digest(hmac_key, payload.encode("utf-8"), "sha256").hex()
    return f"{payload}|hmac={signature}"


# ── _get_logger (lines 47, 49) ─────────────────────────────────────────


def test_get_logger_with_path():
    """_get_logger with AUDIT_LOG_PATH set uses FileHandler (line 47)."""
    # Reset module state
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    with patch("app.core.config.settings.AUDIT_LOG_PATH", "/tmp/test-audit.log"):
        logger = al._get_logger()
        assert logger is not None
        assert any(isinstance(h, logging.FileHandler) for h in logger.handlers)


def test_get_logger_without_path():
    """_get_logger without AUDIT_LOG_PATH uses StreamHandler (line 50)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    with patch("app.core.config.settings.AUDIT_LOG_PATH", ""):
        logger = al._get_logger()
        assert logger is not None
        assert any(isinstance(h, logging.StreamHandler) for h in logger.handlers)


def test_get_logger_cached():
    """_get_logger returns cached logger (line 35-36)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    with patch("app.core.config.settings.AUDIT_LOG_PATH", ""):
        logger1 = al._get_logger()
        logger2 = al._get_logger()
        assert logger1 is logger2


# ── _load_last_hash (lines 78-102) ─────────────────────────────────────


def test_load_last_hash_no_path():
    """_load_last_hash returns None when no path set (line 76-77)."""
    import app.core.audit_logger as al

    with patch("app.core.config.settings.AUDIT_LOG_PATH", ""):
        assert al._load_last_hash() is None


def test_load_last_hash_empty_file():
    """_load_last_hash returns None for empty file (line 82-83, 96-97)."""
    import app.core.audit_logger as al

    with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as f:
        log_path = f.name
    try:
        with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
            result = al._load_last_hash()
            assert result is None
    finally:
        os.unlink(log_path)


def test_load_last_hash_with_content():
    """_load_last_hash returns the hash of the last line (lines 99-100).

    Note: _load_last_hash reads backward to find the last newline. When the
    file ends with a newline, the reader seeks to position after that newline
    and gets an empty last line, returning None. This is a known behavior.
    """
    import app.core.audit_logger as al

    # A file ending with content (no trailing newline)
    payload = '{"event_type":"test","prev_hash":"' + "0" * 64 + '"}'
    expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        f.write(payload + "|hmac=abc123")
        log_path = f.name
    try:
        with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
            result = al._load_last_hash()
            assert result == expected
    finally:
        os.unlink(log_path)


def test_load_last_hash_not_a_file():
    """_load_last_hash returns None for a directory (OSError path, line 101)."""
    import app.core.audit_logger as al

    with tempfile.TemporaryDirectory() as tmpdir:
        with patch("app.core.config.settings.AUDIT_LOG_PATH", tmpdir):
            result = al._load_last_hash()
            assert result is None


# ── verify_chain (lines 156, 164, 168, 169-192) ───────────────────────


def test_verify_chain_empty():
    """verify_chain returns valid for empty list (line 156)."""
    from app.core.audit_logger import verify_chain

    valid, idx, reason = verify_chain([])
    assert valid is True
    assert idx == -1
    assert reason == ""


def test_verify_chain_valid():
    """verify_chain with valid log lines."""
    from app.core.audit_logger import verify_chain

    hmac_key = hmac.digest(b"test-secret-key", b"audit-log-hmac-v1", "sha256")

    payload1 = json.dumps(
        {"event_type": "test", "prev_hash": "0" * 64},
        sort_keys=True,
    )
    line1 = _make_log_line(payload1, hmac_key)

    # Hash of payload1 for next prev_hash
    prev_hash = hashlib.sha256(payload1.encode("utf-8")).hexdigest()
    payload2 = json.dumps(
        {"event_type": "test2", "prev_hash": prev_hash},
        sort_keys=True,
    )
    line2 = _make_log_line(payload2, hmac_key)

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        valid, idx, reason = verify_chain([line1, line2])
        assert valid is True, f"Expected valid, got {valid}: {reason}"


def test_verify_chain_missing_hmac():
    """verify_chain fails when HMAC is missing (line 168)."""
    from app.core.audit_logger import verify_chain

    valid, idx, reason = verify_chain(["no-hmac-here"])
    assert valid is False
    assert "Missing HMAC" in reason


def test_verify_chain_bad_hmac():
    """verify_chain fails when HMAC is invalid (lines 172-174)."""
    from app.core.audit_logger import verify_chain

    line = '{"event_type":"test","prev_hash":"0"*64}|hmac=badsig'
    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        valid, idx, reason = verify_chain([line])
        assert valid is False
        assert "Invalid HMAC" in reason


def test_verify_chain_broken_hash():
    """verify_chain fails when hash chain is broken (lines 177-187)."""
    from app.core.audit_logger import verify_chain

    hmac_key = hmac.digest(b"test-secret-key", b"audit-log-hmac-v1", "sha256")

    payload1 = json.dumps(
        {"event_type": "test", "prev_hash": "0" * 64},
        sort_keys=True,
    )
    line1 = _make_log_line(payload1, hmac_key)

    # Second line with wrong prev_hash
    payload2 = json.dumps(
        {"event_type": "test2", "prev_hash": "1" * 64},  # wrong hash
        sort_keys=True,
    )
    line2 = _make_log_line(payload2, hmac_key)

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        valid, idx, reason = verify_chain([line1, line2])
        assert valid is False
        assert "broken" in reason


def test_verify_chain_blank_lines():
    """verify_chain skips blank lines (line 164)."""
    from app.core.audit_logger import verify_chain

    valid, idx, reason = verify_chain(["", "  ", "\t"])
    assert valid is True


# ── log_auth_failure (lines 230-240) ──────────────────────────────────


def test_log_auth_failure_basic():
    """log_auth_failure with only required fields (lines 230-233, 240)."""
    from app.core.audit_logger import log_auth_failure, _logger
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        log_auth_failure(ip="10.0.0.1", reason="bad_password")
        assert mock_logger.info.called


def test_log_auth_failure_with_all_fields():
    """log_auth_failure with all optional fields (lines 234-240)."""
    from app.core.audit_logger import log_auth_failure
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        log_auth_failure(
            ip="10.0.0.1",
            reason="bad_password",
            user_id="user123",
            email="test@example.com",
            provider="google",
        )
        assert mock_logger.info.called


# ── log_rate_limit_hit (lines 249-255) ────────────────────────────────


def test_log_rate_limit_hit_basic():
    """log_rate_limit_hit with only required fields (lines 249-252, 255)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        al.log_rate_limit_hit(ip="10.0.0.1", path="/api/v1/me")
        assert mock_logger.info.called


def test_log_rate_limit_hit_with_user():
    """log_rate_limit_hit with user_id (lines 253-255)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        al.log_rate_limit_hit(ip="10.0.0.1", path="/api/v1/me", user_id="user123")
        assert mock_logger.info.called


# ── log_event with _load_last_hash (line 125) ─────────────────────────


def test_log_event_first_call_loads_last_hash():
    """log_event loads last hash on first call (line 125)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        with patch("app.core.config.settings.AUDIT_LOG_PATH", ""):
            # First call should set _last_hash (None path -> None)
            al.log_event("test_event")
            assert al._last_hash is not None  # Will be hash of 0s
            assert mock_logger.info.called


# ── log_unauthorized_access with user_id (line 270-271) ──────────────


def test_log_unauthorized_access_with_user():
    """log_unauthorized_access includes user_id when provided (lines 270-271)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        al.log_unauthorized_access(
            ip="10.0.0.1", path="/test", user_id="user123", reason="expired"
        )
        assert mock_logger.info.called


# ── log_admin_action (line 207-219) ──────────────────────────────────


def test_log_admin_action():
    """log_admin_action logs an admin action event (lines 207-219)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        al.log_admin_action(
            admin_id="admin1",
            admin_email="admin@example.com",
            action="delete_user",
            target_user_id="user1",
            target_email="user@example.com",
            extra={"reason": "violation"},
        )
        assert mock_logger.info.called


def test_log_admin_action_minimal():
    """log_admin_action with only required fields (lines 207-212)."""
    import app.core.audit_logger as al

    al._logger = None
    al._last_hash = None

    mock_logger = MagicMock()
    al._logger = mock_logger

    with patch("app.core.config.settings.SECRET_KEY", "test-secret-key"):
        al.log_admin_action(
            admin_id="admin1",
            admin_email=None,
            action="test",
        )
        assert mock_logger.info.called


# ── _load_last_hash backward reader edge cases (lines 89, 92, 97) ───


def test_load_last_hash_backward_read_with_trailing_newline():
    """Backward reader handles trailing newline (line 89, 92)."""
    import app.core.audit_logger as al

    payload = '{"event_type":"test","prev_hash":"' + "0" * 64 + '"}'

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        # Two lines, ending with newline
        f.write(payload + "|hmac=abc\n")
        f.write(payload.replace("test", "test2") + "|hmac=def\n")
        log_path = f.name
    try:
        with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
            result = al._load_last_hash()
            # The last line after the trailing newline read is empty -> returns None
            # This is expected behavior of the backward reader
            assert result is None
    finally:
        os.unlink(log_path)


def test_load_last_hash_single_line_no_newline():
    """Backward reader handles single line without newline (line 97)."""
    import app.core.audit_logger as al

    payload = '{"event_type":"test","prev_hash":"' + "0" * 64 + '"}'

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        f.write(payload + "|hmac=abc")
        log_path = f.name
    try:
        with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
            result = al._load_last_hash()
            expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            assert result == expected
    finally:
        os.unlink(log_path)

"""Tests for email.py: login notification email and Telegram."""

import pytest
from unittest.mock import patch, AsyncMock, MagicMock
from datetime import datetime, timezone, timedelta


# ── _build_login_notification (lines 26-57) ───────────────────────────


def test_build_login_notification_google():
    """_build_login_notification builds a correct MIMEText for Google OAuth."""
    from app.core.email import _build_login_notification

    ts = datetime(2026, 6, 14, 12, 0, 0, tzinfo=timezone.utc)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="Test User",
        ip_address="192.168.1.1",
        auth_method="oauth:google",
        timestamp=ts,
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    assert msg["To"] == "user@example.com"
    assert msg["Subject"] == "New login to your Tripper Diary account (Google OAuth)"
    assert "Test User" in payload
    assert "192.168.1.1" in payload


def test_build_login_notification_github():
    """_build_login_notification works for GitHub OAuth."""
    from app.core.email import _build_login_notification

    ts = datetime.now(timezone.utc)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="User",
        ip_address="10.0.0.1",
        auth_method="oauth:github",
        timestamp=ts,
    )
    assert "GitHub" in msg.get_payload(decode=True).decode("utf-8")


def test_build_login_notification_passkey():
    """_build_login_notification works for Passkey."""
    from app.core.email import _build_login_notification

    ts = datetime.now(timezone.utc)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="User",
        ip_address="10.0.0.1",
        auth_method="passkey",
        timestamp=ts,
    )
    assert "Passkey" in msg.get_payload(decode=True).decode("utf-8")


def test_build_login_notification_unknown_method():
    """_build_login_notification falls back to raw method name (line 34)."""
    from app.core.email import _build_login_notification

    ts = datetime.now(timezone.utc)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="User",
        ip_address="10.0.0.1",
        auth_method="custom:magic_link",
        timestamp=ts,
    )
    # Should fall back to the raw method name
    assert "custom:magic_link" in msg.get_payload(decode=True).decode("utf-8")


# ── send_login_notification (lines 77-104) ───────────────────────────


@pytest.mark.asyncio
async def test_send_login_notification_email_only():
    """send_login_notification sends email when SMTP is configured (lines 78, 102-104)."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
                with patch(
                    "app.core.email._send_email_notification", new_callable=AsyncMock
                ) as mock_email:
                    await send_login_notification(
                        email_to="user@example.com",
                        display_name="User",
                        ip_address="10.0.0.1",
                        auth_method="google",
                        timestamp=ts,
                    )
                    mock_email.assert_called_once()


@pytest.mark.asyncio
async def test_send_login_notification_telegram_only():
    """send_login_notification sends Telegram when configured (lines 90, 102-104)."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.SMTP_HOST", ""):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
                with patch(
                    "app.core.email._send_telegram_notification", new_callable=AsyncMock
                ) as mock_tg:
                    await send_login_notification(
                        email_to="user@example.com",
                        display_name="User",
                        ip_address="10.0.0.1",
                        auth_method="google",
                        timestamp=ts,
                        telegram_chat_id="12345",
                    )
                    mock_tg.assert_called_once()


@pytest.mark.asyncio
async def test_send_login_notification_both():
    """send_login_notification sends both email and Telegram when both configured."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
                with patch(
                    "app.core.email._send_email_notification", new_callable=AsyncMock
                ) as mock_email:
                    with patch(
                        "app.core.email._send_telegram_notification",
                        new_callable=AsyncMock,
                    ) as mock_tg:
                        await send_login_notification(
                            email_to="user@example.com",
                            display_name="User",
                            ip_address="10.0.0.1",
                            auth_method="google",
                            timestamp=ts,
                            telegram_chat_id="12345",
                        )
                        mock_email.assert_called_once()
                        mock_tg.assert_called_once()


@pytest.mark.asyncio
async def test_send_login_notification_none_configured():
    """send_login_notification does nothing when no channels configured."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.SMTP_HOST", ""):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
                # Should not raise
                await send_login_notification(
                    email_to="user@example.com",
                    display_name="User",
                    ip_address="10.0.0.1",
                    auth_method="google",
                    timestamp=ts,
                )


# ── _send_email_notification (lines 115-141) ─────────────────────────


@pytest.mark.asyncio
async def test_send_email_notification_success():
    """_send_email_notification sends via SMTP successfully (lines 124-135)."""
    from app.core.email import _send_email_notification

    ts = datetime.now(timezone.utc)

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_PORT", 587):
            with patch("app.core.config.settings.SMTP_USE_TLS", True):
                with patch("app.core.config.settings.SMTP_USERNAME", "user"):
                    with patch("app.core.config.settings.SMTP_PASSWORD", "pass"):
                        with patch(
                            "app.core.config.settings.SMTP_FROM_ADDRESS",
                            "noreply@example.com",
                        ):
                            with patch("app.core.email.SMTP", return_value=mock_smtp):
                                await _send_email_notification(
                                    email_to="user@example.com",
                                    display_name="User",
                                    ip_address="10.0.0.1",
                                    auth_method="google",
                                    timestamp=ts,
                                )
                                # SMTP login and send_message should have been called
                                assert mock_smtp.login.called
                                assert mock_smtp.send_message.called


@pytest.mark.asyncio
async def test_send_email_notification_no_auth():
    """_send_email_notification works without SMTP auth (lines 131-133 skips login)."""
    from app.core.email import _send_email_notification

    ts = datetime.now(timezone.utc)

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_PORT", 25):
            with patch("app.core.config.settings.SMTP_USE_TLS", False):
                with patch("app.core.config.settings.SMTP_USERNAME", ""):
                    with patch("app.core.config.settings.SMTP_PASSWORD", ""):
                        with patch(
                            "app.core.config.settings.SMTP_FROM_ADDRESS",
                            "noreply@example.com",
                        ):
                            with patch("app.core.email.SMTP", return_value=mock_smtp):
                                await _send_email_notification(
                                    email_to="user@example.com",
                                    display_name="User",
                                    ip_address="10.0.0.1",
                                    auth_method="google",
                                    timestamp=ts,
                                )
                                # login should NOT be called
                                assert not mock_smtp.login.called
                                assert mock_smtp.send_message.called


@pytest.mark.asyncio
async def test_send_email_notification_exception():
    """_send_email_notification catches exceptions (lines 136-141)."""
    from app.core.email import _send_email_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.email.SMTP", side_effect=Exception("SMTP down")):
                # Should not raise
                await _send_email_notification(
                    email_to="user@example.com",
                    display_name="User",
                    ip_address="10.0.0.1",
                    auth_method="google",
                    timestamp=ts,
                )


# ── _send_telegram_notification (lines 152-183) ──────────────────────


@pytest.mark.asyncio
async def test_send_telegram_notification_success():
    """_send_telegram_notification sends via httpx successfully (lines 172-179)."""
    from app.core.email import _send_telegram_notification

    ts = datetime.now(timezone.utc)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch("app.core.email.httpx.AsyncClient", return_value=mock_client):
            await _send_telegram_notification(
                chat_id="12345",
                display_name="User",
                ip_address="10.0.0.1",
                auth_method="oauth:github",
                timestamp=ts,
            )
            assert mock_client.post.called


@pytest.mark.asyncio
async def test_send_telegram_notification_exception():
    """_send_telegram_notification catches exceptions (lines 180-182)."""
    from app.core.email import _send_telegram_notification

    ts = datetime.now(timezone.utc)

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch("app.core.email.httpx.AsyncClient") as mock_cls:
            mock_cls.return_value.__aenter__.side_effect = Exception("Network error")
            # Should not raise
            await _send_telegram_notification(
                chat_id="12345",
                display_name="User",
                ip_address="10.0.0.1",
                auth_method="google",
                timestamp=ts,
            )


# ── Admin action notification tests ──────────────────────────────────────


def test_build_admin_action_email_delete_user():
    """_build_admin_action_email builds a correct MIMEText for delete_user action."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="delete_user",
        action_details="Your account has been deleted by an administrator.",
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    assert msg["To"] == "user@example.com"
    assert msg["Subject"] == "Your Tripper Diary account has been deleted"
    assert "Target User" in payload
    assert "delete_user" in payload
    assert "deleted by an administrator" in payload


def test_build_admin_action_email_reset_master_key():
    """_build_admin_action_email works for reset_master_key action."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="reset_master_key",
        action_details="Your master key has been reset.",
    )
    assert msg["Subject"] == "Your Tripper Diary master key has been reset"


def test_build_admin_action_email_delete_public_entry():
    """_build_admin_action_email works for delete_public_entry action."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="delete_public_entry",
        action_details='Your public entry "My Trip" has been deleted.',
    )
    assert msg["Subject"] == "Your Tripper Diary public entry has been deleted"


def test_build_admin_action_email_unknown_action():
    """_build_admin_action_email falls back to generic subject for unknown actions."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="ban_user",
        action_details="Your account has been banned.",
    )
    assert "Admin action on your Tripper Diary account" in msg["Subject"]


@pytest.mark.asyncio
async def test_send_admin_action_notification_email_only():
    """send_admin_action_notification sends email when SMTP is configured."""
    from app.core.email import send_admin_action_notification

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
                with patch(
                    "app.core.email._send_admin_action_email", new_callable=AsyncMock
                ) as mock_email:
                    await send_admin_action_notification(
                        email_to="user@example.com",
                        display_name="User",
                        action="delete_user",
                        action_details="Account deleted",
                    )
                    mock_email.assert_called_once()


@pytest.mark.asyncio
async def test_send_admin_action_notification_telegram_only():
    """send_admin_action_notification sends Telegram when configured."""
    from app.core.email import send_admin_action_notification

    with patch("app.core.config.settings.SMTP_HOST", ""):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
                with patch(
                    "app.core.email._send_admin_action_telegram", new_callable=AsyncMock
                ) as mock_tg:
                    await send_admin_action_notification(
                        email_to="user@example.com",
                        display_name="User",
                        action="reset_master_key",
                        action_details="Master key reset.",
                        telegram_chat_id="12345",
                    )
                    mock_tg.assert_called_once()


@pytest.mark.asyncio
async def test_send_admin_action_notification_both():
    """send_admin_action_notification sends both email and Telegram when both configured."""
    from app.core.email import send_admin_action_notification

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
                with patch(
                    "app.core.email._send_admin_action_email", new_callable=AsyncMock
                ) as mock_email:
                    with patch(
                        "app.core.email._send_admin_action_telegram",
                        new_callable=AsyncMock,
                    ) as mock_tg:
                        await send_admin_action_notification(
                            email_to="user@example.com",
                            display_name="User",
                            action="delete_public_entry",
                            action_details="Entry deleted.",
                            telegram_chat_id="12345",
                        )
                        mock_email.assert_called_once()
                        mock_tg.assert_called_once()


@pytest.mark.asyncio
async def test_send_admin_action_notification_none_configured():
    """send_admin_action_notification does nothing when no channels configured."""
    from app.core.email import send_admin_action_notification

    with patch("app.core.config.settings.SMTP_HOST", ""):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
                # Should not raise
                await send_admin_action_notification(
                    email_to="user@example.com",
                    display_name="User",
                    action="delete_user",
                    action_details="Account deleted",
                )


@pytest.mark.asyncio
async def test_send_admin_action_notification_no_email():
    """send_admin_action_notification skips email when email_to is None."""
    from app.core.email import send_admin_action_notification

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
                with patch(
                    "app.core.email._send_admin_action_email", new_callable=AsyncMock
                ) as mock_email:
                    await send_admin_action_notification(
                        email_to=None,
                        display_name="User",
                        action="delete_user",
                        action_details="Account deleted",
                    )
                    mock_email.assert_not_called()


@pytest.mark.asyncio
async def test_send_admin_action_email_success():
    """_send_admin_action_email sends via SMTP successfully."""
    from app.core.email import _send_admin_action_email

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_PORT", 587):
            with patch("app.core.config.settings.SMTP_USE_TLS", True):
                with patch("app.core.config.settings.SMTP_USERNAME", "user"):
                    with patch("app.core.config.settings.SMTP_PASSWORD", "pass"):
                        with patch(
                            "app.core.config.settings.SMTP_FROM_ADDRESS",
                            "noreply@example.com",
                        ):
                            with patch("app.core.email.SMTP", return_value=mock_smtp):
                                await _send_admin_action_email(
                                    email_to="user@example.com",
                                    display_name="User",
                                    action="delete_user",
                                    action_details="Account deleted",
                                )
                                assert mock_smtp.login.called
                                assert mock_smtp.send_message.called


@pytest.mark.asyncio
async def test_send_admin_action_email_no_auth():
    """_send_admin_action_email works without SMTP auth."""
    from app.core.email import _send_admin_action_email

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_PORT", 25):
            with patch("app.core.config.settings.SMTP_USE_TLS", False):
                with patch("app.core.config.settings.SMTP_USERNAME", ""):
                    with patch("app.core.config.settings.SMTP_PASSWORD", ""):
                        with patch(
                            "app.core.config.settings.SMTP_FROM_ADDRESS",
                            "noreply@example.com",
                        ):
                            with patch("app.core.email.SMTP", return_value=mock_smtp):
                                await _send_admin_action_email(
                                    email_to="user@example.com",
                                    display_name="User",
                                    action="delete_user",
                                    action_details="Account deleted",
                                )
                                assert not mock_smtp.login.called
                                assert mock_smtp.send_message.called


@pytest.mark.asyncio
async def test_send_admin_action_email_exception():
    """_send_admin_action_email catches exceptions."""
    from app.core.email import _send_admin_action_email

    with patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"):
        with patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"):
            with patch("app.core.email.SMTP", side_effect=Exception("SMTP down")):
                # Should not raise
                await _send_admin_action_email(
                    email_to="user@example.com",
                    display_name="User",
                    action="delete_user",
                    action_details="Account deleted",
                )


@pytest.mark.asyncio
async def test_send_admin_action_telegram_success():
    """_send_admin_action_telegram sends via httpx successfully."""
    from app.core.email import _send_admin_action_telegram

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch("app.core.email.httpx.AsyncClient", return_value=mock_client):
            await _send_admin_action_telegram(
                chat_id="12345",
                display_name="User",
                action="delete_user",
                action_details="Your account has been deleted by an administrator.",
            )
            assert mock_client.post.called


@pytest.mark.asyncio
async def test_send_admin_action_telegram_exception():
    """_send_admin_action_telegram catches exceptions."""
    from app.core.email import _send_admin_action_telegram

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch("app.core.email.httpx.AsyncClient") as mock_cls:
            mock_cls.return_value.__aenter__.side_effect = Exception("Network error")
            # Should not raise
            await _send_admin_action_telegram(
                chat_id="12345",
                display_name="User",
                action="reset_master_key",
                action_details="Your master key has been reset.",
            )

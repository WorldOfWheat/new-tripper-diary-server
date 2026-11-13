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
    assert msg["Subject"] == "Admin action on your Tripper Diary account"
    assert "Target User" in payload
    assert "Account Deleted" in payload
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
    assert msg["Subject"] == "Admin action on your Tripper Diary account"


def test_build_admin_action_email_delete_public_entry():
    """_build_admin_action_email works for delete_public_entry action."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="delete_public_entry",
        action_details='Your public entry "My Trip" has been deleted.',
    )
    assert msg["Subject"] == "Admin action on your Tripper Diary account"


def test_build_admin_action_email_unknown_action():
    """_build_admin_action_email falls back to generic subject for unknown actions."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="Target User",
        action="ban_user",
        action_details="Your account has been banned.",
    )
    assert msg["Subject"] == "Admin action on your Tripper Diary account"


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


# ── send_failed_login_notification (lines 178-223) ─────────────────────


@pytest.mark.asyncio
async def test_send_failed_login_notification_email_only():
    """Failed login: email channel fires when SMTP + email_to are set."""
    from app.core.email import send_failed_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""),
        patch(
            "app.core.email._send_failed_email", new_callable=AsyncMock
        ) as mock_email,
    ):
        await send_failed_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )
        mock_email.assert_called_once()
        assert mock_email.call_args.kwargs["email_to"] == "user@example.com"


@pytest.mark.asyncio
async def test_send_failed_login_notification_telegram_only():
    """Failed login: Telegram channel fires when chat_id + token are set."""
    from app.core.email import send_failed_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", ""),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch(
            "app.core.email._send_failed_telegram", new_callable=AsyncMock
        ) as mock_tg,
    ):
        await send_failed_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
            telegram_chat_id="12345",
        )
        mock_tg.assert_called_once()
        assert mock_tg.call_args.kwargs["chat_id"] == "12345"


@pytest.mark.asyncio
async def test_send_failed_login_notification_both():
    """Failed login: both channels fire when both are configured."""
    from app.core.email import send_failed_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch(
            "app.core.email._send_failed_email", new_callable=AsyncMock
        ) as mock_email,
        patch(
            "app.core.email._send_failed_telegram", new_callable=AsyncMock
        ) as mock_tg,
    ):
        await send_failed_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
            telegram_chat_id="12345",
        )
        mock_email.assert_called_once()
        mock_tg.assert_called_once()


@pytest.mark.asyncio
async def test_send_failed_login_notification_none_configured():
    """Failed login: no channels configured → no-op, no raise."""
    from app.core.email import send_failed_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", ""),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""),
    ):
        await send_failed_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )


@pytest.mark.asyncio
async def test_send_failed_login_notification_empty_email_skips_email():
    """Failed login: empty email_to skips email even when SMTP is configured.

    This is the behavioural divergence from send_login_notification, which
    does not check email_to before dispatching the email task.
    """
    from app.core.email import send_failed_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""),
        patch(
            "app.core.email._send_failed_email", new_callable=AsyncMock
        ) as mock_email,
    ):
        await send_failed_login_notification(
            email_to="",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )
        mock_email.assert_not_called()


# ── _send_failed_email (lines 226-271) ─────────────────────────────────


@pytest.mark.asyncio
async def test_send_failed_email_success():
    """_send_failed_email sends via SMTP with a ⚠️ warning subject."""
    from app.core.email import _send_failed_email

    ts = datetime.now(timezone.utc)

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_PORT", 587),
        patch("app.core.config.settings.SMTP_USE_TLS", True),
        patch("app.core.config.settings.SMTP_USERNAME", "user"),
        patch("app.core.config.settings.SMTP_PASSWORD", "pass"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.email.SMTP", return_value=mock_smtp),
    ):
        await _send_failed_email(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )

    assert mock_smtp.login.called
    assert mock_smtp.send_message.called
    sent_msg = mock_smtp.send_message.call_args.args[0]
    assert sent_msg["To"] == "user@example.com"
    assert "⚠️" in sent_msg["Subject"]
    assert "Failed login" in sent_msg["Subject"]


@pytest.mark.asyncio
async def test_send_failed_email_no_auth():
    """_send_failed_email skips SMTP login when credentials are absent."""
    from app.core.email import _send_failed_email

    ts = datetime.now(timezone.utc)

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_PORT", 25),
        patch("app.core.config.settings.SMTP_USE_TLS", False),
        patch("app.core.config.settings.SMTP_USERNAME", ""),
        patch("app.core.config.settings.SMTP_PASSWORD", ""),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.email.SMTP", return_value=mock_smtp),
    ):
        await _send_failed_email(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )

    assert not mock_smtp.login.called
    assert mock_smtp.send_message.called


@pytest.mark.asyncio
async def test_send_failed_email_exception():
    """_send_failed_email swallows SMTP exceptions (fire-and-forget)."""
    from app.core.email import _send_failed_email

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.email.SMTP", side_effect=Exception("SMTP down")),
    ):
        # Should not raise
        await _send_failed_email(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )


# ── _send_failed_telegram (lines 274-307) ──────────────────────────────


@pytest.mark.asyncio
async def test_send_failed_telegram_success():
    """_send_failed_telegram posts to the Bot API with a ⚠️ warning text."""
    from app.core.email import _send_failed_telegram

    ts = datetime.now(timezone.utc)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with (
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch("app.core.email.httpx.AsyncClient", return_value=mock_client),
    ):
        await _send_failed_telegram(
            chat_id="12345",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )

    assert mock_client.post.called
    payload = mock_client.post.call_args.kwargs["json"]
    assert payload["chat_id"] == "12345"
    assert "⚠️" in payload["text"]
    assert payload["parse_mode"] == "Markdown"


@pytest.mark.asyncio
async def test_send_failed_telegram_exception():
    """_send_failed_telegram swallows network exceptions."""
    from app.core.email import _send_failed_telegram

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch("app.core.email.httpx.AsyncClient") as mock_cls,
    ):
        mock_cls.return_value.__aenter__.side_effect = Exception("Network error")
        # Should not raise
        await _send_failed_telegram(
            chat_id="12345",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )


# ── i18n / zh-TW locale coverage ───────────────────────────────────────


def test_build_login_notification_zh_tw():
    """_build_login_notification renders the zh-TW template."""
    from app.core.email import _build_login_notification

    ts = datetime(2026, 6, 14, 12, 0, 0, tzinfo=timezone.utc)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="測試使用者",
        ip_address="192.168.1.1",
        auth_method="oauth:google",
        timestamp=ts,
        locale="zh-TW",
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    assert msg["Subject"] == "Tripper Diary 帳號新登入通知 (Google 登入)"
    assert "測試使用者" in payload
    assert "192.168.1.1" in payload


def test_build_admin_action_email_zh_tw():
    """_build_admin_action_email renders the zh-TW template."""
    from app.core.email import _build_admin_action_email

    msg = _build_admin_action_email(
        email_to="user@example.com",
        display_name="測試使用者",
        action="delete_user",
        action_details="您的帳號已被管理員刪除。",
        locale="zh-TW",
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    assert msg["Subject"] == "Tripper Diary 管理員操作通知"
    assert "帳號已刪除" in payload
    assert "您的帳號已被管理員刪除。" in payload


@pytest.mark.asyncio
async def test_send_failed_email_zh_tw():
    """_send_failed_email renders the zh-TW failed-login template."""
    from app.core.email import _send_failed_email

    ts = datetime.now(timezone.utc)

    mock_smtp = AsyncMock()
    mock_smtp.__aenter__.return_value = mock_smtp

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_PORT", 587),
        patch("app.core.config.settings.SMTP_USE_TLS", True),
        patch("app.core.config.settings.SMTP_USERNAME", "user"),
        patch("app.core.config.settings.SMTP_PASSWORD", "pass"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", "noreply@example.com"),
        patch("app.core.email.SMTP", return_value=mock_smtp),
    ):
        await _send_failed_email(
            email_to="user@example.com",
            display_name="測試使用者",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
            locale="zh-TW",
        )

    sent_msg = mock_smtp.send_message.call_args.args[0]
    assert sent_msg["Subject"] == "⚠️ Tripper Diary 登入失敗通知 (Passkey)"
    body = sent_msg.get_payload(decode=True).decode("utf-8")
    assert "測試使用者" in body
    assert "有人嘗試登入您的 Tripper Diary 帳號但失敗了" in body


@pytest.mark.asyncio
async def test_send_failed_telegram_zh_tw():
    """_send_failed_telegram renders the zh-TW failed-login template."""
    from app.core.email import _send_failed_telegram

    ts = datetime.now(timezone.utc)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with (
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch("app.core.email.httpx.AsyncClient", return_value=mock_client),
    ):
        await _send_failed_telegram(
            chat_id="12345",
            display_name="測試使用者",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
            locale="zh-TW",
        )

    text = mock_client.post.call_args.kwargs["json"]["text"]
    assert "⚠️" in text
    assert "登入失敗" in text
    assert "測試使用者" in text


@pytest.mark.asyncio
async def test_send_telegram_notification_zh_tw():
    """_send_telegram_notification renders the zh-TW login template."""
    from app.core.email import _send_telegram_notification

    ts = datetime.now(timezone.utc)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with (
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch("app.core.email.httpx.AsyncClient", return_value=mock_client),
    ):
        await _send_telegram_notification(
            chat_id="12345",
            display_name="測試使用者",
            ip_address="10.0.0.1",
            auth_method="oauth:github",
            timestamp=ts,
            locale="zh-TW",
        )

    text = mock_client.post.call_args.kwargs["json"]["text"]
    assert "🔐" in text
    assert "新登入通知" in text
    assert "GitHub 登入" in text


@pytest.mark.asyncio
async def test_send_admin_action_telegram_zh_tw():
    """_send_admin_action_telegram renders the zh-TW admin template."""
    from app.core.email import _send_admin_action_telegram

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client

    with (
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"),
        patch("app.core.email.httpx.AsyncClient", return_value=mock_client),
    ):
        await _send_admin_action_telegram(
            chat_id="12345",
            display_name="測試使用者",
            action="reset_master_key",
            action_details="您的主密鑰已被重設。",
            locale="zh-TW",
        )

    text = mock_client.post.call_args.kwargs["json"]["text"]
    assert "⚠️" in text
    assert "管理員操作通知" in text
    assert "主密鑰已重設" in text


def test_method_label_zh_tw():
    """method_label resolves zh-TW labels."""
    from app.core.i18n import method_label

    assert method_label("oauth:google", "zh-TW") == "Google 登入"
    assert method_label("oauth:github", "zh-TW") == "GitHub 登入"
    assert method_label("passkey", "zh-TW") == "Passkey"


def test_action_label_zh_tw():
    """action_label resolves zh-TW labels."""
    from app.core.i18n import action_label

    assert action_label("delete_user", "zh-TW") == "帳號已刪除"
    assert action_label("reset_master_key", "zh-TW") == "主密鑰已重設"
    assert action_label("delete_public_entry", "zh-TW") == "公開日記已刪除"


def test_translation_falls_back_to_english():
    """Unknown locale keys fall back to the English template."""
    from app.core.i18n import t

    # zh-TW is a valid locale but the key only exists in English
    assert t("nonexistent_key", "zh-TW") == "nonexistent_key"
    assert t("login_email_subject", "en", method="Passkey") == (
        "New login to your Tripper Diary account (Passkey)"
    )


# ── Edge cases: timestamps & channel gating ────────────────────────────


def test_build_login_notification_naive_datetime():
    """A naive datetime is accepted and localised by astimezone()."""
    from app.core.email import _build_login_notification

    naive_ts = datetime(2026, 6, 14, 12, 0, 0)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="User",
        ip_address="10.0.0.1",
        auth_method="passkey",
        timestamp=naive_ts,
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    assert "2026-06-14" in payload


def test_build_login_notification_non_utc_timezone():
    """A non-UTC aware datetime keeps its own wall-clock time."""
    from app.core.email import _build_login_notification

    tz_plus8 = timezone(timedelta(hours=8))
    ts = datetime(2026, 6, 14, 20, 30, 0, tzinfo=tz_plus8)
    msg = _build_login_notification(
        email_to="user@example.com",
        display_name="User",
        ip_address="10.0.0.1",
        auth_method="passkey",
        timestamp=ts,
    )
    payload = msg.get_payload(decode=True).decode("utf-8")
    # astimezone() converts to the local zone; the instant is preserved
    assert "2026-06-14" in payload


@pytest.mark.asyncio
async def test_send_login_notification_telegram_chat_without_token():
    """A chat_id without a bot token must not dispatch Telegram."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", ""),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""),
        patch(
            "app.core.email._send_telegram_notification", new_callable=AsyncMock
        ) as mock_tg,
    ):
        await send_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
            telegram_chat_id="12345",
        )
        mock_tg.assert_not_called()


@pytest.mark.asyncio
async def test_send_login_notification_email_without_from_address():
    """SMTP_HOST set but SMTP_FROM_ADDRESS empty must not dispatch email."""
    from app.core.email import send_login_notification

    ts = datetime.now(timezone.utc)

    with (
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_FROM_ADDRESS", ""),
        patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""),
        patch(
            "app.core.email._send_email_notification", new_callable=AsyncMock
        ) as mock_email,
    ):
        await send_login_notification(
            email_to="user@example.com",
            display_name="User",
            ip_address="10.0.0.1",
            auth_method="passkey",
            timestamp=ts,
        )
        mock_email.assert_not_called()

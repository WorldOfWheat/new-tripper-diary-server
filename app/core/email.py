"""
Async SMTP email sender for login notifications and other system emails.
Uses aiosmtplib for non-blocking SMTP.
"""

import logging
from email.mime.text import MIMEText
from datetime import datetime, timezone

import httpx
from aiosmtplib import SMTP

from app.core.config import settings

logger = logging.getLogger(__name__)


def _build_login_notification(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
) -> MIMEText:
    """Build a login notification email."""
    ts_local = timestamp.astimezone()  # Convert to server local time for the email
    time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")

    method_labels = {
        "oauth:google": "Google OAuth",
        "oauth:github": "GitHub OAuth",
        "passkey": "Passkey",
    }
    method_label = method_labels.get(auth_method, auth_method)

    body = f"""Hi {display_name},

A new login was detected on your Tripper Diary account.

  • Time:    {time_str}
  • Method:  {method_label}
  • IP:      {ip_address}

If this was you, no action is needed.

If you did not perform this login, please change your OAuth account password
and contact support immediately.

—
Tripper Diary Security Team
"""

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = f"New login to your Tripper Diary account ({method_label})"
    msg["From"] = settings.SMTP_FROM_ADDRESS
    msg["To"] = email_to
    return msg


async def send_login_notification(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
    telegram_chat_id: str | None = None,
) -> None:
    """Send a login notification via email and/or Telegram.

    This is a fire-and-forget operation. Failures are logged but do not
    propagate — they should never block or fail the login flow.
    """
    # ── Broadcast via configured channels ───────────────────────────────
    tasks = []

    # Email (if SMTP is configured)
    if settings.SMTP_HOST and settings.SMTP_FROM_ADDRESS:
        tasks.append(
            _send_email_notification(
                email_to=email_to,
                display_name=display_name,
                ip_address=ip_address,
                auth_method=auth_method,
                timestamp=timestamp,
            )
        )

    # Telegram (if the user has linked a chat)
    if telegram_chat_id and settings.TELEGRAM_BOT_TOKEN:
        tasks.append(
            _send_telegram_notification(
                chat_id=telegram_chat_id,
                display_name=display_name,
                ip_address=ip_address,
                auth_method=auth_method,
                timestamp=timestamp,
            )
        )

    # Run all configured channels concurrently
    if tasks:
        import asyncio

        await asyncio.gather(*tasks, return_exceptions=True)


async def _send_email_notification(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
) -> None:
    """Send a login notification email via SMTP."""
    try:
        msg = _build_login_notification(
            email_to=email_to,
            display_name=display_name,
            ip_address=ip_address,
            auth_method=auth_method,
            timestamp=timestamp,
        )

        smtp = SMTP(
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            use_tls=settings.SMTP_USE_TLS,
        )

        async with smtp:
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                await smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            await smtp.send_message(msg)

        logger.info("Login notification email sent to %s", email_to)
    except Exception:
        logger.warning(
            "Failed to send login notification to %s (SMTP may not be configured)",
            email_to,
            exc_info=True,
        )


async def _send_telegram_notification(
    chat_id: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
) -> None:
    """Send a login notification message via Telegram Bot API."""
    ts_local = timestamp.astimezone()
    time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")

    method_labels = {
        "oauth:google": "Google OAuth",
        "oauth:github": "GitHub OAuth",
        "passkey": "Passkey",
    }
    method_label = method_labels.get(auth_method, auth_method)

    text = (
        f"🔐 *New login to Tripper Diary*\n\n"
        f"Hi {display_name},\n\n"
        f"• Time: {time_str}\n"
        f"• Method: {method_label}\n"
        f"• IP: {ip_address}\n\n"
        f"If this wasn't you, please secure your account immediately."
    )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient() as client:
            await client.post(
                url,
                json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
                timeout=10,
            )
        logger.info("Login notification sent to Telegram chat %s", chat_id)
    except Exception as e:
        logger.warning(
            "Failed to send Telegram login notification to %s: %s", chat_id, e
        )

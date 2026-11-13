"""
Async SMTP email sender for login notifications and other system emails.
Uses aiosmtplib for non-blocking SMTP.
"""

import logging
from email.mime.text import MIMEText
from datetime import datetime, timezone
from uuid import UUID

import httpx
from aiosmtplib import SMTP

from app.core.config import settings
from app.core.i18n import t, method_label, action_label, Locale

logger = logging.getLogger(__name__)


def _build_login_notification(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
    locale: Locale = "en",
) -> MIMEText:
    """Build a login notification email."""
    ts_local = timestamp.astimezone()
    time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")

    label = method_label(auth_method, locale)
    subject = t("login_email_subject", locale, method=label)
    body = t(
        "login_email_body",
        locale,
        name=display_name,
        time=time_str,
        method=label,
        ip=ip_address,
    )

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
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
    locale: Locale = "en",
) -> None:
    """Send a login notification via email and/or Telegram.

    This is a fire-and-forget operation. Failures are logged but do not
    propagate — they should never block or fail the login flow.
    """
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
                locale=locale,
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
                locale=locale,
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
    locale: Locale = "en",
) -> None:
    """Send a login notification email via SMTP."""
    try:
        msg = _build_login_notification(
            email_to=email_to,
            display_name=display_name,
            ip_address=ip_address,
            auth_method=auth_method,
            timestamp=timestamp,
            locale=locale,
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
    locale: Locale = "en",
) -> None:
    """Send a login notification message via Telegram Bot API."""
    ts_local = timestamp.astimezone()
    time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")

    label = method_label(auth_method, locale)
    text = t(
        "login_telegram",
        locale,
        name=display_name,
        time=time_str,
        method=label,
        ip=ip_address,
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


# ── Failed login notification ────────────────────────────────────────────


async def send_failed_login_notification(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
    telegram_chat_id: str | None = None,
    locale: Locale = "en",
) -> None:
    """Send a failed login notification via email and/or Telegram.

    Uses distinct templates with ⚠️ warning header.
    Fire-and-forget — failures are logged but not propagated.
    """
    tasks = []

    # Email
    if email_to and settings.SMTP_HOST and settings.SMTP_FROM_ADDRESS:
        tasks.append(
            _send_failed_email(
                email_to=email_to,
                display_name=display_name,
                ip_address=ip_address,
                auth_method=auth_method,
                timestamp=timestamp,
                locale=locale,
            )
        )

    # Telegram
    if telegram_chat_id and settings.TELEGRAM_BOT_TOKEN:
        tasks.append(
            _send_failed_telegram(
                chat_id=telegram_chat_id,
                display_name=display_name,
                ip_address=ip_address,
                auth_method=auth_method,
                timestamp=timestamp,
                locale=locale,
            )
        )

    if tasks:
        import asyncio

        await asyncio.gather(*tasks, return_exceptions=True)


async def _send_failed_email(
    email_to: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
    locale: Locale = "en",
) -> None:
    """Send a failed login notification email via SMTP."""
    try:
        ts_local = timestamp.astimezone()
        time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")
        label = method_label(auth_method, locale)
        subject = t("login_failed_email_subject", locale, method=label)
        body = t(
            "login_failed_email_body",
            locale,
            name=display_name,
            time=time_str,
            method=label,
            ip=ip_address,
        )

        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = settings.SMTP_FROM_ADDRESS
        msg["To"] = email_to

        smtp = SMTP(
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            use_tls=settings.SMTP_USE_TLS,
        )

        async with smtp:
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                await smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            await smtp.send_message(msg)

        logger.info("Failed login notification email sent to %s", email_to)
    except Exception:
        logger.warning(
            "Failed to send failed login notification email to %s",
            email_to,
            exc_info=True,
        )


async def _send_failed_telegram(
    chat_id: str,
    display_name: str,
    ip_address: str,
    auth_method: str,
    timestamp: datetime,
    locale: Locale = "en",
) -> None:
    """Send a failed login notification message via Telegram Bot API."""
    ts_local = timestamp.astimezone()
    time_str = ts_local.strftime("%Y-%m-%d %H:%M:%S %Z")
    label = method_label(auth_method, locale)
    text = t(
        "login_failed_telegram",
        locale,
        name=display_name,
        time=time_str,
        method=label,
        ip=ip_address,
    )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient() as client:
            await client.post(
                url,
                json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
                timeout=10,
            )
        logger.info("Failed login notification sent to Telegram chat %s", chat_id)
    except Exception as e:
        logger.warning(
            "Failed to send failed login Telegram notification to %s: %s", chat_id, e
        )


# ── Admin action notifications ───────────────────────────────────────────


def _build_admin_action_email(
    email_to: str,
    display_name: str,
    action: str,
    action_details: str,
    locale: Locale = "en",
) -> MIMEText:
    """Build an admin action notification email."""
    subject = t("admin_email_subject", locale)
    body = t(
        "admin_email_body",
        locale,
        name=display_name,
        action=action_label(action, locale),
        details=action_details,
    )

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = settings.SMTP_FROM_ADDRESS
    msg["To"] = email_to
    return msg


async def send_admin_action_notification(
    email_to: str | None,
    display_name: str,
    action: str,
    action_details: str,
    telegram_chat_id: str | None = None,
    locale: Locale = "en",
) -> None:
    """Send an admin action notification via email and/or Telegram.

    This is a fire-and-forget operation. Failures are logged but do not
    propagate — they should never block or fail the admin operation.
    """
    tasks = []

    # Email (if SMTP is configured and user has an email)
    if email_to and settings.SMTP_HOST and settings.SMTP_FROM_ADDRESS:
        tasks.append(
            _send_admin_action_email(
                email_to=email_to,
                display_name=display_name,
                action=action,
                action_details=action_details,
                locale=locale,
            )
        )

    # Telegram (if the user has linked a chat)
    if telegram_chat_id and settings.TELEGRAM_BOT_TOKEN:
        tasks.append(
            _send_admin_action_telegram(
                chat_id=telegram_chat_id,
                display_name=display_name,
                action=action,
                action_details=action_details,
                locale=locale,
            )
        )

    # Run all configured channels concurrently
    if tasks:
        import asyncio

        await asyncio.gather(*tasks, return_exceptions=True)


async def _send_admin_action_email(
    email_to: str,
    display_name: str,
    action: str,
    action_details: str,
    locale: Locale = "en",
) -> None:
    """Send an admin action notification email via SMTP."""
    try:
        msg = _build_admin_action_email(
            email_to=email_to,
            display_name=display_name,
            action=action,
            action_details=action_details,
            locale=locale,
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

        logger.info("Admin action notification email sent to %s", email_to)
    except Exception:
        logger.warning(
            "Failed to send admin action notification email to %s",
            email_to,
            exc_info=True,
        )


async def _send_admin_action_telegram(
    chat_id: str,
    display_name: str,
    action: str,
    action_details: str,
    locale: Locale = "en",
) -> None:
    """Send an admin action notification message via Telegram Bot API."""
    text = t(
        "admin_telegram",
        locale,
        name=display_name,
        action=action_label(action, locale),
        details=action_details,
    )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient() as client:
            await client.post(
                url,
                json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
                timeout=10,
            )
        logger.info("Admin action notification sent to Telegram chat %s", chat_id)
    except Exception as e:
        logger.warning(
            "Failed to send admin action Telegram notification to %s: %s", chat_id, e
        )

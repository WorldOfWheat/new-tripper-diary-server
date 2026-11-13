"""
Telegram bot webhook endpoint for linking Telegram accounts.

The bot listens for the /link <code> command. When a user sends
/link abc123, the bot calls this webhook, which validates the code
and binds the Telegram chat_id to the corresponding user account.
"""

import logging
import secrets
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.database import get_db
from app.models.user import TelegramLinkCode, User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/telegram", tags=["Telegram"])


# ── Telegram Bot API payload models ────────────────────────────────────


class TelegramChat(BaseModel):
    id: int
    type: str


class TelegramMessage(BaseModel):
    message_id: int
    chat: TelegramChat
    text: str | None = None


class TelegramUpdate(BaseModel):
    update_id: int
    message: TelegramMessage | None = None


# ── Webhook endpoint ───────────────────────────────────────────────────


@router.post("/webhook")
async def telegram_webhook(
    payload: TelegramUpdate,
    x_telegram_bot_api_secret_token: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    """
    Receive updates from Telegram via webhook.

    Expected commands:
      /link <code>  — Link a Telegram chat to a user account.

    When TELEGRAM_WEBHOOK_SECRET is configured, Telegram must send the same
    value in X-Telegram-Bot-Api-Secret-Token; requests without it are rejected.
    """
    if settings.TELEGRAM_WEBHOOK_SECRET:
        provided = x_telegram_bot_api_secret_token or ""
        if not secrets.compare_digest(provided, settings.TELEGRAM_WEBHOOK_SECRET):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid Telegram webhook secret",
            )

    if not settings.TELEGRAM_BOT_TOKEN:
        # Bot not configured; silently ignore
        return {"ok": True}

    message = payload.message
    if not message or not message.text:
        return {"ok": True}

    text = message.text.strip()
    chat_id = str(message.chat.id)

    if text.startswith("/link"):
        parts = text.split(None, 2)
        if len(parts) < 2:
            await _send_telegram_message(
                chat_id,
                "Please provide your verification code:\n/link <code>\n\n"
                "You can get a code from your Tripper Diary account settings.",
            )
            return {"ok": True}

        code = parts[1].strip()

        # Look up the link code
        result = await db.execute(
            select(TelegramLinkCode).where(
                TelegramLinkCode.code == code,
                TelegramLinkCode.used == False,
                TelegramLinkCode.expires_at > datetime.now(timezone.utc),
            )
        )
        link_code = result.scalar_one_or_none()

        if not link_code:
            await _send_telegram_message(
                chat_id,
                "Invalid or expired verification code. "
                "Please request a new one from your account settings.",
            )
            return {"ok": True}

        # Mark the code as used
        link_code.used = True

        # Update the user's telegram_chat_id
        result = await db.execute(select(User).where(User.id == link_code.user_id))
        user = result.scalar_one_or_none()

        if not user:
            logger.error(
                "User not found for link_code %s (user_id=%s)",
                code,
                link_code.user_id,
            )
            await _send_telegram_message(chat_id, "Internal error. Please try again.")
            return {"ok": True}

        # If the chat is already linked to another user, warn but still link
        existing_user = await db.execute(
            select(User).where(
                User.telegram_chat_id == chat_id,
                User.id != user.id,
            )
        )
        if existing_user.scalar_one_or_none():
            logger.warning(
                "Telegram chat %s was previously linked to another user; relinking to user %s",
                chat_id,
                user.id,
            )

        user.telegram_chat_id = chat_id
        await db.commit()

        await _send_telegram_message(
            chat_id,
            f"✅ Successfully linked to {user.display_name}'s Tripper Diary account!\n\n"
            "You will now receive login notifications here.",
        )
        logger.info(
            "Telegram chat %s linked to user %s (%s)",
            chat_id,
            user.id,
            user.display_name,
        )
        return {"ok": True}

    # Unknown command
    await _send_telegram_message(
        chat_id,
        "I only understand the /link command.\n"
        "Get a verification code from your Tripper Diary account settings, "
        "then send:\n/link <code>",
    )
    return {"ok": True}


async def _send_telegram_message(chat_id: str, text: str) -> None:
    """Send a message to a Telegram chat via the Bot API."""
    if not settings.TELEGRAM_BOT_TOKEN:
        return

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient() as client:
            await client.post(
                url,
                json={"chat_id": chat_id, "text": text},
                timeout=10,
            )
    except Exception as e:
        logger.warning("Failed to send Telegram message to %s: %s", chat_id, e)

"""Tests for Telegram bot webhook endpoint."""

import pytest
from httpx import AsyncClient
from unittest.mock import patch, AsyncMock


WEBHOOK_URL = "/api/v1/telegram/webhook"


@pytest.mark.asyncio
async def test_webhook_no_token(client: AsyncClient):
    """When TELEGRAM_BOT_TOKEN is not set, silently returns ok."""
    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
        payload = {
            "update_id": 1,
            "message": {
                "message_id": 1,
                "chat": {"id": 12345, "type": "private"},
                "text": "/link abc123",
            },
        }
        res = await client.post(WEBHOOK_URL, json=payload)
        assert res.status_code == 200
        assert res.json() == {"ok": True}


@pytest.mark.asyncio
async def test_webhook_no_message(client: AsyncClient):
    """When payload has no message, returns ok."""
    payload = {"update_id": 1}
    res = await client.post(WEBHOOK_URL, json=payload)
    assert res.status_code == 200
    assert res.json() == {"ok": True}


@pytest.mark.asyncio
async def test_webhook_message_no_text(client: AsyncClient):
    """When message has no text, returns ok."""
    payload = {
        "update_id": 1,
        "message": {"message_id": 1, "chat": {"id": 12345, "type": "private"}},
    }
    res = await client.post(WEBHOOK_URL, json=payload)
    assert res.status_code == 200
    assert res.json() == {"ok": True}


@pytest.mark.asyncio
async def test_webhook_link_no_code(client: AsyncClient):
    """When /link is sent without a code, sends help message."""
    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 12345, "type": "private"},
                    "text": "/link",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            mock_send.assert_called_once()
            assert "verification code" in mock_send.call_args[0][1]


@pytest.mark.asyncio
async def test_webhook_link_invalid_code(client: AsyncClient):
    """When /link is sent with an invalid code, sends error message."""
    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 12345, "type": "private"},
                    "text": "/link badcode123",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            mock_send.assert_called_once()
            assert "Invalid or expired" in mock_send.call_args[0][1]


@pytest.mark.asyncio
async def test_webhook_link_success(client: AsyncClient, test_user, db_session):
    """Full flow: valid code links the Telegram chat to the user."""
    from app.models.user import TelegramLinkCode
    from datetime import datetime, timezone, timedelta

    code = TelegramLinkCode(
        user_id=test_user.id,
        code="validcode123",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        used=False,
    )
    db_session.add(code)
    await db_session.commit()

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 99999, "type": "private"},
                    "text": "/link validcode123",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            mock_send.assert_called_once()
            assert "Successfully linked" in mock_send.call_args[0][1]

    # Verify the code is marked used and user's telegram_chat_id is set
    await db_session.refresh(code)
    assert code.used is True
    await db_session.refresh(test_user)
    assert test_user.telegram_chat_id == "99999"


@pytest.mark.asyncio
async def test_webhook_link_user_not_found(
    client: AsyncClient, db_session, foreign_keys_off
):
    """When link code references a non-existent user, sends error."""
    import uuid
    from app.models.user import TelegramLinkCode
    from datetime import datetime, timezone, timedelta

    code = TelegramLinkCode(
        user_id=uuid.uuid4(),  # Non-existent user
        code="orphancode1",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        used=False,
    )
    db_session.add(code)
    await db_session.commit()

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 11111, "type": "private"},
                    "text": "/link orphancode1",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            # Should be called twice: first for "Invalid or expired" then "Internal error"
            # Actually the code is valid, user is null -> "Internal error"
            mock_send.assert_called_once()
            assert "Internal error" in mock_send.call_args[0][1]


@pytest.mark.asyncio
async def test_webhook_link_telegram_chat_relink(
    client: AsyncClient, test_user, db_session
):
    """When Telegram chat was previously linked to another user, relinks."""
    from app.models.user import TelegramLinkCode, User
    from datetime import datetime, timezone, timedelta

    # Create another user that already has this chat_id
    other_user = User(
        display_name="Other User", email="other@example.com", telegram_chat_id="55555"
    )
    db_session.add(other_user)

    code = TelegramLinkCode(
        user_id=test_user.id,
        code="relinkcode1",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        used=False,
    )
    db_session.add(code)
    await db_session.commit()

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 55555, "type": "private"},
                    "text": "/link relinkcode1",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            mock_send.assert_called_once()
            assert "Successfully linked" in mock_send.call_args[0][1]

    await db_session.refresh(test_user)
    assert test_user.telegram_chat_id == "55555"


@pytest.mark.asyncio
async def test_webhook_unknown_command(client: AsyncClient):
    """Unknown commands get a help message."""
    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch(
            "app.api.telegram_bot._send_telegram_message", new_callable=AsyncMock
        ) as mock_send:
            payload = {
                "update_id": 1,
                "message": {
                    "message_id": 1,
                    "chat": {"id": 12345, "type": "private"},
                    "text": "/start",
                },
            }
            res = await client.post(WEBHOOK_URL, json=payload)
            assert res.status_code == 200
            assert res.json() == {"ok": True}
            mock_send.assert_called_once()
            assert "only understand the /link command" in mock_send.call_args[0][1]


@pytest.mark.asyncio
async def test_send_telegram_message_no_token(client: AsyncClient):
    """_send_telegram_message returns early if no token."""
    from app.api.telegram_bot import _send_telegram_message

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
        result = await _send_telegram_message("12345", "test")
        assert result is None


@pytest.mark.asyncio
async def test_send_telegram_message_exception(client: AsyncClient):
    """_send_telegram_message handles exceptions gracefully."""
    from app.api.telegram_bot import _send_telegram_message

    with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
        with patch("app.api.telegram_bot.httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__.side_effect = Exception("Network error")
            # Should not raise
            await _send_telegram_message("12345", "test")


@pytest.mark.asyncio
async def test_webhook_rejects_wrong_secret(client: AsyncClient):
    """A configured webhook secret must match the Telegram header."""
    payload = {
        "update_id": 1,
        "message": {"message_id": 1, "chat": {"id": 12345, "type": "private"}},
    }
    with patch("app.core.config.settings.TELEGRAM_WEBHOOK_SECRET", "s3cret"):
        res = await client.post(
            WEBHOOK_URL,
            json=payload,
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
        )
        assert res.status_code == 403
        assert res.json()["error"]["code"] == "forbidden"


@pytest.mark.asyncio
async def test_webhook_accepts_matching_secret(client: AsyncClient):
    """A matching webhook secret lets the update through."""
    payload = {
        "update_id": 1,
        "message": {"message_id": 1, "chat": {"id": 12345, "type": "private"}},
    }
    with patch("app.core.config.settings.TELEGRAM_WEBHOOK_SECRET", "s3cret"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
            res = await client.post(
                WEBHOOK_URL,
                json=payload,
                headers={"X-Telegram-Bot-Api-Secret-Token": "s3cret"},
            )
            assert res.status_code == 200
            assert res.json() == {"ok": True}

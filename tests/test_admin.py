"""Comprehensive tests for admin endpoints (target 90% coverage)."""

import pytest
import pytest_asyncio
import os
import uuid
import tempfile
from unittest.mock import patch, AsyncMock, MagicMock
from httpx import AsyncClient, Response as HttpxResponse
from sqlalchemy import select
from app.core.security import create_access_token
from app.models.user import User, MasterKeyVerifier, MasterKeyChallenge, OAuthAccount
from app.models.crypto import (
    CryptoIdentity,
    FriendSecret,
    HandshakeMessage,
    FriendRequest,
    Friendship,
)
from app.models.entry import Entry, ObjectMeta, Share, Tag, entry_tags
from datetime import date, datetime, timezone, timedelta


@pytest_asyncio.fixture
async def admin_user(db_session):
    user = User(display_name="Admin User", email="admin@example.com")
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
def admin_cookies(admin_user):
    token = create_access_token(subject=str(admin_user.id))
    return {"access_token": token}


@pytest_asyncio.fixture
async def normal_user(db_session):
    user = User(display_name="Normal User", email="user@example.com")
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
def normal_cookies(normal_user):
    token = create_access_token(subject=str(normal_user.id))
    return {"access_token": token}


def _mock_httpx(json_data):
    """Create a mock patch for httpx.AsyncClient in app.api.admin."""
    mock_client = AsyncMock()
    mock_client.get = AsyncMock(return_value=HttpxResponse(200, json=json_data))
    mock_client.post = AsyncMock(return_value=HttpxResponse(200, json=json_data))
    return patch(
        "app.api.admin.httpx.AsyncClient",
        return_value=AsyncMock(__aenter__=AsyncMock(return_value=mock_client)),
    )


# ── /check ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_admin_check_as_admin(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.get("/api/v1/admin/check", cookies=admin_cookies)
        assert res.status_code == 200
        assert res.json()["is_admin"] is True


@pytest.mark.asyncio
async def test_admin_check_non_admin(client: AsyncClient, normal_cookies):
    res = await client.get("/api/v1/admin/check", cookies=normal_cookies)
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_admin_check_unauthorized(client: AsyncClient):
    res = await client.get("/api/v1/admin/check")
    assert res.status_code == 401


# ── /users (GET list) ─────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_list_users_unauthorized(client: AsyncClient):
    res = await client.get("/api/v1/admin/users")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_list_users_non_admin_forbidden(client: AsyncClient, normal_cookies):
    res = await client.get("/api/v1/admin/users", cookies=normal_cookies)
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_list_users_as_admin(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.get("/api/v1/admin/users", cookies=admin_cookies)
        assert res.status_code == 200
        data = res.json()
        assert "users" in data
        assert len(data["users"]) >= 1


# ── /users/{user_id} (DELETE) ─────────────────────────────────────────


@pytest.mark.asyncio
async def test_delete_user_unauthorized(client: AsyncClient):
    res = await client.delete(
        "/api/v1/admin/users/00000000-0000-0000-0000-000000000000"
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_delete_user_non_admin_forbidden(client: AsyncClient, normal_cookies):
    res = await client.delete(
        "/api/v1/admin/users/00000000-0000-0000-0000-000000000000",
        cookies=normal_cookies,
    )
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_delete_user_not_found(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.delete(
            "/api/v1/admin/users/00000000-0000-0000-0000-000000000000",
            cookies=admin_cookies,
        )
        assert res.status_code == 404


@pytest.mark.asyncio
async def test_delete_self_not_allowed(client: AsyncClient, admin_cookies, admin_user):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.delete(
            f"/api/v1/admin/users/{admin_user.id}", cookies=admin_cookies
        )
        assert res.status_code == 400
        assert "Cannot delete your own account" in res.json()["error"]["message"]


@pytest.mark.asyncio
async def test_delete_another_admin_not_allowed(
    client: AsyncClient, admin_cookies, db_session
):
    other_admin = User(display_name="Other Admin", email="otheradmin@example.com")
    db_session.add(other_admin)
    await db_session.commit()

    with patch(
        "app.core.config.settings.ADMIN_EMAILS",
        "admin@example.com,otheradmin@example.com",
    ):
        res = await client.delete(
            f"/api/v1/admin/users/{other_admin.id}", cookies=admin_cookies
        )
        assert res.status_code == 403
        assert "Cannot delete another admin" in res.json()["error"]["message"]


@pytest.mark.asyncio
async def test_delete_user_success(client: AsyncClient, admin_cookies, db_session):
    target = User(display_name="Target User", email="target@example.com")
    db_session.add(target)
    await db_session.commit()
    target_id = target.id

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.delete(
            f"/api/v1/admin/users/{target_id}", cookies=admin_cookies
        )
        assert res.status_code == 200
        assert res.json()["status"] == "ok"

        result = await db_session.execute(select(User).where(User.id == target_id))
        assert result.scalar_one_or_none() is None


@pytest.mark.asyncio
async def test_delete_user_with_all_relations(
    client: AsyncClient, admin_cookies, db_session
):
    """Delete a user that has all possible related records, covering cascades."""
    target = User(display_name="Full User", email="full@example.com")
    friend = User(display_name="Friend User", email="friend@example.com")
    db_session.add_all([target, friend])
    await db_session.flush()
    target_id = target.id
    friend_id = friend.id

    # Master key challenge
    db_session.add(
        MasterKeyChallenge(
            user_id=target_id,
            challenge_b64="challenge",
            created_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )
    # Master key verifier
    db_session.add(
        MasterKeyVerifier(
            user_id=target_id,
            version=1,
            kdf_name="argon2id",
            m=3,
            t=1,
            p=1,
            salt_b64="salt",
            verifier_b64="verifier",
        )
    )
    # Crypto identity
    db_session.add(
        CryptoIdentity(
            user_id=target_id,
            identity_version=1,
            signing_public_key_b64="spk",
            key_agreement_public_key_b64="kapk",
            pk_ciphertext="ct",
            pk_alg="aes-256-gcm",
            pk_nonce="nonce",
            pk_aad="aad",
            pk_version=1,
            device_label="test-device",
        )
    )
    # Handshake message (as sender) — needs a friend_request_id
    fr = FriendRequest(
        from_user_id=target_id,
        to_user_id=friend_id,
        status="pending",
    )
    db_session.add(fr)
    await db_session.flush()
    db_session.add(
        HandshakeMessage(
            friend_request_id=fr.friend_request_id,
            sender_id=target_id,
            type="initial",
            sender_identity_version=1,
            sender_ephemeral_public_key_b64="epk",
            payload_ciphertext="ct",
            payload_alg="aes-256-gcm",
            payload_nonce="nonce",
            payload_aad="aad",
            payload_version=1,
            signature_b64="sig",
        )
    )
    # Friend request (as from)
    db_session.add(
        FriendRequest(
            from_user_id=target_id,
            to_user_id=friend_id,
            status="pending",
        )
    )
    # Friendship
    db_session.add(Friendship(user1_id=target_id, user2_id=friend_id))
    # OAuth account
    db_session.add(OAuthAccount(provider="google", sub="sub123", user_id=target_id))
    # ObjectMeta (for S3 deletion)
    obj_id = uuid.uuid4()
    db_session.add(
        ObjectMeta(
            object_id=obj_id,
            user_id=target_id,
            kind="text_json",
            content_type="text/plain",
            byte_size=100,
            checksum_sha256_b64="checksum",
        )
    )
    # Entry, tag, share and friend secret
    entry = Entry(
        user_id=target_id,
        title="Entry",
        occurred_on=date(2026, 6, 1),
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    tag = Tag(user_id=target_id, name="trip", normalized_name="trip")
    db_session.add_all([entry, tag])
    await db_session.flush()
    await db_session.execute(
        entry_tags.insert().values(entry_id=entry.entry_id, tag_id=tag.tag_id)
    )
    db_session.add(
        Share(
            entry_id=entry.entry_id,
            from_user_id=target_id,
            to_user_id=friend_id,
            key_ciphertext="ct",
            key_alg="XChaCha20-Poly1305",
            key_nonce="nonce",
            key_version=2,
        )
    )
    db_session.add(
        FriendSecret(
            user_id=target_id,
            friend_user_id=friend_id,
            ciphertext_b64="ct",
            alg="XChaCha20-Poly1305",
            nonce_b64="nonce",
            version=2,
        )
    )
    await db_session.commit()

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client") as mock_get_s3:
            mock_s3 = MagicMock()
            mock_get_s3.return_value = mock_s3
            res = await client.delete(
                f"/api/v1/admin/users/{target_id}", cookies=admin_cookies
            )
            assert res.status_code == 200

            # Verify S3 delete_object was called
            mock_s3.delete_object.assert_called_once()

            # Verify user and all relations are deleted
            result = await db_session.execute(select(User).where(User.id == target_id))
            assert result.scalar_one_or_none() is None
            result = await db_session.execute(
                select(MasterKeyChallenge).where(
                    MasterKeyChallenge.user_id == target_id
                )
            )
            assert result.scalar_one_or_none() is None
            result = await db_session.execute(
                select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == target_id)
            )
            assert result.scalar_one_or_none() is None
            result = await db_session.execute(
                select(CryptoIdentity).where(CryptoIdentity.user_id == target_id)
            )
            assert result.scalar_one_or_none() is None
            for model, column in (
                (Entry, Entry.user_id),
                (Tag, Tag.user_id),
                (ObjectMeta, ObjectMeta.user_id),
                (FriendRequest, FriendRequest.from_user_id),
                (HandshakeMessage, HandshakeMessage.sender_id),
                (Friendship, Friendship.user1_id),
                (Share, Share.from_user_id),
                (Friendship, Friendship.user2_id),
                (FriendSecret, FriendSecret.user_id),
                (OAuthAccount, OAuthAccount.user_id),
            ):
                rows = await db_session.execute(
                    select(model).where(column == target_id)
                )
                assert rows.scalars().all() == []

            friend_result = await db_session.execute(
                select(User).where(User.id == friend_id)
            )
            assert friend_result.scalar_one_or_none() is not None


@pytest.mark.asyncio
async def test_delete_user_s3_error_does_not_block(
    client: AsyncClient, admin_cookies, db_session
):
    """S3 deletion failure should not prevent user deletion (best-effort)."""
    target = User(display_name="S3 Error User", email="s3error@example.com")
    db_session.add(target)
    await db_session.flush()
    target_id = target.id

    obj_id = uuid.uuid4()
    db_session.add(
        ObjectMeta(
            object_id=obj_id,
            user_id=target_id,
            kind="text_json",
            content_type="text/plain",
            byte_size=100,
            checksum_sha256_b64="checksum",
        )
    )
    await db_session.commit()

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client") as mock_get_s3:
            mock_s3 = MagicMock()
            mock_s3.delete_object.side_effect = Exception("S3 down")
            mock_get_s3.return_value = mock_s3
            res = await client.delete(
                f"/api/v1/admin/users/{target_id}", cookies=admin_cookies
            )
            assert res.status_code == 200

            # User should still be deleted despite S3 error
            result = await db_session.execute(select(User).where(User.id == target_id))
            assert result.scalar_one_or_none() is None


# ── /entries/{entry_id} (DELETE) ──────────────────────────────────────


@pytest.mark.asyncio
async def test_delete_entry_unauthorized(client: AsyncClient):
    res = await client.delete(
        "/api/v1/admin/entries/00000000-0000-0000-0000-000000000000"
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_delete_entry_non_admin_forbidden(client: AsyncClient, normal_cookies):
    res = await client.delete(
        "/api/v1/admin/entries/00000000-0000-0000-0000-000000000000",
        cookies=normal_cookies,
    )
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_delete_non_public_entry_not_found(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    entry = Entry(
        user_id=admin_user.id,
        title="Private Entry",
        occurred_on=date(2026, 6, 1),
        text_object_id=uuid.UUID("00000000-0000-0000-0000-000000000099"),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.flush()
    entry_id = entry.entry_id
    await db_session.commit()

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.delete(
            f"/api/v1/admin/entries/{entry_id}", cookies=admin_cookies
        )
        assert res.status_code == 404


@pytest.mark.asyncio
async def test_delete_public_entry_success(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    entry = Entry(
        user_id=admin_user.id,
        title="Public Entry",
        occurred_on=date(2026, 6, 1),
        visibility="public",
        text_object_id=uuid.UUID("00000000-0000-0000-0000-000000000100"),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.flush()
    entry_id = entry.entry_id
    await db_session.commit()

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        res = await client.delete(
            f"/api/v1/admin/entries/{entry_id}", cookies=admin_cookies
        )
        assert res.status_code == 200


# ── /audit-log (GET) ─────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_audit_log_no_path(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.AUDIT_LOG_PATH", ""):
            res = await client.get("/api/v1/admin/audit-log", cookies=admin_cookies)
            assert res.status_code == 200
            assert res.json()["entries"] == []


@pytest.mark.asyncio
async def test_audit_log_with_file(client: AsyncClient, admin_cookies):
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        f.write("line1\nline2\nline3\n")
        log_path = f.name

    try:
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                res = await client.get("/api/v1/admin/audit-log", cookies=admin_cookies)
                assert res.status_code == 200
                data = res.json()
                assert len(data["entries"]) == 3
                assert data["total_lines"] == 3
                assert data["truncated"] is False
    finally:
        os.unlink(log_path)


@pytest.mark.asyncio
async def test_audit_log_pagination(client: AsyncClient, admin_cookies):
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        for i in range(50):
            f.write(f"line{i}\n")
        log_path = f.name

    try:
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                res = await client.get(
                    "/api/v1/admin/audit-log?limit=10", cookies=admin_cookies
                )
                assert res.status_code == 200
                data = res.json()
                assert len(data["entries"]) == 10
                assert data["total_lines"] == 50
                assert data["truncated"] is True
    finally:
        os.unlink(log_path)


@pytest.mark.asyncio
async def test_audit_log_limit_clamping_low(client: AsyncClient, admin_cookies):
    """limit < 1 should be clamped to AUDIT_LOG_PAGE_SIZE (100)."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        for i in range(10):
            f.write(f"line{i}\n")
        log_path = f.name

    try:
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                res = await client.get(
                    "/api/v1/admin/audit-log?limit=0", cookies=admin_cookies
                )
                assert res.status_code == 200
                data = res.json()
                assert len(data["entries"]) == 10
                assert data["truncated"] is False
    finally:
        os.unlink(log_path)


@pytest.mark.asyncio
async def test_audit_log_limit_clamping_high(client: AsyncClient, admin_cookies):
    """limit > 500 should be clamped to 500."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        for i in range(600):
            f.write(f"line{i}\n")
        log_path = f.name

    try:
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                res = await client.get(
                    "/api/v1/admin/audit-log?limit=1000", cookies=admin_cookies
                )
                assert res.status_code == 200
                data = res.json()
                assert len(data["entries"]) <= 500
                assert data["total_lines"] == 600
                assert data["truncated"] is True
    finally:
        os.unlink(log_path)


@pytest.mark.asyncio
async def test_audit_log_os_error(client: AsyncClient, admin_cookies):
    """A file that exists but cannot be read should raise 500 (OSError)."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".log", delete=False, encoding="utf-8"
    ) as f:
        f.write("some content\n")
        log_path = f.name

    try:
        # Simulate a read failure instead of chmod 000: CI containers often run
        # as root, where chmod 000 does not prevent reading.
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                with patch(
                    "app.api.admin.open",
                    side_effect=PermissionError("permission denied"),
                    create=True,
                ):
                    res = await client.get(
                        "/api/v1/admin/audit-log", cookies=admin_cookies
                    )
                    assert res.status_code == 500
                    assert res.json()["error"]["code"] == "internal_error"
    finally:
        os.unlink(log_path)


# ── Telegram webhook ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_telegram_webhook_status_no_token(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
            res = await client.get(
                "/api/v1/admin/telegram/webhook-status", cookies=admin_cookies
            )
            assert res.status_code == 200
            assert res.json()["configured"] is False


@pytest.mark.asyncio
async def test_telegram_set_webhook_no_token(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
            res = await client.post(
                "/api/v1/admin/telegram/set-webhook",
                json={"url": "https://example.com/webhook"},
                cookies=admin_cookies,
            )
            assert res.status_code == 503


@pytest.mark.asyncio
async def test_telegram_delete_webhook_no_token(client: AsyncClient, admin_cookies):
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", ""):
            res = await client.post(
                "/api/v1/admin/telegram/delete-webhook", cookies=admin_cookies
            )
            assert res.status_code == 503


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    res = await client.get("/health")
    assert res.status_code == 200


# ── Telegram webhook with mocked API ─────────────────────────────────


@pytest.mark.asyncio
async def test_telegram_webhook_status_with_mock(client: AsyncClient, admin_cookies):
    mock_data = {
        "ok": True,
        "result": {
            "url": "https://example.com/webhook",
            "has_custom_certificate": False,
            "pending_update_count": 5,
        },
    }
    mock_client = AsyncMock()
    mock_client.get = AsyncMock(return_value=HttpxResponse(200, json=mock_data))

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.return_value = mock_client
                res = await client.get(
                    "/api/v1/admin/telegram/webhook-status", cookies=admin_cookies
                )
                assert res.status_code == 200
                data = res.json()
                assert data["configured"] is True
                assert data["url"] == "https://example.com/webhook"


@pytest.mark.asyncio
async def test_telegram_set_webhook_with_mock(client: AsyncClient, admin_cookies):
    mock_client = AsyncMock()
    mock_client.post = AsyncMock(
        return_value=HttpxResponse(
            200, json={"ok": True, "description": "Webhook was set"}
        )
    )

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.return_value = mock_client
                res = await client.post(
                    "/api/v1/admin/telegram/set-webhook",
                    json={"url": "https://example.com/webhook"},
                    cookies=admin_cookies,
                )
                assert res.status_code == 200
                assert res.json()["ok"] is True


@pytest.mark.asyncio
async def test_telegram_set_webhook_api_error(client: AsyncClient, admin_cookies):
    mock_client = AsyncMock()
    mock_client.post = AsyncMock(
        return_value=HttpxResponse(
            200, json={"ok": False, "description": "invalid url"}
        )
    )

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.return_value = mock_client
                res = await client.post(
                    "/api/v1/admin/telegram/set-webhook",
                    json={"url": "not-a-url"},
                    cookies=admin_cookies,
                )
                assert res.status_code == 200
                assert res.json()["ok"] is False


@pytest.mark.asyncio
async def test_telegram_delete_webhook_with_mock(client: AsyncClient, admin_cookies):
    mock_client = AsyncMock()
    mock_client.post = AsyncMock(
        return_value=HttpxResponse(
            200, json={"ok": True, "description": "Webhook was deleted"}
        )
    )

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.return_value = mock_client
                res = await client.post(
                    "/api/v1/admin/telegram/delete-webhook", cookies=admin_cookies
                )
                assert res.status_code == 200
                assert res.json()["ok"] is True


@pytest.mark.asyncio
async def test_telegram_webhook_status_not_ok(client: AsyncClient, admin_cookies):
    mock_client = AsyncMock()
    mock_client.get = AsyncMock(
        return_value=HttpxResponse(
            200, json={"ok": False, "description": "Token not found"}
        )
    )

    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.return_value = mock_client
                res = await client.get(
                    "/api/v1/admin/telegram/webhook-status", cookies=admin_cookies
                )
                assert res.status_code == 200
                assert res.json()["configured"] is False


@pytest.mark.asyncio
async def test_telegram_webhook_status_exception(client: AsyncClient, admin_cookies):
    """Test the except Exception branch in get_telegram_webhook_status."""
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.side_effect = Exception("Connection error")
                res = await client.get(
                    "/api/v1/admin/telegram/webhook-status", cookies=admin_cookies
                )
                assert res.status_code == 200
                data = res.json()
                assert data["configured"] is False
                assert "Connection error" in data["error"]


@pytest.mark.asyncio
async def test_telegram_set_webhook_exception(client: AsyncClient, admin_cookies):
    """Test the except Exception branch in set_telegram_webhook."""
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.side_effect = Exception("Network failure")
                res = await client.post(
                    "/api/v1/admin/telegram/set-webhook",
                    json={"url": "https://example.com/webhook"},
                    cookies=admin_cookies,
                )
                assert res.status_code == 200
                assert res.json()["ok"] is False
                assert "Network failure" in res.json()["description"]


@pytest.mark.asyncio
async def test_telegram_delete_webhook_exception(client: AsyncClient, admin_cookies):
    """Test the except Exception branch in delete_telegram_webhook."""
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.core.config.settings.TELEGRAM_BOT_TOKEN", "fake:token"):
            with patch("app.api.admin.httpx.AsyncClient") as m:
                m.return_value.__aenter__.side_effect = Exception("Network failure")
                res = await client.post(
                    "/api/v1/admin/telegram/delete-webhook", cookies=admin_cookies
                )
                assert res.status_code == 200
                assert res.json()["ok"] is False
                assert "Network failure" in res.json()["description"]


@pytest.mark.asyncio
async def test_audit_log_error_handling(client: AsyncClient, admin_cookies):
    with tempfile.TemporaryDirectory() as tmpdir:
        log_path = os.path.join(tmpdir, "nonexistent")
        with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
            with patch("app.core.config.settings.AUDIT_LOG_PATH", log_path):
                res = await client.get("/api/v1/admin/audit-log", cookies=admin_cookies)
                assert res.status_code == 200
                assert res.json()["entries"] == []


# ── S3 Orphan Detection ─────────────────────────────────────────────


def _make_s3_paginator(s3_keys: list[str]):
    """Create a mock S3 paginator that returns the given keys."""
    pages = [
        {
            "Contents": [
                {"Key": k, "Size": 100, "LastModified": datetime.now(timezone.utc)}
                for k in s3_keys
            ]
        }
    ]
    if not pages[0]["Contents"]:
        pages = [{}]
    paginator = MagicMock()
    paginator.paginate.return_value = pages
    return paginator


def _make_s3_client(with_ghosts: bool = False):
    """Create a mock S3 client. Optionally includes ghost objects (keys not in DB)."""
    mock_s3 = MagicMock()
    if with_ghosts:
        paginator = _make_s3_paginator(
            [
                f"{uuid.uuid4()}/{uuid.uuid4()}",  # non-existent user/object → ghost
                f"{uuid.uuid4()}/{uuid.uuid4()}",  # non-existent user/object → ghost
            ]
        )
    else:
        paginator = _make_s3_paginator([])
    mock_s3.get_paginator.return_value = paginator
    mock_s3.delete_object = MagicMock()
    return mock_s3


@pytest.mark.asyncio
async def test_s3_orphans_empty(client: AsyncClient, admin_cookies):
    """GET /admin/s3-orphans returns empty when no orphans exist."""
    mock_s3 = _make_s3_client(with_ghosts=False)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            res = await client.get("/api/v1/admin/s3-orphans", cookies=admin_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["total_candidates"] == 0
    assert data["orphaned"] == []


@pytest.mark.asyncio
async def test_s3_orphans_with_ghosts(client: AsyncClient, admin_cookies):
    """GET /admin/s3-orphans detects ghost S3 objects with no DB record."""
    mock_s3 = _make_s3_client(with_ghosts=True)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            res = await client.get("/api/v1/admin/s3-orphans", cookies=admin_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data["total_candidates"] >= 2
    ghost_items = [o for o in data["orphaned"] if o["reason"] == "ghost_in_s3"]
    assert len(ghost_items) >= 2
    for item in ghost_items:
        assert item["status"] == "ghost"
        assert item["s3_key"] is not None


@pytest.mark.asyncio
async def test_s3_orphans_presigned_expired(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    """GET /admin/s3-orphans detects stale presigned objects."""
    old_time = datetime.now(timezone.utc) - timedelta(hours=48)
    obj = ObjectMeta(
        object_id=uuid.uuid4(),
        user_id=admin_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
        status="presigned",
        created_at=old_time,
    )
    db_session.add(obj)
    await db_session.commit()

    mock_s3 = _make_s3_client(with_ghosts=False)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            res = await client.get("/api/v1/admin/s3-orphans", cookies=admin_cookies)
    assert res.status_code == 200
    data = res.json()
    presigned_items = [
        o for o in data["orphaned"] if o["reason"] == "presigned_expired"
    ]
    assert len(presigned_items) >= 1


@pytest.mark.asyncio
async def test_s3_orphans_orphaned_no_entry(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    """GET /admin/s3-orphans detects committed objects not referenced by any entry."""
    obj = ObjectMeta(
        object_id=uuid.uuid4(),
        user_id=admin_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
        status="committed",
    )
    db_session.add(obj)
    await db_session.commit()

    mock_s3 = _make_s3_client(with_ghosts=False)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            res = await client.get("/api/v1/admin/s3-orphans", cookies=admin_cookies)
    assert res.status_code == 200
    data = res.json()
    orphaned_items = [o for o in data["orphaned"] if o["reason"] == "orphaned_no_entry"]
    assert len(orphaned_items) >= 1


@pytest.mark.asyncio
async def test_s3_orphans_committed_referenced_not_orphaned(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    """Committed objects referenced by an entry should NOT appear as orphans."""
    obj_id = uuid.uuid4()
    obj = ObjectMeta(
        object_id=obj_id,
        user_id=admin_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
        status="committed",
    )
    db_session.add(obj)
    entry = Entry(
        user_id=admin_user.id,
        title="Test Entry",
        occurred_on=date(2026, 6, 1),
        text_object_id=obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    mock_s3 = _make_s3_client(with_ghosts=False)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            res = await client.get("/api/v1/admin/s3-orphans", cookies=admin_cookies)
    assert res.status_code == 200
    data = res.json()
    orphaned_ids = [o["object_id"] for o in data["orphaned"] if o.get("object_id")]
    assert str(obj_id) not in orphaned_ids


@pytest.mark.asyncio
async def test_s3_orphans_cleanup_deletes(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    """POST /admin/s3-orphans/cleanup deletes stale presigned objects."""
    old_time = datetime.now(timezone.utc) - timedelta(hours=48)
    obj = ObjectMeta(
        object_id=uuid.uuid4(),
        user_id=admin_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
        status="presigned",
        created_at=old_time,
    )
    db_session.add(obj)
    await db_session.commit()

    mock_s3 = _make_s3_client(with_ghosts=False)
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            with patch("app.api.admin.settings.AUDIT_LOG_PATH", ""):
                res = await client.post(
                    "/api/v1/admin/s3-orphans/cleanup", cookies=admin_cookies
                )
    assert res.status_code == 200
    data = res.json()
    assert data["deleted_count"] >= 1
    assert data["failed_count"] == 0
    assert mock_s3.delete_object.called


@pytest.mark.asyncio
async def test_s3_orphans_cleanup_s3_error(
    client: AsyncClient, admin_cookies, db_session, admin_user
):
    """POST /admin/s3-orphans/cleanup handles S3 deletion errors gracefully."""
    old_time = datetime.now(timezone.utc) - timedelta(hours=48)
    obj = ObjectMeta(
        object_id=uuid.uuid4(),
        user_id=admin_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
        status="presigned",
        created_at=old_time,
    )
    db_session.add(obj)
    await db_session.commit()

    mock_s3 = MagicMock()
    mock_s3.get_paginator.return_value = _make_s3_paginator([])
    mock_s3.delete_object.side_effect = Exception("S3 error")
    with patch("app.core.config.settings.ADMIN_EMAILS", "admin@example.com"):
        with patch("app.api.admin.get_s3_client", return_value=mock_s3):
            with patch("app.api.admin.settings.AUDIT_LOG_PATH", ""):
                res = await client.post(
                    "/api/v1/admin/s3-orphans/cleanup", cookies=admin_cookies
                )
    assert res.status_code == 200
    data = res.json()
    assert data["failed_count"] >= 1
    assert len(data["errors"]) >= 1


@pytest.mark.asyncio
async def test_s3_orphans_requires_admin(client: AsyncClient, normal_cookies):
    """Both endpoints require admin access."""
    res = await client.get("/api/v1/admin/s3-orphans", cookies=normal_cookies)
    assert res.status_code == 403

    res = await client.post("/api/v1/admin/s3-orphans/cleanup", cookies=normal_cookies)
    assert res.status_code == 403


@pytest.mark.asyncio
async def test_s3_orphans_requires_auth(client: AsyncClient):
    """Both endpoints require authentication."""
    res = await client.get("/api/v1/admin/s3-orphans")
    assert res.status_code == 401

    res = await client.post("/api/v1/admin/s3-orphans/cleanup")
    assert res.status_code == 401


# ── Misc ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_endpoints_401(client: AsyncClient):
    for method, path in [
        ("GET", "/api/v1/admin/check"),
        ("GET", "/api/v1/admin/users"),
        ("DELETE", "/api/v1/admin/users/00000000-0000-0000-0000-000000000000"),
        ("DELETE", "/api/v1/admin/entries/00000000-0000-0000-0000-000000000000"),
        ("GET", "/api/v1/admin/audit-log"),
        ("GET", "/api/v1/admin/telegram/webhook-status"),
        ("POST", "/api/v1/admin/telegram/set-webhook"),
        ("POST", "/api/v1/admin/telegram/delete-webhook"),
    ]:
        if method == "GET":
            res = await client.get(path)
        elif method == "DELETE":
            res = await client.delete(path)
        else:
            res = await client.post(path, json={})
        assert res.status_code == 401, f"{method} {path} should return 401"

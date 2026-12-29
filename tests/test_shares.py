"""Tests for shares endpoints."""

import pytest
from httpx import AsyncClient
import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import select

from app.core.security import create_access_token
from app.models.entry import ObjectMeta, Share
from app.models.user import User


@pytest.mark.asyncio
async def test_shares_requires_auth(client: AsyncClient):
    """Test shares endpoints require auth."""
    res = await client.post(
        "/api/v1/shares",
        json={
            "entry_id": str(uuid.uuid4()),
            "to_user_id": str(uuid.uuid4()),
            "entry_key_wrapped_for_recipient": {
                "ciphertext_b64": "dGVzdA==",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "bm9uY2U=",
                "version": 1,
            },
        },
    )
    assert res.status_code == 401

    res = await client.get("/api/v1/shares/incoming")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_shares_incoming_empty(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test incoming shares returns empty list."""
    res = await client.get("/api/v1/shares/incoming", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "shares" in data
    assert data["shares"] == []


@pytest.mark.asyncio
async def test_create_share_creates_and_lists(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test creating a share and listing it."""
    # Create a friend first
    friend_payload = {
        "provider": "google",
        "code": "mock_share_friend",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=friend_payload)
    friend_token = res.json()["access_token"]
    friend_id = res.json()["user"]["user_id"]

    # Get our user ID
    me = await client.get("/api/v1/me", cookies=auth_cookies)
    my_id = me.json()["user_id"]

    # Create an entry
    entry_payload = {
        "title": "Share Test",
        "starred": False,
        "occurred_on": "2026-06-15",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "dGVzdC1rZXk=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "dGVzdC1tYW5pZmVzdA==",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": str(uuid.uuid4()),
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=entry_payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # Share
    share_payload = {
        "entry_id": entry_id,
        "to_user_id": friend_id,
        "entry_key_wrapped_for_recipient": {
            "ciphertext_b64": "dGVzdC1zaGFyZS1rZXk=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 1,
        },
    }
    res = await client.post("/api/v1/shares", json=share_payload, cookies=auth_cookies)
    assert res.status_code == 200

    # Friend should see it in incoming
    friend_cookies = {"access_token": friend_token}
    res = await client.get("/api/v1/shares/incoming", cookies=friend_cookies)
    assert res.status_code == 200
    data = res.json()
    assert len(data["shares"]) >= 1
    share_entry_ids = [s["entry_id"] for s in data["shares"]]
    assert entry_id in share_entry_ids


def _entry_payload(text_object_id: str) -> dict:
    return {
        "title": "Share Test",
        "starred": False,
        "occurred_on": "2026-06-15",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "dGVzdC1rZXk=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "dGVzdC1tYW5pZmVzdA==",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "dGVzdC1ub25jZQ==",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": text_object_id,
            "image_object_ids": [],
        },
    }


def _share_payload(entry_id: str, to_user_id: str, ciphertext: str) -> dict:
    return {
        "entry_id": entry_id,
        "to_user_id": to_user_id,
        "entry_key_wrapped_for_recipient": {
            "ciphertext_b64": ciphertext,
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 2,
        },
    }


@pytest.mark.asyncio
async def test_create_share_replaces_existing_active_share(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    test_user: User,
    db_session,
):
    """Re-sharing the same entry updates the active row instead of duplicating it."""
    friend = User(display_name="friend@example.com")
    db_session.add(friend)
    await db_session.commit()
    await db_session.refresh(friend)
    friend_cookies = {"access_token": create_access_token(subject=str(friend.id))}

    res = await client.post(
        "/api/v1/entries",
        json=_entry_payload(str(uuid.uuid4())),
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    entry_id = res.json()["entry_id"]

    for ciphertext in ("b2xk", "bmV3"):
        res = await client.post(
            "/api/v1/shares",
            json=_share_payload(entry_id, str(friend.id), ciphertext),
            cookies=auth_cookies,
        )
        assert res.status_code == 200

    rows = (
        await db_session.execute(
            select(Share).where(Share.entry_id == uuid.UUID(entry_id))
        )
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].key_ciphertext == "bmV3"

    res = await client.get("/api/v1/shares/incoming", cookies=friend_cookies)
    assert res.status_code == 200
    assert len(res.json()["shares"]) == 1

    res = await client.get(
        f"/api/v1/entries/share-key/{entry_id}", cookies=friend_cookies
    )
    assert res.status_code == 200
    assert res.json()["entry_key_wrapped_for_recipient"]["ciphertext_b64"] == "bmV3"


@pytest.mark.asyncio
async def test_share_key_and_download_tolerate_duplicate_share_rows(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    test_user: User,
    db_session,
):
    """Legacy duplicate active shares must not raise MultipleResultsFound."""
    friend = User(display_name="friend@example.com")
    db_session.add(friend)
    await db_session.commit()
    await db_session.refresh(friend)
    friend_cookies = {"access_token": create_access_token(subject=str(friend.id))}

    text_object_id = str(uuid.uuid4())
    res = await client.post(
        "/api/v1/entries",
        json=_entry_payload(text_object_id),
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    entry_id = res.json()["entry_id"]

    db_session.add(
        ObjectMeta(
            object_id=uuid.UUID(text_object_id),
            user_id=test_user.id,
            kind="text_json",
            content_type="application/octet-stream",
            byte_size=10,
            checksum_sha256_b64="hash",
            status="committed",
        )
    )
    now = datetime.now(timezone.utc)
    db_session.add_all(
        [
            Share(
                entry_id=uuid.UUID(entry_id),
                from_user_id=test_user.id,
                to_user_id=friend.id,
                key_ciphertext="b2xk",
                key_alg="XChaCha20-Poly1305",
                key_nonce="bm9uY2U=",
                key_version=2,
                created_at=now - timedelta(minutes=5),
            ),
            Share(
                entry_id=uuid.UUID(entry_id),
                from_user_id=test_user.id,
                to_user_id=friend.id,
                key_ciphertext="bmV3",
                key_alg="XChaCha20-Poly1305",
                key_nonce="bm9uY2U=",
                key_version=2,
                created_at=now,
            ),
        ]
    )
    await db_session.commit()

    res = await client.get(
        f"/api/v1/entries/share-key/{entry_id}", cookies=friend_cookies
    )
    assert res.status_code == 200
    assert res.json()["entry_key_wrapped_for_recipient"]["ciphertext_b64"] == "bmV3"

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": text_object_id}]},
        cookies=friend_cookies,
    )
    assert res.status_code == 200
    downloads = res.json()["downloads"]
    assert any(d["object_id"] == text_object_id for d in downloads)

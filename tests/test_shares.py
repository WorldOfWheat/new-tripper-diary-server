"""Tests for shares endpoints."""

import pytest
from httpx import AsyncClient
import uuid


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

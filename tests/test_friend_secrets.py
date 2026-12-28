"""
Tests for friend_secrets endpoints.
"""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_friend_secrets_empty(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test getting friend secrets returns empty list initially."""
    res = await client.get("/api/v1/friend-secrets", cookies=auth_cookies)
    assert res.status_code == 200
    assert res.json() == {"secrets": []}


@pytest.mark.asyncio
async def test_friend_secrets_requires_auth(client: AsyncClient):
    """Test friend secrets endpoints require auth."""
    res = await client.get("/api/v1/friend-secrets")
    assert res.status_code == 401

    res = await client.put(
        "/api/v1/friend-secrets",
        json={
            "friend_user_id": "00000000-0000-0000-0000-000000000001",
            "wrapped_secret": {
                "ciphertext_b64": "dGVzdA==",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "bm9uY2U=",
                "version": 1,
            },
        },
    )
    assert res.status_code == 401

    res = await client.delete(
        "/api/v1/friend-secrets/00000000-0000-0000-0000-000000000001"
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_friend_secrets_crud(
    client: AsyncClient, auth_cookies: dict[str, str], db_session
):
    """Test creating, reading, and deleting friend secrets."""
    from app.models.user import User

    friend = User(display_name="Friend User", email="friend-secret@example.com")
    db_session.add(friend)
    await db_session.commit()
    friend_id = str(friend.id)

    # Create
    res = await client.put(
        "/api/v1/friend-secrets",
        json={
            "friend_user_id": friend_id,
            "wrapped_secret": {
                "ciphertext_b64": "dGVzdC1zZWNyZXQ=",
                "alg": "XChaCha20-Poly1305",
                "nonce_b64": "bm9uY2U=",
                "aad_b64": "YWFk",
                "version": 2,
            },
        },
        cookies=auth_cookies,
    )
    assert res.status_code in (200, 201, 204)

    # Read
    res = await client.get("/api/v1/friend-secrets", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert len(data["secrets"]) == 1
    assert data["secrets"][0]["friend_user_id"] == friend_id
    assert data["secrets"][0]["wrapped_secret"]["aad_b64"] == "YWFk"
    assert data["secrets"][0]["wrapped_secret"]["version"] == 2

    # Delete non-existent returns 404
    res = await client.delete(
        "/api/v1/friend-secrets/00000000-0000-0000-0000-000000099999",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

    # Delete existing
    res = await client.delete(
        f"/api/v1/friend-secrets/{friend_id}",
        cookies=auth_cookies,
    )
    assert res.status_code in (200, 204)

    # Verify empty
    res = await client.get("/api/v1/friend-secrets", cookies=auth_cookies)
    assert len(res.json()["secrets"]) == 0

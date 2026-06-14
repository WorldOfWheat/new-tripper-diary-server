"""
Extended tests for auth covering additional flows.
"""

import pytest
from httpx import AsyncClient
from unittest.mock import patch


@pytest.mark.asyncio
async def test_oauth_callback_github(client: AsyncClient):
    """Test GitHub OAuth callback."""
    payload = {
        "provider": "github",
        "code": "mock_github_code",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["user"]["display_name"].startswith("GitHub User")


@pytest.mark.asyncio
async def test_oauth_callback_duplicate_login(client: AsyncClient):
    """Test that the same OAuth account logs in again (returns same user)."""
    payload = {
        "provider": "google",
        "code": "mock_duplicate_user",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res1 = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res1.status_code == 200
    user_id1 = res1.json()["user"]["user_id"]

    # Second login with same code should return the same user
    res2 = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res2.status_code == 200
    user_id2 = res2.json()["user"]["user_id"]
    assert user_id2 == user_id1


@pytest.mark.asyncio
async def test_oauth_callback_unauthorized_provider(client: AsyncClient):
    """Test that an unsupported provider returns an error."""
    payload = {
        "provider": "unknown_provider",
        "code": "code",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_refresh_token_invalid(client: AsyncClient):
    """Test refreshing with invalid token returns 401."""
    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": "invalid_refresh_token"},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_expired(client: AsyncClient):
    """Test refreshing with expired token returns 401."""
    # Create an expired JWT manually
    from jose import jwt
    from app.core.config import settings
    import time

    expired_token = jwt.encode(
        {"sub": "test", "exp": int(time.time()) - 3600, "jti": "test-jti"},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": expired_token},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_logout_with_refresh_token(client: AsyncClient, auth_cookies):
    """Test logout with a valid refresh token."""
    from app.core.security import create_refresh_token

    refresh_token_str, jti = create_refresh_token(subject="test-user-id")

    res = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": refresh_token_str},
        cookies=auth_cookies,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_oauth_providers_list(client: AsyncClient):
    """Test OAuth providers endpoint returns configured providers."""
    res = await client.get("/api/v1/auth/oauth/providers")
    assert res.status_code == 200
    data = res.json()
    assert "providers" in data
    assert "registration_enabled" in data

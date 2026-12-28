"""
Extended tests for auth covering additional flows (aiming for 90% coverage).
"""

import pytest
from httpx import AsyncClient
from unittest.mock import AsyncMock, patch
from jose import jwt
from app.core.config import settings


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


# ── Coverage improvements below ──


@pytest.mark.asyncio
async def test_oauth_callback_invalid_state(client: AsyncClient):
    """Test OAuth callback with invalid state returns 403."""
    # Override the global autouse patch that always returns True
    from unittest.mock import patch as _patch

    with _patch("app.api.auth._validate_oauth_state", side_effect=lambda s: False):
        payload = {
            "provider": "google",
            "code": "mock_code",
            "redirect_uri": "http://localhost/callback",
            "state": "non_existent_state_token_xyz",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert res.status_code == 403
    assert "invalid_oauth_state" in res.text


@pytest.mark.asyncio
async def test_oauth_callback_google_not_configured(client: AsyncClient):
    """Test OAuth callback returns 400 when Google is not configured."""
    with patch("app.core.config.settings.GOOGLE_CLIENT_ID", ""):
        payload = {
            "provider": "google",
            "code": "mock_code",
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 400
        assert "not configured" in res.text


@pytest.mark.asyncio
async def test_oauth_callback_github_not_configured(client: AsyncClient):
    """Test OAuth callback returns 400 when GitHub is not configured."""
    with patch("app.core.config.settings.GITHUB_CLIENT_ID", ""):
        payload = {
            "provider": "github",
            "code": "mock_code",
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 400
        assert "not configured" in res.text


@pytest.mark.asyncio
async def test_oauth_callback_registration_disabled(client: AsyncClient):
    """Test OAuth callback returns 403 when registration is disabled."""
    with patch("app.core.config.settings.REGISTRATION_ENABLED", False):
        payload = {
            "provider": "google",
            "code": "new_user_code",
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 403
        assert "registration_disabled" in res.text


@pytest.mark.asyncio
async def test_oauth_callback_google_exchange_exception(client: AsyncClient):
    """Test OAuth callback handles Google token exchange failure."""
    with patch(
        "app.api.auth._exchange_google_token",
        side_effect=Exception("Token exchange failed"),
    ):
        payload = {
            "provider": "google",
            "code": "bad_code",
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 502


@pytest.mark.asyncio
async def test_oauth_callback_github_exchange_exception(client: AsyncClient):
    """Test OAuth callback handles GitHub token exchange failure."""
    with patch(
        "app.api.auth._exchange_github_token",
        side_effect=Exception("Token exchange failed"),
    ):
        payload = {
            "provider": "github",
            "code": "bad_code",
            "redirect_uri": "http://localhost/callback",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 502


@pytest.mark.asyncio
async def test_refresh_invalid_token_type(client: AsyncClient):
    """Test refresh with token that has wrong type returns 401."""
    from app.core.config import settings
    import time

    # Create an access token (type=access, not type=refresh)
    access_token = jwt.encode(
        {
            "sub": "test",
            "exp": int(time.time()) + 3600,
            "jti": "test-jti",
            "type": "access",
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": access_token},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_no_jti(client: AsyncClient):
    """Test refresh with token missing jti returns 401."""
    from app.core.config import settings
    import time

    token = jwt.encode(
        {"sub": "test", "exp": int(time.time()) + 3600, "type": "refresh"},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": token},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_revoked(client: AsyncClient, db_session):
    """Test refresh with revoked token returns 401."""
    from app.models.user import RefreshToken, User
    from datetime import datetime, timedelta, timezone
    from app.core.security import create_refresh_token

    user = User(display_name="revoked_test")
    db_session.add(user)
    await db_session.flush()

    refresh_token_str, jti = create_refresh_token(subject=str(user.id))

    payload = jwt.decode(
        refresh_token_str, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
    )
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    # Store and immediately revoke
    rt = RefreshToken(
        jti=jti,
        user_id=user.id,
        expires_at=expires_at,
        revoked_at=datetime.now(timezone.utc),
    )
    db_session.add(rt)
    await db_session.commit()

    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token_str},
    )
    assert res.status_code == 401
    assert "revoked" in res.text


@pytest.mark.asyncio
async def test_refresh_token_user_not_found(
    client: AsyncClient, db_session, foreign_keys_off
):
    """Test refresh when the user no longer exists returns 401."""
    from app.models.user import RefreshToken
    from datetime import datetime, timezone
    from app.core.security import create_refresh_token
    import uuid

    # Create a refresh token for a non-existent user
    fake_user_id = uuid.uuid4()
    refresh_token_str, jti = create_refresh_token(subject=str(fake_user_id))

    payload = jwt.decode(
        refresh_token_str, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
    )
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    rt = RefreshToken(jti=jti, user_id=fake_user_id, expires_at=expires_at)
    db_session.add(rt)
    await db_session.commit()

    res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token_str},
    )
    assert res.status_code == 401
    assert "User not found" in res.text


@pytest.mark.asyncio
async def test_oauth_providers_registration_disabled(client: AsyncClient):
    """Test OAuth providers endpoint shows registration_disabled flag."""
    with patch("app.core.config.settings.REGISTRATION_ENABLED", False):
        res = await client.get("/api/v1/auth/oauth/providers")
        assert res.status_code == 200
        assert res.json()["registration_enabled"] is False


@pytest.mark.asyncio
async def test_client_ip_real_ip_header(client: AsyncClient):
    """Test client IP extraction from X-Real-IP header."""
    payload = {
        "provider": "google",
        "code": "ip_test_code",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post(
        "/api/v1/auth/oauth/callback",
        json=payload,
        headers={"X-Real-IP": "10.0.0.1"},
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_client_ip_direct(client: AsyncClient):
    """Test client IP extraction from direct connection (no proxy headers)."""
    payload = {
        "provider": "google",
        "code": "ip_direct_test",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post(
        "/api/v1/auth/oauth/callback",
        json=payload,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_logout_with_invalid_refresh_token(client: AsyncClient, auth_cookies):
    """Test logout with invalid refresh token should not raise errors."""
    res = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": "invalid_jwt_token"},
        cookies=auth_cookies,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_oauth_providers_no_google(client: AsyncClient):
    """Test providers list when Google is not configured."""
    with patch("app.core.config.settings.GOOGLE_CLIENT_ID", ""):
        res = await client.get("/api/v1/auth/oauth/providers")
        assert res.status_code == 200
        providers = [p["provider"] for p in res.json()["providers"]]
        assert "google" not in providers


@pytest.mark.asyncio
async def test_oauth_providers_no_github(client: AsyncClient):
    """Test providers list when GitHub is not configured."""
    with patch("app.core.config.settings.GITHUB_CLIENT_ID", ""):
        res = await client.get("/api/v1/auth/oauth/providers")
        assert res.status_code == 200
        providers = [p["provider"] for p in res.json()["providers"]]
        assert "github" not in providers


@pytest.mark.asyncio
async def test_oauth_providers_keycloak(client: AsyncClient):
    """Test providers list includes Keycloak when configured."""
    with (
        patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        patch(
            "app.core.config.settings.OIDC_ISSUER_URL",
            "https://keycloak.example.com",
        ),
        patch(
            "app.api.auth._discover_oidc_config",
            new=AsyncMock(
                return_value={
                    "authorization_endpoint": "https://keycloak.example.com/auth",
                }
            ),
        ),
    ):
        res = await client.get("/api/v1/auth/oauth/providers")
        assert res.status_code == 200
        providers = [p["provider"] for p in res.json()["providers"]]
        assert "oidc" in providers


@pytest.mark.asyncio
async def test_oauth_providers_keycloak_discovery_fails(client: AsyncClient):
    """Test providers list excludes Keycloak when OIDC discovery fails."""
    with (
        patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        patch(
            "app.core.config.settings.OIDC_ISSUER_URL",
            "https://keycloak.example.com",
        ),
        patch(
            "app.api.auth._discover_oidc_config",
            new=AsyncMock(return_value=None),
        ),
    ):
        res = await client.get("/api/v1/auth/oauth/providers")
        assert res.status_code == 200
        providers = [p["provider"] for p in res.json()["providers"]]
        assert "oidc" not in providers


@pytest.mark.asyncio
async def test_client_ip_forwarded_for(client: AsyncClient):
    """Test client IP extraction from X-Forwarded-For header."""
    payload = {
        "provider": "google",
        "code": "forwarded_test",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state",
    }
    res = await client.post(
        "/api/v1/auth/oauth/callback",
        json=payload,
        headers={"X-Forwarded-For": "192.168.1.1, 10.0.0.1"},
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_oauth_callback_keycloak(client: AsyncClient):
    """Test Keycloak OAuth callback."""
    from unittest.mock import patch as _patch, AsyncMock

    mock_userinfo = {
        "sub": "kc_sub_123",
        "email": "kcuser@example.com",
        "display_name": "Keycloak User",
        "avatar_url": "https://example.com/avatar.png",
    }
    with (
        _patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        _patch("app.core.config.settings.OIDC_CLIENT_SECRET", "kc-secret"),
        _patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        _patch(
            "app.core.config.settings.OIDC_ISSUER_URL",
            "https://keycloak.example.com",
        ),
        _patch(
            "app.api.auth._discover_oidc_config",
            new=AsyncMock(
                return_value={
                    "authorization_endpoint": "https://keycloak.example.com/auth",
                    "token_endpoint": "https://keycloak.example.com/token",
                    "userinfo_endpoint": "https://keycloak.example.com/userinfo",
                }
            ),
        ),
        _patch(
            "app.api.auth._exchange_oidc_token",
            new=AsyncMock(return_value=mock_userinfo),
        ),
    ):
        payload = {
            "provider": "oidc",
            "code": "kc_auth_code",
            "redirect_uri": "http://localhost/kc",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert "access_token" in data
        assert data["user"]["display_name"] == "Keycloak User"


@pytest.mark.asyncio
async def test_oauth_callback_keycloak_not_configured(client: AsyncClient):
    """Test Keycloak callback when Keycloak is not fully configured."""
    from unittest.mock import patch as _patch

    with (
        _patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        _patch("app.core.config.settings.OIDC_CLIENT_SECRET", ""),
        _patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        _patch("app.core.config.settings.OIDC_ISSUER_URL", ""),
    ):
        payload = {
            "provider": "oidc",
            "code": "code",
            "redirect_uri": "http://localhost/kc",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 400
        assert "not configured" in res.text


@pytest.mark.asyncio
async def test_oauth_callback_keycloak_discovery_fails(client: AsyncClient):
    """Test Keycloak callback when OIDC discovery fails."""
    from unittest.mock import patch as _patch

    with (
        _patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        _patch("app.core.config.settings.OIDC_CLIENT_SECRET", "kc-secret"),
        _patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        _patch(
            "app.core.config.settings.OIDC_ISSUER_URL",
            "https://keycloak.example.com",
        ),
        _patch(
            "app.api.auth._discover_oidc_config",
            new=AsyncMock(return_value=None),
        ),
    ):
        payload = {
            "provider": "oidc",
            "code": "code",
            "redirect_uri": "http://localhost/kc",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 502


@pytest.mark.asyncio
async def test_oauth_callback_keycloak_exchange_exception(client: AsyncClient):
    """Test Keycloak callback when token exchange fails."""
    from unittest.mock import patch as _patch

    with (
        _patch("app.core.config.settings.OIDC_CLIENT_ID", "kc-client"),
        _patch("app.core.config.settings.OIDC_CLIENT_SECRET", "kc-secret"),
        _patch("app.core.config.settings.OIDC_REDIRECT_URI", "http://localhost/kc"),
        _patch(
            "app.core.config.settings.OIDC_ISSUER_URL",
            "https://keycloak.example.com",
        ),
        _patch(
            "app.api.auth._discover_oidc_config",
            new=AsyncMock(
                return_value={
                    "authorization_endpoint": "https://keycloak.example.com/auth",
                    "token_endpoint": "https://keycloak.example.com/token",
                    "userinfo_endpoint": "https://keycloak.example.com/userinfo",
                }
            ),
        ),
        _patch(
            "app.api.auth._exchange_oidc_token",
            new=AsyncMock(side_effect=Exception("Keycloak exchange failed")),
        ),
    ):
        payload = {
            "provider": "oidc",
            "code": "bad_code",
            "redirect_uri": "http://localhost/kc",
            "state": "mock_state",
        }
        res = await client.post("/api/v1/auth/oauth/callback", json=payload)
        assert res.status_code == 502

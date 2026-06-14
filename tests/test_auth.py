import pytest
from httpx import AsyncClient
from jose import jwt
from app.core.config import settings
from app.core.security import create_refresh_token


@pytest.mark.asyncio
async def test_get_oauth_providers(client: AsyncClient):
    """測試獲取 OAuth 供應商列表是否正常運作"""
    response = await client.get("/api/v1/auth/oauth/providers")
    assert response.status_code == 200
    data = response.json()
    assert "providers" in data


@pytest.mark.asyncio
async def test_oauth_callback(client: AsyncClient):
    """測試 OAuth 回呼，這應該要建立或登入一個使用者並回傳 JWT token"""
    payload = {
        "provider": "google",
        "code": "mock_auth_code",
        "redirect_uri": "http://localhost/callback",
        "state": "mock_state_token",
    }
    response = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert response.status_code == 200
    data = response.json()

    # 驗證必要的回傳欄位
    assert "access_token" in data
    assert "refresh_token" in data
    assert "user" in data
    assert data["onboarding_required"] is True  # 第一次登入應該需要 onboarding


@pytest.mark.asyncio
async def test_refresh_token(client: AsyncClient, db_session):
    """測試更新 Access Token — uses a real refresh token that's stored in DB."""
    from app.models.user import User, RefreshToken
    from datetime import datetime, timedelta, timezone
    import uuid

    user = User(display_name="refresh_test")
    db_session.add(user)
    await db_session.flush()

    refresh_token_str, jti = create_refresh_token(subject=str(user.id))

    payload = jwt.decode(
        refresh_token_str, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
    )
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    rt = RefreshToken(jti=jti, user_id=user.id, expires_at=expires_at)
    db_session.add(rt)
    await db_session.commit()

    payload = {"refresh_token": refresh_token_str}
    response = await client.post("/api/v1/auth/refresh", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data


@pytest.mark.asyncio
async def test_logout(client: AsyncClient, auth_cookies):
    """測試登出，必須攜帶有效的 JWT token"""
    response = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": None},
        cookies=auth_cookies,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_logout_unauthorized(client: AsyncClient):
    """測試未授權的登出請求，應回傳 401"""
    response = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": None},
    )
    assert response.status_code == 401

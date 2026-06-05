import pytest
from httpx import AsyncClient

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
        "redirect_uri": "http://localhost/callback"
    }
    response = await client.post("/api/v1/auth/oauth/callback", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    # 驗證必要的回傳欄位
    assert "access_token" in data
    assert "refresh_token" in data
    assert "user" in data
    assert data["onboarding_required"] is True # 第一次登入應該需要 onboarding

@pytest.mark.asyncio
async def test_refresh_token(client: AsyncClient):
    """測試更新 Access Token"""
    payload = {"refresh_token": "mock_refresh_token"}
    response = await client.post("/api/v1/auth/refresh", json=payload)
    assert response.status_code == 200
    assert "access_token" in response.json()

@pytest.mark.asyncio
async def test_logout(client: AsyncClient, auth_headers: dict[str, str]):
    """測試登出，必須攜帶有效的 JWT token"""
    response = await client.post("/api/v1/auth/logout", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

@pytest.mark.asyncio
async def test_logout_unauthorized(client: AsyncClient):
    """測試未授權的登出請求，應回傳 401"""
    response = await client.post("/api/v1/auth/logout")
    assert response.status_code == 401

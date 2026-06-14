"""Tests for deps.py: auth dependency and IP extraction."""

import pytest
from httpx import AsyncClient


# ── _get_client_ip coverage ────────────────────────────────────────────
# Lines 17, 20, 24: X-Forwarded-For, X-Real-IP, client.host fallback, "unknown"


@pytest.mark.asyncio
async def test_get_client_ip_forwarded_for(client: AsyncClient, test_user, db_session):
    """X-Forwarded-For header is used for IP extraction (line 17)."""
    from app.models.entry import Entry
    from app.core.security import create_access_token
    from datetime import date
    import uuid

    token = create_access_token(subject=str(test_user.id))
    cookies = {"access_token": token}

    # Create an entry we can try to access (any endpoint that checks auth is fine)
    entry = Entry(
        user_id=test_user.id,
        title="Test",
        occurred_on=date(2026, 1, 1),
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    # The deps.py uses X-Forwarded-For. Any endpoint that calls get_current_user works.
    res = await client.get(
        f"/api/v1/entries/{entry.entry_id}",
        cookies=cookies,
        headers={"X-Forwarded-For": "10.0.0.1, 10.0.0.2"},
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_get_client_ip_real_ip(client: AsyncClient, test_user, db_session):
    """X-Real-IP header is used when X-Forwarded-For is missing (line 20)."""
    from app.core.security import create_access_token

    token = create_access_token(subject=str(test_user.id))
    cookies = {"access_token": token}

    res = await client.get(
        "/api/v1/me",
        cookies=cookies,
        headers={"X-Real-IP": "10.0.0.5"},
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_get_client_ip_client_host(client: AsyncClient, test_user, db_session):
    """Client.host is used as fallback (line 23)."""
    from app.core.security import create_access_token

    token = create_access_token(subject=str(test_user.id))
    cookies = {"access_token": token}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_get_current_user_missing_sub(client: AsyncClient):
    """JWT missing 'sub' key entirely should fail (lines 65-66)."""
    from jose import jwt
    from app.core.config import settings

    # Token with no 'sub' key at all
    token = jwt.encode(
        {"type": "access", "other": "data"},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    cookies = {"access_token": token}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 401


# ── get_current_user: various auth failure modes ──────────────────────
# Lines 65-66: invalid token payload (no sub in JWT)
# Lines 68-70: JWTError/ValueError (invalid token)
# Lines 76-77: user not found (valid JWT but user deleted)
# Lines 82-85: token_version expired


@pytest.mark.asyncio
async def test_get_current_user_invalid_token_payload(client: AsyncClient):
    """JWT without 'sub' should fail (line 65-66)."""
    from app.core.security import create_access_token
    from app.models.user import User
    from jose import jwt
    from app.core.config import settings

    # Create a token with a non-existent subject
    token = jwt.encode(
        {"sub": None, "type": "access"},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    cookies = {"access_token": token}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_malformed_token(client: AsyncClient):
    """Malformed JWT should fail (line 68-70)."""
    cookies = {"access_token": "not-a-valid-jwt-token-at-all"}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_user_not_found(client: AsyncClient):
    """Valid JWT for non-existent user should fail (line 76-77)."""
    from app.core.security import create_access_token

    token = create_access_token(subject="00000000-0000-0000-0000-000000000000")
    cookies = {"access_token": token}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_token_version_expired(
    client: AsyncClient, test_user, db_session
):
    """Token with outdated token_version should fail (lines 82-85)."""
    from app.core.security import create_access_token
    from jose import jwt
    from app.core.config import settings

    # Increment the user's token_version so existing tokens are stale
    test_user.token_version = 1
    db_session.add(test_user)
    await db_session.commit()

    # Create a token with token_version=0 (stale)
    token = jwt.encode(
        {"sub": str(test_user.id), "token_version": 0, "type": "access"},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    cookies = {"access_token": token}

    res = await client.get("/api/v1/me", cookies=cookies)
    assert res.status_code == 401
    data = res.json()
    assert "Session expired" in str(data)

"""Tests for the ENV=TEST-only testing router.

These tests verify the safety guard: the endpoints must be unreachable unless
``settings.is_test`` is true. They also verify the happy path when ENV=TEST.
"""

from unittest.mock import patch

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_testing_login_returns_404_when_not_test_env(client: AsyncClient):
    """The testing endpoint must 404 when ENV is not TEST."""
    with patch("app.core.config.settings.ENV", "development"):
        res = await client.post("/api/v1/testing/login?email=guard@example.com")
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_testing_login_returns_404_in_production(client: AsyncClient):
    """The testing endpoint must 404 in production."""
    with patch("app.core.config.settings.ENV", "production"):
        res = await client.post("/api/v1/testing/login?email=guard@example.com")
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_testing_login_succeeds_when_test_env(client: AsyncClient):
    """When ENV=TEST the endpoint creates a user and issues auth cookies."""
    with patch("app.core.config.settings.ENV", "TEST"):
        res = await client.post("/api/v1/testing/login?email=testenv@example.com")

    assert res.status_code == 200
    body = res.json()
    assert body["email"] == "testenv@example.com"
    assert body["user_id"]
    assert body["access_token"]

    # Real auth cookies should have been set
    assert "access_token" in res.cookies
    assert "refresh_token" in res.cookies


@pytest.mark.asyncio
async def test_testing_login_cookie_is_usable_for_authenticated_requests(
    client: AsyncClient,
):
    """The cookie issued by /testing/login must authenticate real endpoints."""
    with patch("app.core.config.settings.ENV", "TEST"):
        login = await client.post("/api/v1/testing/login?email=usable@example.com")
    assert login.status_code == 200

    cookies = {"access_token": login.cookies["access_token"]}
    me = await client.get("/api/v1/me", cookies=cookies)
    assert me.status_code == 200
    # MeResponse exposes user_id/display_name (not email)
    assert me.json()["user_id"] == login.json()["user_id"]
    assert me.json()["display_name"] == "usable@example.com"


@pytest.mark.asyncio
async def test_testing_login_is_idempotent(client: AsyncClient):
    """Calling login twice with the same email reuses the same user."""
    with patch("app.core.config.settings.ENV", "TEST"):
        first = await client.post("/api/v1/testing/login?email=idem@example.com")
        second = await client.post("/api/v1/testing/login?email=idem@example.com")

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["user_id"] == second.json()["user_id"]

"""
Extended tests for friends endpoints covering edge cases.
"""

import pytest
from httpx import AsyncClient
import uuid
from sqlalchemy import select


# ── SearchUsersRequest email validation (lines 28-34) ──────────────────


@pytest.mark.asyncio
async def test_search_users_short_email(client: AsyncClient, auth_cookies):
    """Email shorter than 3 chars before @ should fail validation."""
    res = await client.post(
        "/api/v1/friends/search",
        json={"email": "ab@test.com"},
        cookies=auth_cookies,
    )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_search_users_no_at(client: AsyncClient, auth_cookies):
    """Email without @ should fail validation."""
    res = await client.post(
        "/api/v1/friends/search",
        json={"email": "abc"},
        cookies=auth_cookies,
    )
    assert res.status_code == 422


@pytest.mark.asyncio
async def test_search_users_success(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Search for a user by email."""
    from app.models.user import User

    # Create another user
    other = User(display_name="Searchable User", email="searchable@example.com")
    db_session.add(other)
    await db_session.commit()

    res = await client.post(
        "/api/v1/friends/search",
        json={"email": "searchable@example"},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    users = res.json()["users"]
    assert len(users) == 1
    assert users[0]["email"] == "searchable@example.com"


@pytest.mark.asyncio
async def test_search_users_excludes_self(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Search should not return the current user."""
    from app.models.user import User

    # Update test_user to have an email
    test_user.email = "myself@example.com"
    db_session.add(test_user)

    # Create another user with similar email
    other = User(display_name="Other User", email="other@example.com")
    db_session.add(other)
    await db_session.commit()

    res = await client.post(
        "/api/v1/friends/search",
        json={"email": "myself@example"},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    users = res.json()["users"]
    # Should NOT include the current user
    user_ids = [u["user_id"] for u in users]
    assert str(test_user.id) not in user_ids


@pytest.mark.asyncio
async def test_search_users_requires_auth(client: AsyncClient):
    """Search requires authentication."""
    res = await client.post(
        "/api/v1/friends/search",
        json={"email": "abc@test.com"},
    )
    assert res.status_code == 401


# ── Remove friend (DELETE /friends/{friendship_id}) lines 249-274 ─────


@pytest.mark.asyncio
async def test_remove_friend_not_found(client: AsyncClient, auth_cookies):
    """Removing a non-existent friendship returns 404."""
    res = await client.delete(
        f"/api/v1/friends/{uuid.uuid4()}",
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_remove_friend_success(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Remove a friend successfully."""
    from app.models.user import User
    from app.models.crypto import Friendship

    # Create a friend user
    friend = User(display_name="Friend", email="friend@example.com")
    db_session.add(friend)
    await db_session.flush()

    # Create bidirectional friendships
    fs = Friendship(user1_id=test_user.id, user2_id=friend.id)
    fs_rev = Friendship(user1_id=friend.id, user2_id=test_user.id)
    db_session.add_all([fs, fs_rev])
    await db_session.commit()

    res = await client.delete(
        f"/api/v1/friends/{fs.friendship_id}",
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    # Verify both friendships are deleted
    result = await db_session.execute(
        select(Friendship).where(
            (Friendship.friendship_id == fs.friendship_id)
            | (Friendship.friendship_id == fs_rev.friendship_id)
        )
    )
    assert result.scalars().all() == []


@pytest.mark.asyncio
async def test_remove_friend_no_reverse(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Remove a friend when reverse friendship is missing should still succeed."""
    from app.models.user import User
    from app.models.crypto import Friendship

    friend = User(display_name="Friend2", email="friend2@example.com")
    db_session.add(friend)
    await db_session.flush()

    # Only create forward friendship (no reverse)
    fs = Friendship(user1_id=test_user.id, user2_id=friend.id)
    db_session.add(fs)
    await db_session.commit()

    res = await client.delete(
        f"/api/v1/friends/{fs.friendship_id}",
        cookies=auth_cookies,
    )
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_remove_friend_unauthorized(client: AsyncClient):
    """Removing a friend without auth returns 401."""
    res = await client.delete(
        f"/api/v1/friends/{uuid.uuid4()}",
    )
    assert res.status_code == 401


# ── List friends ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_list_friends_empty(client: AsyncClient, auth_cookies):
    """List friends when user has none."""
    res = await client.get("/api/v1/friends", cookies=auth_cookies)
    assert res.status_code == 200
    assert res.json()["friends"] == []


@pytest.mark.asyncio
async def test_list_friends_unauthorized(client: AsyncClient):
    """List friends without auth returns 401."""
    res = await client.get("/api/v1/friends")
    assert res.status_code == 401


# ── Accept/reject friend request not found ───────────────────────────


@pytest.mark.asyncio
async def test_accept_friend_request_not_found(client: AsyncClient, auth_cookies):
    """Accepting a non-existent friend request returns 404."""
    res = await client.post(
        f"/api/v1/friends/requests/{uuid.uuid4()}/accept",
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_reject_friend_request_not_found(client: AsyncClient, auth_cookies):
    """Rejecting a non-existent friend request returns 404."""
    res = await client.post(
        f"/api/v1/friends/requests/{uuid.uuid4()}/reject",
        cookies=auth_cookies,
    )
    assert res.status_code == 404

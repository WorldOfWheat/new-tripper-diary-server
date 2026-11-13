"""
Extended tests for entry endpoints including the dates endpoint and additional edge cases.
"""

import pytest
import pytest_asyncio
import uuid
from httpx import AsyncClient
from unittest.mock import patch
from sqlalchemy import select
from app.models.user import User
from app.models.entry import Entry as EntryModel
from app.core.security import create_access_token


@pytest_asyncio.fixture
async def normal_user(db_session):
    user = User(display_name="Normal User", email="normal@example.com")
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
def normal_cookies(normal_user):
    token = create_access_token(subject=str(normal_user.id))
    return {"access_token": token}


@pytest.mark.asyncio
async def test_entry_dates_empty(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test /entries/dates returns empty list when user has no entries."""
    res = await client.get("/api/v1/entries/dates", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert data == {"dates": []}


@pytest.mark.asyncio
async def test_entry_dates_with_entries(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test /entries/dates returns distinct dates when user has entries."""
    # Create two entries on the same date, one on a different date
    for date_str in ["2026-06-01", "2026-06-01", "2026-06-15"]:
        payload = {
            "title": f"Entry on {date_str}",
            "starred": False,
            "occurred_on": date_str,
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
                "text_object_id": "00000000-0000-0000-0000-000000000001",
                "image_object_ids": [],
            },
        }
        await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)

    res = await client.get("/api/v1/entries/dates", cookies=auth_cookies)
    assert res.status_code == 200
    data = res.json()
    assert "dates" in data
    # Should have 2 distinct dates (2026-06-01 appears twice, should be deduped)
    assert sorted(data["dates"]) == ["2026-06-01", "2026-06-15"]


@pytest.mark.asyncio
async def test_entry_dates_requires_auth(client: AsyncClient):
    """Test /entries/dates returns 401 when not authenticated."""
    res = await client.get("/api/v1/entries/dates")
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_list_entries_sort_and_filter(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test entries list endpoint with sort and starred filter."""
    # Create entries with different dates and starred status
    dates = ["2026-06-10", "2026-06-11", "2026-06-12"]
    for i, date_str in enumerate(dates):
        payload = {
            "title": f"Entry {i}",
            "starred": i == 1,  # Only middle one starred
            "occurred_on": date_str,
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
                "text_object_id": "00000000-0000-0000-0000-000000000099",
                "image_object_ids": [],
            },
        }
        await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)

    # Test starred filter
    res = await client.get("/api/v1/entries?starred=true", cookies=auth_cookies)
    assert res.status_code == 200
    entries = res.json()["entries"]
    assert len(entries) == 1
    assert entries[0]["title"] == "Entry 1"

    # Test sort ascending
    res = await client.get("/api/v1/entries?sort=occurred_on_asc", cookies=auth_cookies)
    assert res.status_code == 200
    entries = res.json()["entries"]
    assert len(entries) == 3
    assert entries[0]["occurred_on"] == "2026-06-10"

    # Test pagination with limit
    res = await client.get(
        "/api/v1/entries?limit=2&sort=occurred_on_desc", cookies=auth_cookies
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["entries"]) == 2
    assert data["next_cursor"] is not None

    # Test cursor pagination
    cursor = data["next_cursor"]
    res = await client.get(
        f"/api/v1/entries?cursor={cursor}&sort=occurred_on_desc", cookies=auth_cookies
    )
    assert res.status_code == 200
    page2 = res.json()
    assert len(page2["entries"]) == 1
    assert page2["next_cursor"] is None

    # Test public entry visibility
    pub_payload = {
        "title": "Public Test",
        "starred": False,
        "occurred_on": "2026-06-20",
        "visibility": "public",
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000100",
            "image_object_ids": [],
        },
    }
    await client.post("/api/v1/entries", json=pub_payload, cookies=auth_cookies)

    # Can access own public entry detail
    res = await client.get(
        "/api/v1/entries?sort=occurred_on_desc", cookies=auth_cookies
    )
    assert res.status_code == 200
    entries = res.json()["entries"]
    titles = [e["title"] for e in entries]
    assert "Public Test" in titles


@pytest.mark.asyncio
async def test_get_entry_detail_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that requesting a non-existent entry returns 404."""
    res = await client.get(
        "/api/v1/entries/00000000-0000-0000-0000-000000000000",
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_patch_entry(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test patching entry metadata."""
    payload = {
        "title": "Original Title",
        "starred": False,
        "occurred_on": "2026-06-01",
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
            "text_object_id": "00000000-0000-0000-0000-000000000002",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # Patch title and starred
    patch = {"title": "Updated Title", "starred": True}
    res = await client.patch(
        f"/api/v1/entries/{entry_id}", json=patch, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Verify
    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert res.json()["title"] == "Updated Title"
    assert res.json()["starred"] is True

    # Patch with null fields (no-op patch)
    res = await client.patch(
        f"/api/v1/entries/{entry_id}", json={}, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Patch non-existent entry returns 404
    res = await client.patch(
        "/api/v1/entries/00000000-0000-0000-0000-000000000000",
        json={"title": "Nope"},
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_replace_entry_payload(client: AsyncClient, auth_cookies: dict[str, str]):
    """Test replacing entry payload (PUT /entries/{id}/payload)."""
    payload = {
        "title": "Re-encrypt Test",
        "starred": False,
        "occurred_on": "2026-06-01",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "b2xkLWtleQ==",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "b2xkLW5vbmNl",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "b2xkLW1hbmlmZXN0",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "b2xkLW5vbmNl",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000003",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # Replace payload
    new_payload = {
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "bmV3LWtleQ==",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bmV3LW5vbmNl",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "bmV3LW1hbmlmZXN0",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bmV3LW5vbmNl",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000004",
            "image_object_ids": [],
        },
    }
    res = await client.put(
        f"/api/v1/entries/{entry_id}/payload",
        json=new_payload,
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    # Verify updated payload
    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    detail = res.json()
    assert detail["entry_key_wrapped_by_master"]["ciphertext_b64"] == "bmV3LWtleQ=="


# ── New tests for 90%+ coverage ─────────────────────────────────────


@pytest.mark.asyncio
async def test_list_entries_from_to_filter(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test list_entries with from/to date filters."""
    for date_str in ["2026-06-01", "2026-06-15", "2026-06-30"]:
        payload = {
            "title": f"Entry {date_str}",
            "starred": False,
            "occurred_on": date_str,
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
                "text_object_id": "00000000-0000-0000-0000-000000000005",
                "image_object_ids": [],
            },
        }
        await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)

    # Test from filter (should exclude 2026-06-01)
    res = await client.get("/api/v1/entries?from=2026-06-10", cookies=auth_cookies)
    assert res.status_code == 200
    dates = [e["occurred_on"] for e in res.json()["entries"]]
    assert "2026-06-01" not in dates
    assert "2026-06-15" in dates
    assert "2026-06-30" in dates

    # Test to filter (should exclude 2026-06-30)
    res = await client.get("/api/v1/entries?to=2026-06-20", cookies=auth_cookies)
    assert res.status_code == 200
    dates = [e["occurred_on"] for e in res.json()["entries"]]
    assert "2026-06-01" in dates
    assert "2026-06-15" in dates
    assert "2026-06-30" not in dates


@pytest.mark.asyncio
async def test_list_entries_invalid_cursor(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test list_entries with invalid cursor returns 400."""
    res = await client.get(
        "/api/v1/entries?cursor=invalid-cursor", cookies=auth_cookies
    )
    assert res.status_code == 400
    assert "Invalid cursor" in res.json()["error"]["message"]


@pytest.mark.asyncio
async def test_list_entries_cursor_ascending(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test cursor pagination with ascending sort."""
    for i in range(5):
        payload = {
            "title": f"Entry {i}",
            "starred": False,
            "occurred_on": "2026-06-01",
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
        await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)

    # Get first page ascending
    res = await client.get(
        "/api/v1/entries?limit=2&sort=occurred_on_asc", cookies=auth_cookies
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["entries"]) == 2
    cursor = data["next_cursor"]
    assert cursor is not None

    # Get second page ascending
    res = await client.get(
        f"/api/v1/entries?cursor={cursor}&sort=occurred_on_asc&limit=2",
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["entries"]) == 2


@pytest.mark.asyncio
async def test_list_public_entries(client: AsyncClient, auth_cookies, db_session):
    """Test listing public entries."""
    # Create a public entry
    payload = {
        "title": "Public Entry",
        "starred": False,
        "occurred_on": "2026-06-01",
        "visibility": "public",
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000101",
            "image_object_ids": [],
        },
    }
    await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)

    # Create a private entry (should NOT appear)
    priv_payload = {
        "title": "Private Entry",
        "starred": False,
        "occurred_on": "2026-06-02",
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000102",
            "image_object_ids": [],
        },
    }
    await client.post("/api/v1/entries", json=priv_payload, cookies=auth_cookies)

    # List public entries (no auth required)
    res = await client.get("/api/v1/entries/public")
    assert res.status_code == 200
    entries = res.json()["entries"]
    titles = [e["title"] for e in entries]
    assert "Public Entry" in titles
    assert "Private Entry" not in titles


@pytest.mark.asyncio
async def test_create_entry_without_encryption_fields(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Creating a public entry without encryption fields should succeed."""
    payload = {
        "title": "Public No Encrypt",
        "starred": False,
        "occurred_on": "2026-06-01",
        "visibility": "public",
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000103",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)
    assert res.status_code == 200
    entry_id = res.json()["entry_id"]

    # Get detail should work, entry_key and manifest should be None
    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert res.status_code == 200
    detail = res.json()
    assert detail["entry_key_wrapped_by_master"] is None
    assert detail["payload_manifest_cipher"] is None


@pytest.mark.asyncio
async def test_patch_entry_occurred_on_and_visibility(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test patching occurred_on and visibility."""
    payload = {
        "title": "Patch Test",
        "starred": False,
        "occurred_on": "2026-06-01",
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
            "text_object_id": "00000000-0000-0000-0000-000000000010",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    # Patch occurred_on and visibility
    patch = {"occurred_on": "2026-07-01", "visibility": "friends"}
    res = await client.patch(
        f"/api/v1/entries/{entry_id}", json=patch, cookies=auth_cookies
    )
    assert res.status_code == 200

    # Verify
    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert res.json()["occurred_on"] == "2026-07-01"
    assert res.json()["visibility"] == "friends"


@pytest.mark.asyncio
async def test_delete_entry_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test deleting a non-existent entry returns 404."""
    res = await client.delete(
        "/api/v1/entries/00000000-0000-0000-0000-000000000000",
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_replace_payload_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test replace payload on non-existent entry returns 404."""
    payload = {
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "a2V5",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "bWFuaWZlc3Q=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000001",
            "image_object_ids": [],
        },
    }
    res = await client.put(
        "/api/v1/entries/00000000-0000-0000-0000-000000000000/payload",
        json=payload,
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_get_entry_detail_as_owner(
    client: AsyncClient, test_user, auth_cookies, db_session
):
    """Test request: _entry_to_detail with owner info populated."""
    payload = {
        "title": "Detail Test",
        "starred": False,
        "occurred_on": "2026-06-01",
        "entry_key_wrapped_by_master": {
            "ciphertext_b64": "a2V5",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 1,
        },
        "payload_manifest_cipher": {
            "ciphertext_b64": "bWFuaWZlc3Q=",
            "alg": "XChaCha20-Poly1305",
            "nonce_b64": "bm9uY2U=",
            "version": 1,
        },
        "payload_objects": {
            "text_object_id": "00000000-0000-0000-0000-000000000020",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=auth_cookies)
    entry_id = res.json()["entry_id"]

    res = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert res.status_code == 200
    detail = res.json()
    assert detail["owner"]["display_name"] == test_user.display_name
    assert detail["entry_key_wrapped_by_master"] is not None
    assert detail["payload_manifest_cipher"] is not None


@pytest.mark.asyncio
async def test_list_friends_entries_no_friends(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test friends entries endpoint returns empty when user has no friends."""
    res = await client.get("/api/v1/entries/friends", cookies=auth_cookies)
    assert res.status_code == 200
    assert res.json()["entries"] == []


@pytest.mark.asyncio
async def test_list_friends_entries_with_data(
    client: AsyncClient,
    auth_cookies,
    normal_user,
    normal_cookies,
    test_user,
    db_session,
):
    """Test friends entries endpoint returns friends' entries."""
    from app.models.crypto import Friendship
    from app.models.entry import Entry
    from datetime import date
    import uuid

    # Create a friendship where test_user is user1 and normal_user is user2
    db_session.add(Friendship(user1_id=test_user.id, user2_id=normal_user.id))
    await db_session.commit()

    # Normal user creates a "friends" visibility entry
    payload = {
        "title": "Friend's Entry",
        "starred": False,
        "occurred_on": "2026-06-01",
        "visibility": "friends",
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
            "text_object_id": "00000000-0000-0000-0000-000000000200",
            "image_object_ids": [],
        },
    }
    res = await client.post("/api/v1/entries", json=payload, cookies=normal_cookies)
    assert res.status_code == 200

    # Normal user creates a private entry (should NOT appear)
    priv_payload = {
        "title": "Private Entry",
        "starred": False,
        "occurred_on": "2026-06-02",
        "visibility": "private",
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
            "text_object_id": "00000000-0000-0000-0000-000000000201",
            "image_object_ids": [],
        },
    }
    await client.post("/api/v1/entries", json=priv_payload, cookies=normal_cookies)

    # test_user fetches friends entries — should see normal_user's friends entry
    res = await client.get("/api/v1/entries/friends", cookies=auth_cookies)
    assert res.status_code == 200
    entries = res.json()["entries"]
    titles = [e["title"] for e in entries]
    assert "Friend's Entry" in titles
    assert "Private Entry" not in titles


@pytest.mark.asyncio
async def test_get_entry_share_key_own_entry(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test that getting share key for own entry returns 400."""
    from app.models.entry import Entry
    from datetime import date
    import uuid

    entry = Entry(
        user_id=test_user.id,
        title="Own Entry",
        occurred_on=date(2026, 6, 1),
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.get(
        f"/api/v1/entries/share-key/{entry.entry_id}",
        cookies=auth_cookies,
    )
    assert res.status_code == 400
    assert "Use your master key" in res.json()["error"]["message"]


@pytest.mark.asyncio
async def test_get_entry_share_key_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test that getting share key for non-existent entry returns 404."""
    res = await client.get(
        "/api/v1/entries/share-key/00000000-0000-0000-0000-000000000000",
        cookies=auth_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_get_entry_share_key_shared_via_share_table(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test getting share key via direct Share record."""
    from app.models.entry import Entry, Share
    from datetime import date, datetime, timezone
    import uuid

    entry = Entry(
        user_id=test_user.id,
        title="Shared Entry",
        occurred_on=date(2026, 6, 1),
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.flush()

    share = Share(
        entry_id=entry.entry_id,
        from_user_id=test_user.id,
        to_user_id=normal_user.id,
        key_ciphertext="shared_key_ct",
        key_alg="aes-256-gcm",
        key_nonce="nonce123",
        key_aad="aad123",
        key_version=1,
    )
    db_session.add(share)
    await db_session.commit()

    # Normal user fetches share key
    res = await client.get(
        f"/api/v1/entries/share-key/{entry.entry_id}",
        cookies=normal_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["entry_key_wrapped_for_recipient"]["ciphertext_b64"] == "shared_key_ct"


@pytest.mark.asyncio
async def test_get_entry_share_key_friends_no_share(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test that friends visibility without share record returns 404."""
    from app.models.entry import Entry
    from app.models.crypto import Friendship
    from datetime import date
    import uuid

    # Create friendship: test_user -> normal_user
    db_session.add(Friendship(user1_id=test_user.id, user2_id=normal_user.id))

    entry = Entry(
        user_id=test_user.id,
        title="Friends Entry",
        occurred_on=date(2026, 6, 1),
        visibility="friends",
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    # Normal user tries to get share key — friends visibility but no share record
    res = await client.get(
        f"/api/v1/entries/share-key/{entry.entry_id}",
        cookies=normal_cookies,
    )
    assert res.status_code == 404


@pytest.mark.asyncio
async def test_get_entry_share_key_not_authorized(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test that non-friend non-share user gets 404 for private entry."""
    from app.models.entry import Entry
    from datetime import date
    import uuid

    entry = Entry(
        user_id=test_user.id,
        title="Private Entry",
        occurred_on=date(2026, 6, 1),
        visibility="private",
        text_object_id=uuid.uuid4(),
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.get(
        f"/api/v1/entries/share-key/{entry.entry_id}",
        cookies=normal_cookies,
    )
    assert res.status_code == 404

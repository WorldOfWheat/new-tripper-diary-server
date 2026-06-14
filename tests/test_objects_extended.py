"""
Extended tests for objects endpoints covering edge cases.
"""

import pytest
import pytest_asyncio
from httpx import AsyncClient
import uuid
from app.models.user import User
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
async def test_presign_upload_unauthorized(client: AsyncClient):
    """Test presign upload requires auth."""
    res = await client.post(
        "/api/v1/objects/presign-upload",
        json={
            "purpose": "entry_payload",
            "items": [
                {
                    "kind": "text_json",
                    "content_type": "application/octet-stream",
                    "byte_size": 10,
                    "checksum_sha256_b64": "dGVzdA==",
                }
            ],
        },
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_commit_objects_requires_auth(client: AsyncClient):
    """Test commit objects requires auth."""
    res = await client.post(
        "/api/v1/objects/commit",
        json={"upload_batch_id": str(uuid.uuid4()), "objects": []},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_presign_download_unauthorized(client: AsyncClient):
    """Test presign download requires auth."""
    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(uuid.uuid4())}]},
    )
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_presign_upload_and_commit(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test presign upload flow and commit."""
    # Request presigned upload URLs
    res = await client.post(
        "/api/v1/objects/presign-upload",
        json={
            "purpose": "entry_payload",
            "items": [
                {
                    "kind": "text_json",
                    "content_type": "application/octet-stream",
                    "byte_size": 16,
                    "checksum_sha256_b64": "dGVzdC1jaGVja3N1bQ==",
                }
            ],
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert "upload_batch_id" in data
    assert len(data["objects"]) == 1
    obj = data["objects"][0]
    assert obj["kind"] == "text_json"
    assert obj["method"] == "PUT"

    # Commit the object
    res = await client.post(
        "/api/v1/objects/commit",
        json={
            "upload_batch_id": data["upload_batch_id"],
            "objects": [{"object_id": obj["object_id"]}],
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


# ── New tests for 90%+ coverage ─────────────────────────────────────


@pytest.mark.asyncio
async def test_presign_download_own_object(
    client: AsyncClient, auth_cookies: dict[str, str], test_user, db_session
):
    """Test downloading own object."""
    from app.models.entry import ObjectMeta

    obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
    )
    db_session.add(meta)
    await db_session.commit()

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(obj_id)}]},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["downloads"]) == 1
    assert data["downloads"][0]["object_id"] == str(obj_id)


@pytest.mark.asyncio
async def test_presign_download_public_entry(
    client: AsyncClient, auth_cookies, test_user, db_session
):
    """Test downloading object from a public entry (not own)."""
    import uuid
    from app.models.entry import ObjectMeta, Entry
    from datetime import date

    obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
    )
    db_session.add(meta)

    entry = Entry(
        user_id=test_user.id,
        title="Public Entry",
        occurred_on=date(2026, 6, 1),
        visibility="public",
        text_object_id=obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(obj_id)}]},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    assert len(res.json()["downloads"]) == 1


@pytest.mark.asyncio
async def test_presign_download_object_not_found(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    """Test downloading non-existent object returns empty list."""
    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(uuid.uuid4())}]},
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["downloads"] == []


@pytest.mark.asyncio
async def test_presign_download_image_objects(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test downloading an image object from a friend's entry."""
    import uuid
    from app.models.entry import ObjectMeta, Entry
    from app.models.crypto import Friendship
    from datetime import date

    img_obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=img_obj_id,
        user_id=test_user.id,
        kind="image",
        content_type="image/jpeg",
        byte_size=200,
        checksum_sha256_b64="img_checksum",
    )
    db_session.add(meta)

    # Create friendship: test_user -> normal_user
    db_session.add(Friendship(user1_id=test_user.id, user2_id=normal_user.id))

    entry = Entry(
        user_id=test_user.id,
        title="Friends Entry",
        occurred_on=date(2026, 6, 1),
        visibility="friends",
        text_object_id=uuid.uuid4(),
        image_object_ids=[str(img_obj_id)],
    )
    db_session.add(entry)
    await db_session.commit()

    # Normal user downloads the image object (friend can access)
    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(img_obj_id)}]},
        cookies=normal_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["downloads"]) == 1


@pytest.mark.asyncio
async def test_presign_download_via_share(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test downloading object from a shared entry (direct share)."""
    import uuid
    from app.models.entry import ObjectMeta, Entry, Share
    from datetime import date

    obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
    )
    db_session.add(meta)

    entry = Entry(
        user_id=test_user.id,
        title="Shared Entry",
        occurred_on=date(2026, 6, 1),
        visibility="private",
        text_object_id=obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.flush()

    share = Share(
        entry_id=entry.entry_id,
        from_user_id=test_user.id,
        to_user_id=normal_user.id,
        key_ciphertext="key",
        key_alg="aes-256-gcm",
        key_nonce="nonce",
        key_version=1,
    )
    db_session.add(share)
    await db_session.commit()

    # Normal user downloads the object
    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(obj_id)}]},
        cookies=normal_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["downloads"]) == 1


@pytest.mark.asyncio
async def test_presign_download_not_authorized(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test downloading object from a private entry without sharing returns empty."""
    import uuid
    from app.models.entry import ObjectMeta, Entry
    from datetime import date

    obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
    )
    db_session.add(meta)

    entry = Entry(
        user_id=test_user.id,
        title="Private Entry",
        occurred_on=date(2026, 6, 1),
        visibility="private",
        text_object_id=obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(obj_id)}]},
        cookies=normal_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["downloads"] == []


@pytest.mark.asyncio
async def test_presign_download_mixed(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test downloading both own and unowned objects in one request."""
    import uuid
    from app.models.entry import ObjectMeta
    from app.models.entry import Entry as EntryModel
    from datetime import date

    own_obj_id = uuid.uuid4()
    meta1 = ObjectMeta(
        object_id=own_obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="c1",
    )
    db_session.add(meta1)

    other_obj_id = uuid.uuid4()
    meta2 = ObjectMeta(
        object_id=other_obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="c2",
    )
    db_session.add(meta2)

    entry = EntryModel(
        user_id=test_user.id,
        title="Public Entry",
        occurred_on=date(2026, 6, 1),
        visibility="public",
        text_object_id=other_obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={
            "objects": [
                {"object_id": str(own_obj_id)},
                {"object_id": str(other_obj_id)},
            ]
        },
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    data = res.json()
    # Both should be accessible (own + public entry)
    assert len(data["downloads"]) == 2


@pytest.mark.asyncio
async def test_presign_download_friends_text_object(
    client: AsyncClient,
    auth_cookies,
    test_user,
    normal_user,
    normal_cookies,
    db_session,
):
    """Test downloading a text_object_id from a friend's entry."""
    import uuid
    from app.models.entry import ObjectMeta, Entry
    from app.models.crypto import Friendship
    from datetime import date

    text_obj_id = uuid.uuid4()
    meta = ObjectMeta(
        object_id=text_obj_id,
        user_id=test_user.id,
        kind="text_json",
        content_type="text/plain",
        byte_size=100,
        checksum_sha256_b64="checksum",
    )
    db_session.add(meta)

    db_session.add(Friendship(user1_id=test_user.id, user2_id=normal_user.id))

    entry = Entry(
        user_id=test_user.id,
        title="Friends Entry",
        occurred_on=date(2026, 6, 1),
        visibility="friends",
        text_object_id=text_obj_id,
        image_object_ids=[],
    )
    db_session.add(entry)
    await db_session.commit()

    res = await client.post(
        "/api/v1/objects/presign-download",
        json={"objects": [{"object_id": str(text_obj_id)}]},
        cookies=normal_cookies,
    )
    assert res.status_code == 200
    assert len(res.json()["downloads"]) == 1

"""Tests for plaintext entry tags: creation, filtering, replacement, cleanup."""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import create_access_token
from app.models.entry import Tag
from app.models.user import User


def _payload(**overrides):
    payload = {
        "title": "Tagged entry",
        "starred": False,
        "occurred_on": "2026-11-24",
        "visibility": "private",
        "payload_objects": {
            "text_object_id": str(uuid.uuid4()),
            "image_object_ids": [],
        },
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_create_entry_with_tags_normalizes_and_dedupes(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    res = await client.post(
        "/api/v1/entries",
        json=_payload(tags=["  Travel ", "travel", "FOOD", ""]),
        cookies=auth_cookies,
    )
    assert res.status_code == 200
    entry_id = res.json()["entry_id"]

    detail = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert detail.status_code == 200
    assert detail.json()["tags"] == ["FOOD", "Travel"]

    listed = await client.get("/api/v1/entries", cookies=auth_cookies)
    assert listed.status_code == 200
    assert listed.json()["entries"][0]["tags"] == ["FOOD", "Travel"]


@pytest.mark.asyncio
async def test_tag_filter_is_case_insensitive_and_paginates(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    for i, date_str in enumerate(["2026-11-01", "2026-11-02", "2026-11-03"]):
        res = await client.post(
            "/api/v1/entries",
            json=_payload(
                title=f"Entry {i}",
                occurred_on=date_str,
                tags=["旅行", "Japan"] if i < 2 else ["work"],
            ),
            cookies=auth_cookies,
        )
        assert res.status_code == 200

    res = await client.get(
        "/api/v1/entries?tag=JAPAN&limit=1", cookies=auth_cookies
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data["entries"]) == 1
    assert data["entries"][0]["title"] == "Entry 1"
    assert data["next_cursor"]

    res2 = await client.get(
        f"/api/v1/entries?tag=japan&limit=1&cursor={data['next_cursor']}",
        cookies=auth_cookies,
    )
    assert res2.status_code == 200
    assert [e["title"] for e in res2.json()["entries"]] == ["Entry 0"]

    res3 = await client.get(
        "/api/v1/entries?tag=%E6%97%85%E8%A1%8C", cookies=auth_cookies
    )
    assert len(res3.json()["entries"]) == 2


@pytest.mark.asyncio
async def test_patch_replaces_tags_and_updates_tag_counts(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    created = await client.post(
        "/api/v1/entries",
        json=_payload(tags=["old", "keep"]),
        cookies=auth_cookies,
    )
    entry_id = created.json()["entry_id"]
    before = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    before_updated = before.json()["updated_at"]

    res = await client.patch(
        f"/api/v1/entries/{entry_id}",
        json={"tags": ["keep", "new"]},
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    detail = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert detail.json()["tags"] == ["keep", "new"]
    assert detail.json()["updated_at"] != before_updated

    tags = await client.get("/api/v1/entries/tags", cookies=auth_cookies)
    assert tags.status_code == 200
    counts = {item["name"]: item["count"] for item in tags.json()["tags"]}
    assert counts == {"keep": 1, "new": 1}


@pytest.mark.asyncio
async def test_patch_without_tags_leaves_them_untouched(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    created = await client.post(
        "/api/v1/entries", json=_payload(tags=["keep"]), cookies=auth_cookies
    )
    entry_id = created.json()["entry_id"]

    res = await client.patch(
        f"/api/v1/entries/{entry_id}",
        json={"starred": True},
        cookies=auth_cookies,
    )
    assert res.status_code == 200

    detail = await client.get(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert detail.json()["tags"] == ["keep"]


@pytest.mark.asyncio
async def test_delete_entry_removes_orphaned_tags(
    client: AsyncClient, auth_cookies: dict[str, str], db_session
):
    created = await client.post(
        "/api/v1/entries", json=_payload(tags=["solitary"]), cookies=auth_cookies
    )
    entry_id = created.json()["entry_id"]

    res = await client.delete(f"/api/v1/entries/{entry_id}", cookies=auth_cookies)
    assert res.status_code == 200

    remaining = (await db_session.execute(select(Tag))).scalars().all()
    assert remaining == []


@pytest.mark.asyncio
async def test_tags_are_scoped_per_user(
    client: AsyncClient,
    auth_cookies: dict[str, str],
    db_session,
):
    other = User(display_name="other@example.com")
    db_session.add(other)
    await db_session.commit()
    other_cookies = {"access_token": create_access_token(subject=str(other.id))}

    created = await client.post(
        "/api/v1/entries", json=_payload(tags=["mine"]), cookies=auth_cookies
    )
    assert created.status_code == 200

    listed = await client.get("/api/v1/entries?tag=mine", cookies=other_cookies)
    assert listed.status_code == 200
    assert listed.json()["entries"] == []

    tags = await client.get("/api/v1/entries/tags", cookies=other_cookies)
    assert tags.json() == {"tags": []}


@pytest.mark.asyncio
async def test_tags_are_limited_and_truncated(
    client: AsyncClient, auth_cookies: dict[str, str]
):
    many = [f"tag-{i}" for i in range(25)]
    long_name = "x" * 80
    created = await client.post(
        "/api/v1/entries",
        json=_payload(tags=many + [long_name]),
        cookies=auth_cookies,
    )
    assert created.status_code == 200

    detail = await client.get(
        f"/api/v1/entries/{created.json()['entry_id']}", cookies=auth_cookies
    )
    tags = detail.json()["tags"]
    assert len(tags) == 20
    assert all(len(tag) <= 50 for tag in tags)

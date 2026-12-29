import json
import base64
import re
import unicodedata
import uuid
from datetime import date, datetime, timezone
from uuid import UUID

from pydantic import BaseModel
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import and_, delete, func, or_, select, tuple_

from app.schemas import entries as schemas
from app.schemas.core import StatusOk, UserSummary
from app.db.database import get_db
from app.models.user import User
from app.models.entry import Entry, Share, Tag, entry_tags
from app.models.crypto import Friendship
from app.api.deps import get_current_user

router = APIRouter(prefix="/entries", tags=["Entries"])

MAX_TAGS_PER_ENTRY = 20
MAX_TAG_LENGTH = 50


def _normalize_tag(raw: str) -> tuple[str, str] | None:
    """Return ``(display_name, normalized_name)`` or ``None`` if empty."""
    name = unicodedata.normalize("NFKC", raw).strip()
    name = re.sub(r"\s+", " ", name)
    if not name:
        return None
    if len(name) > MAX_TAG_LENGTH:
        name = name[:MAX_TAG_LENGTH].rstrip()
    if not name:
        return None
    return name, name.casefold()


def _normalize_tag_inputs(names: list[str]) -> list[tuple[str, str]]:
    cleaned: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in names:
        parsed = _normalize_tag(raw)
        if not parsed:
            continue
        name, normalized = parsed
        if normalized in seen:
            continue
        seen.add(normalized)
        cleaned.append((name, normalized))
        if len(cleaned) >= MAX_TAGS_PER_ENTRY:
            break
    return cleaned


async def _ensure_tags(
    db: AsyncSession, user_id: UUID, names: list[str]
) -> list[Tag]:
    """Resolve tag names to rows, creating missing tags for this user."""
    cleaned = _normalize_tag_inputs(names)
    if not cleaned:
        return []

    dialect = db.bind.dialect.name if db.bind is not None else ""
    if dialect in ("postgresql", "sqlite"):
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as dialect_insert

        now = datetime.now(timezone.utc)
        await db.execute(
            dialect_insert(Tag)
            .values(
                [
                    {
                        "tag_id": uuid.uuid4(),
                        "user_id": user_id,
                        "name": name,
                        "normalized_name": normalized,
                        "created_at": now,
                    }
                    for name, normalized in cleaned
                ]
            )
            .on_conflict_do_nothing(index_elements=["user_id", "normalized_name"])
        )
    else:
        for name, normalized in cleaned:
            existing = (
                await db.execute(
                    select(Tag).where(
                        Tag.user_id == user_id,
                        Tag.normalized_name == normalized,
                    )
                )
            ).scalar_one_or_none()
            if not existing:
                db.add(
                    Tag(user_id=user_id, name=name, normalized_name=normalized)
                )

    await db.flush()

    result = await db.execute(
        select(Tag).where(
            Tag.user_id == user_id,
            Tag.normalized_name.in_([normalized for _, normalized in cleaned]),
        )
    )
    by_normalized = {tag.normalized_name: tag for tag in result.scalars().all()}
    return [
        by_normalized[normalized]
        for _, normalized in cleaned
        if normalized in by_normalized
    ]


def _tag_names(entry: Entry) -> list[str]:
    return sorted({tag.name for tag in entry.tags}, key=str.casefold)


async def _delete_orphan_tags(db: AsyncSession, user_id: UUID) -> None:
    """Remove this user's tags that are no longer attached to any entry."""
    orphaned = ~(
        select(entry_tags.c.tag_id)
        .where(entry_tags.c.tag_id == Tag.tag_id)
        .exists()
    )
    await db.execute(delete(Tag).where(Tag.user_id == user_id, orphaned))


def _entry_to_list_item(
    entry: Entry, owner: UserSummary | None = None
) -> schemas.EntryListItem:
    return schemas.EntryListItem(
        entry_id=entry.entry_id,
        title=entry.title,
        starred=entry.starred,
        occurred_on=entry.occurred_on,
        visibility=entry.visibility,
        word_count=entry.word_count,
        tags=_tag_names(entry),
        created_at=entry.created_at,
        updated_at=entry.updated_at,
        owner=owner,
    )


async def _entry_to_detail(entry: Entry, db: AsyncSession) -> schemas.EntryDetail:
    """Convert an Entry model to EntryDetail, handling nullable crypto fields."""
    e_key = None
    if entry.entry_key_ciphertext:
        e_key = schemas.CipherEnvelope(
            ciphertext_b64=entry.entry_key_ciphertext,
            alg=entry.entry_key_alg or "XChaCha20-Poly1305",
            nonce_b64=entry.entry_key_nonce or "",
            aad_b64=entry.entry_key_aad,
            version=entry.entry_key_version or 1,
        )
    manifest = None
    if entry.payload_manifest_ciphertext:
        manifest = schemas.CipherEnvelope(
            ciphertext_b64=entry.payload_manifest_ciphertext,
            alg=entry.payload_manifest_alg or "XChaCha20-Poly1305",
            nonce_b64=entry.payload_manifest_nonce or "",
            aad_b64=entry.payload_manifest_aad,
            version=entry.payload_manifest_version or 1,
        )

    # Fetch owner info
    owner = None
    result = await db.execute(select(User).where(User.id == entry.user_id))
    owner_user = result.scalar_one_or_none()
    if owner_user:
        owner = UserSummary.model_validate(owner_user)

    return schemas.EntryDetail(
        entry_id=entry.entry_id,
        title=entry.title,
        starred=entry.starred,
        occurred_on=entry.occurred_on,
        visibility=entry.visibility,
        created_at=entry.created_at,
        updated_at=entry.updated_at,
        word_count=entry.word_count,
        tags=_tag_names(entry),
        entry_key_wrapped_by_master=e_key,
        payload_manifest_cipher=manifest,
        payload_objects=schemas.EntryPayloadObjects(
            text_object_id=entry.text_object_id,
            image_object_ids=entry.image_object_ids or [],
        ),
        owner=owner,
    )


@router.post("", response_model=schemas.CreateEntryResponse)
async def create_entry(
    request: schemas.CreateEntryRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    entry = Entry(
        user_id=current_user.id,
        title=request.title,
        starred=request.starred,
        occurred_on=request.occurred_on,
        visibility=request.visibility,
        word_count=request.word_count,
        text_object_id=request.payload_objects.text_object_id,
        image_object_ids=[str(id) for id in request.payload_objects.image_object_ids],
    )
    entry.tags = await _ensure_tags(db, current_user.id, request.tags)

    # Encryption fields: only set if provided (public entries have no encryption)
    if request.entry_key_wrapped_by_master:
        entry.entry_key_ciphertext = request.entry_key_wrapped_by_master.ciphertext_b64
        entry.entry_key_alg = request.entry_key_wrapped_by_master.alg
        entry.entry_key_nonce = request.entry_key_wrapped_by_master.nonce_b64
        entry.entry_key_aad = request.entry_key_wrapped_by_master.aad_b64
        entry.entry_key_version = request.entry_key_wrapped_by_master.version

    if request.payload_manifest_cipher:
        entry.payload_manifest_ciphertext = (
            request.payload_manifest_cipher.ciphertext_b64
        )
        entry.payload_manifest_alg = request.payload_manifest_cipher.alg
        entry.payload_manifest_nonce = request.payload_manifest_cipher.nonce_b64
        entry.payload_manifest_aad = request.payload_manifest_cipher.aad_b64
        entry.payload_manifest_version = request.payload_manifest_cipher.version

    db.add(entry)
    await db.commit()
    await db.refresh(entry)

    return schemas.CreateEntryResponse(
        entry_id=entry.entry_id,
        created_at=entry.created_at,
        updated_at=entry.updated_at,
    )


@router.get("", response_model=schemas.ListEntriesResponse)
async def list_entries(
    _from: date | None = Query(None, alias="from"),
    to: date | None = Query(None),
    starred: bool | None = Query(None),
    tag: str | None = Query(None),
    sort: str = Query("occurred_on_desc"),
    limit: int = Query(20, ge=1, le=200),
    cursor: str | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Entry).where(Entry.user_id == current_user.id)

    # Decode cursor: JSON with the last entry's occurred_on and created_at
    if cursor:
        try:
            cursor_data = json.loads(base64.urlsafe_b64decode(cursor + "==").decode())
            cursor_occurred = date.fromisoformat(cursor_data["occurred_on"])
            cursor_created = datetime.fromisoformat(cursor_data["created_at"])
        except (json.JSONDecodeError, ValueError, KeyError):
            raise HTTPException(status_code=400, detail="Invalid cursor")

        if sort == "occurred_on_asc":
            stmt = stmt.where(
                tuple_(Entry.occurred_on, Entry.created_at)
                > (cursor_occurred, cursor_created)
            )
        else:
            stmt = stmt.where(
                tuple_(Entry.occurred_on, Entry.created_at)
                < (cursor_occurred, cursor_created)
            )

    if _from:
        stmt = stmt.where(Entry.occurred_on >= _from)
    if to:
        stmt = stmt.where(Entry.occurred_on <= to)
    if starred is not None:
        stmt = stmt.where(Entry.starred == starred)

    if tag:
        normalized = _normalize_tag(tag)
        if normalized:
            stmt = stmt.where(
                Entry.entry_id.in_(
                    select(entry_tags.c.entry_id)
                    .join(Tag, Tag.tag_id == entry_tags.c.tag_id)
                    .where(
                        Tag.user_id == current_user.id,
                        Tag.normalized_name == normalized[1],
                    )
                )
            )

    if sort == "occurred_on_asc":
        stmt = stmt.order_by(Entry.occurred_on.asc(), Entry.created_at.asc())
    else:
        stmt = stmt.order_by(Entry.occurred_on.desc(), Entry.created_at.desc())

    # Fetch one extra to detect if there are more results
    stmt = stmt.limit(limit + 1)

    result = await db.execute(stmt)
    entries = result.scalars().all()

    # Check if there's a next page
    next_cursor = None
    if len(entries) > limit:
        entries = entries[:limit]
        last = entries[-1]
        cursor_payload = json.dumps(
            {
                "occurred_on": last.occurred_on.isoformat(),
                "created_at": last.created_at.isoformat(),
            }
        )
        next_cursor = (
            base64.urlsafe_b64encode(cursor_payload.encode()).rstrip(b"=").decode()
        )

    return schemas.ListEntriesResponse(
        entries=[_entry_to_list_item(entry) for entry in entries],
        next_cursor=next_cursor,
    )


@router.get("/friends", response_model=schemas.ListEntriesResponse)
async def list_friends_entries(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List entries shared with friends (visibility='friends' or 'public').
    Only shows entries created after the friendship was established."""

    stmt = (
        select(Entry)
        .distinct()
        .join(
            Friendship,
            and_(
                or_(
                    and_(
                        Friendship.user1_id == current_user.id,
                        Friendship.user2_id == Entry.user_id,
                    ),
                    and_(
                        Friendship.user1_id == Entry.user_id,
                        Friendship.user2_id == current_user.id,
                    ),
                ),
                Entry.created_at
                >= Friendship.created_at,  # Only entries after friendship
            ),
        )
        .where(
            or_(Entry.visibility == "friends", Entry.visibility == "public"),
        )
        .order_by(Entry.occurred_on.desc(), Entry.created_at.desc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    entries = result.scalars().all()

    return schemas.ListEntriesResponse(
        entries=[_entry_to_list_item(entry) for entry in entries]
    )


class ShareKeyResponse(BaseModel):
    """The entry key wrapped for the current user (via shared secret)."""

    entry_key_wrapped_for_recipient: schemas.CipherEnvelope


@router.get("/share-key/{entry_id}", response_model=ShareKeyResponse)
async def get_entry_share_key(
    entry_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns the entry key encrypted for the current user.

    Checks Share table for direct shares, then falls back to checking if
    the entry has "friends" visibility and the user is a friend of the owner.
    """
    # First, get the entry to check visibility
    result = await db.execute(select(Entry).where(Entry.entry_id == entry_id))
    entry = result.scalar_one_or_none()
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Entry not found",
        )

    # Check if the user can access this entry at all
    if entry.user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Use your master key to decrypt your own entries",
        )

    # Case 1: Direct share record. Older clients/edits may have left multiple
    # active rows for the same (entry, recipient) pair; the newest row wraps the
    # current entry key, so pick it without requiring a single result.
    result = await db.execute(
        select(Share)
        .where(
            Share.entry_id == entry_id,
            Share.to_user_id == current_user.id,
            Share.revoked_at.is_(None),
        )
        .order_by(Share.created_at.desc(), Share.share_id.desc())
        .limit(1)
    )
    share = result.scalars().first()
    if share:
        return ShareKeyResponse(
            entry_key_wrapped_for_recipient=schemas.CipherEnvelope(
                ciphertext_b64=share.key_ciphertext,
                alg=share.key_alg,
                nonce_b64=share.key_nonce,
                aad_b64=share.key_aad,
                version=share.key_version,
            )
        )

    # Case 2: Friends visibility - auto-share the entry key on demand
    if entry.visibility == "friends":
        result = await db.execute(
            select(Friendship).where(
                or_(
                    and_(
                        Friendship.user1_id == entry.user_id,
                        Friendship.user2_id == current_user.id,
                    ),
                    and_(
                        Friendship.user1_id == current_user.id,
                        Friendship.user2_id == entry.user_id,
                    ),
                )
            )
        )
        friendship = result.scalars().first()
        if friendship:
            # User is a friend of the owner but no Share record exists.
            # The entry key is stored encrypted with the owner's master key.
            # We need the owner to have created a share for us.
            # In the current design, auto-sharing happens when the entry is saved
            # with visibility="friends". If that didn't happen (e.g. entry was
            # created before friendship), no share exists and we can't decrypt.
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No key share found for this friends entry. The owner may need to re-save the entry.",
            )

    # Not authorized
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="No active share found for this entry",
    )


@router.get("/dates", response_model=schemas.EntryDatesResponse)
async def list_entry_dates(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Lightweight endpoint that returns only entry dates for calendar highlighting.

    This is significantly faster than fetching full entry summaries.
    """
    stmt = (
        select(Entry.occurred_on)
        .where(Entry.user_id == current_user.id)
        .distinct()
        .order_by(Entry.occurred_on.desc())
    )
    result = await db.execute(stmt)
    dates = [row[0] for row in result.all()]
    return schemas.EntryDatesResponse(dates=dates)


@router.get("/tags", response_model=schemas.TagListResponse)
async def list_tags(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List the current user's tags with usage counts (most used first)."""
    stmt = (
        select(Tag.name, func.count(entry_tags.c.entry_id).label("count"))
        .select_from(Tag)
        .join(entry_tags, entry_tags.c.tag_id == Tag.tag_id)
        .join(Entry, Entry.entry_id == entry_tags.c.entry_id)
        .where(Tag.user_id == current_user.id, Entry.user_id == current_user.id)
        .group_by(Tag.tag_id, Tag.name)
        .order_by(func.count(entry_tags.c.entry_id).desc(), Tag.name.asc())
    )
    rows = (await db.execute(stmt)).all()
    return schemas.TagListResponse(
        tags=[schemas.TagCount(name=name, count=count) for name, count in rows]
    )


@router.get("/public", response_model=schemas.ListEntriesResponse)
async def list_public_entries(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    """List all public entries from all users."""
    stmt = (
        select(Entry)
        .where(Entry.visibility == "public")
        .order_by(Entry.occurred_on.desc(), Entry.created_at.desc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    entries = result.scalars().all()

    return schemas.ListEntriesResponse(
        entries=[_entry_to_list_item(entry) for entry in entries]
    )


@router.get("/{entry_id}", response_model=schemas.EntryDetail)
async def get_entry_detail(
    entry_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Entry).where(
            Entry.entry_id == entry_id,
            or_(
                Entry.user_id == current_user.id,
                Entry.visibility == "public",
                and_(
                    Entry.visibility == "friends",
                    Entry.user_id.in_(
                        select(Friendship.user2_id).where(
                            Friendship.user1_id == current_user.id
                        )
                    ),
                ),
            ),
        )
    )
    entry = result.scalar_one_or_none()

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found"
        )

    return await _entry_to_detail(entry, db)


@router.patch("/{entry_id}", response_model=StatusOk)
async def patch_entry(
    entry_id: UUID,
    request: schemas.PatchEntryRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Entry).where(
            Entry.entry_id == entry_id, Entry.user_id == current_user.id
        )
    )
    entry = result.scalar_one_or_none()

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found"
        )

    if request.title is not None:
        entry.title = request.title
    if request.starred is not None:
        entry.starred = request.starred
    if request.occurred_on is not None:
        entry.occurred_on = request.occurred_on
    if request.visibility is not None:
        entry.visibility = request.visibility
    if request.tags is not None:
        entry.tags = await _ensure_tags(db, current_user.id, request.tags)
        # Relationship-only changes do not bump the row, but clients use
        # updated_at to decide whether to refresh local search indexes.
        entry.updated_at = datetime.now(timezone.utc)
        await db.flush()
        await _delete_orphan_tags(db, current_user.id)

    # When switching to public, clear encryption fields so public viewers
    # can read the entry without needing a decryption key.
    if request.visibility == "public":
        entry.entry_key_ciphertext = None
        entry.entry_key_alg = None
        entry.entry_key_nonce = None
        entry.entry_key_aad = None
        entry.entry_key_version = None
        entry.payload_manifest_ciphertext = None
        entry.payload_manifest_alg = None
        entry.payload_manifest_nonce = None
        entry.payload_manifest_aad = None
        entry.payload_manifest_version = None

    await db.commit()
    return StatusOk()


@router.delete("/{entry_id}", response_model=StatusOk)
async def delete_entry(
    entry_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Entry).where(
            Entry.entry_id == entry_id, Entry.user_id == current_user.id
        )
    )
    entry = result.scalar_one_or_none()

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found"
        )

    # The loaded `entry.tags` relationship lets the ORM clear association rows.
    await db.delete(entry)
    await db.flush()
    await _delete_orphan_tags(db, current_user.id)
    await db.commit()
    return StatusOk()


@router.put("/{entry_id}/payload", response_model=StatusOk)
async def replace_entry_payload(
    entry_id: UUID,
    request: schemas.ReplaceEntryPayloadRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Entry).where(
            Entry.entry_id == entry_id, Entry.user_id == current_user.id
        )
    )
    entry = result.scalar_one_or_none()

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found"
        )

    entry.entry_key_ciphertext = request.entry_key_wrapped_by_master.ciphertext_b64
    entry.entry_key_alg = request.entry_key_wrapped_by_master.alg
    entry.entry_key_nonce = request.entry_key_wrapped_by_master.nonce_b64
    entry.entry_key_aad = request.entry_key_wrapped_by_master.aad_b64
    entry.entry_key_version = request.entry_key_wrapped_by_master.version

    entry.payload_manifest_ciphertext = request.payload_manifest_cipher.ciphertext_b64
    entry.payload_manifest_alg = request.payload_manifest_cipher.alg
    entry.payload_manifest_nonce = request.payload_manifest_cipher.nonce_b64
    entry.payload_manifest_aad = request.payload_manifest_cipher.aad_b64
    entry.payload_manifest_version = request.payload_manifest_cipher.version

    entry.text_object_id = request.payload_objects.text_object_id
    entry.image_object_ids = [
        str(id) for id in request.payload_objects.image_object_ids
    ]

    await db.commit()
    return StatusOk()

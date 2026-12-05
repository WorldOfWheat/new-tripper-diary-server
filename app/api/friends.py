from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, and_, delete, update
from sqlalchemy.orm import selectinload
from uuid import UUID
from datetime import datetime, timedelta, timezone

from app.schemas import friends as schemas
from app.schemas.core import CipherEnvelope, StatusOk, UserSummary
from app.db.database import get_db
from app.models.user import User
from app.models.crypto import (
    FriendRequest,
    HandshakeMessage,
    PendingHandshakeKey,
    Friendship,
)
from app.api.deps import get_current_user

from pydantic import BaseModel, field_validator
from typing import List
import re

router = APIRouter(prefix="/friends", tags=["Friends"])

# Matches the client's 30-day local pending-handshake expiry.
PENDING_HANDSHAKE_KEY_TTL = timedelta(days=30)


def _wrapped_key_envelope(row: PendingHandshakeKey) -> CipherEnvelope:
    return CipherEnvelope(
        ciphertext_b64=row.ciphertext_b64,
        alg=row.alg,
        nonce_b64=row.nonce_b64,
        aad_b64=row.aad_b64,
        version=row.version,
    )


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class SearchUsersRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def validate_email_search(cls, v: str) -> str:
        """Require at least 3 chars before @ + @ + domain to prevent email enumeration."""
        stripped = v.strip()
        match = re.match(r"^(.{3,})@(.+)$", stripped)
        if not match:
            raise ValueError(
                "Search must include at least 3 characters before '@' and a domain (e.g. 'abc@example')"
            )
        return stripped


class SearchUsersResponse(BaseModel):
    users: list[UserSummary]


@router.post("/requests", response_model=schemas.CreateFriendRequestResponse)
async def create_friend_request(
    request: schemas.CreateFriendRequestRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if request.to_user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot send a friend request to yourself.",
        )

    # The target must exist (the foreign key would otherwise produce a 500).
    target = (
        await db.execute(select(User).where(User.id == request.to_user_id))
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found."
        )

    # Do not allow duplicate pending/active requests in either direction.
    existing = (
        await db.execute(
            select(FriendRequest)
            .where(
                FriendRequest.status.in_(["pending", "active"]),
                or_(
                    and_(
                        FriendRequest.from_user_id == current_user.id,
                        FriendRequest.to_user_id == request.to_user_id,
                    ),
                    and_(
                        FriendRequest.from_user_id == request.to_user_id,
                        FriendRequest.to_user_id == current_user.id,
                    ),
                ),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A friend request already exists between these users.",
        )

    hs = request.handshake_message

    freq = FriendRequest(
        from_user_id=current_user.id, to_user_id=request.to_user_id, status="pending"
    )
    db.add(freq)
    await db.flush()

    # The initial request never carries a payload: the shared secret does not
    # exist until the responder replies. Ignore any payload the client sends so
    # the receiver can always identify the initial message by its null payload.
    msg = HandshakeMessage(
        friend_request_id=freq.friend_request_id,
        sender_id=current_user.id,
        type=hs.type,
        sender_identity_version=hs.sender_identity_version,
        sender_ephemeral_public_key_b64=hs.sender_ephemeral_public_key_b64,
        payload_ciphertext=None,
        payload_alg=None,
        payload_nonce=None,
        payload_aad=None,
        payload_version=None,
        signature_b64=hs.signature_b64,
    )
    db.add(msg)

    wrapped = request.wrapped_ephemeral_private_key
    if wrapped is not None:
        db.add(
            PendingHandshakeKey(
                friend_request_id=freq.friend_request_id,
                user_id=current_user.id,
                ciphertext_b64=wrapped.ciphertext_b64,
                alg=wrapped.alg,
                nonce_b64=wrapped.nonce_b64,
                aad_b64=wrapped.aad_b64,
                version=wrapped.version,
                expires_at=datetime.now(timezone.utc) + PENDING_HANDSHAKE_KEY_TTL,
            )
        )

    await db.commit()
    await db.refresh(freq)

    return schemas.CreateFriendRequestResponse(
        friend_request_id=freq.friend_request_id,
        status="pending",
        created_at=freq.created_at,
    )


@router.get(
    "/requests/incoming", response_model=schemas.ListIncomingFriendRequestsResponse
)
async def list_incoming_friend_requests(
    limit: int = Query(20, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(FriendRequest, User)
        .join(User, FriendRequest.from_user_id == User.id)
        .where(
            FriendRequest.to_user_id == current_user.id,
            FriendRequest.status == "pending",
        )
        .limit(limit)
    )
    result = await db.execute(stmt)
    rows = result.all()

    requests = []
    for freq, user in rows:
        requests.append(
            schemas.FriendRequestIncomingItem(
                friend_request_id=freq.friend_request_id,
                from_user=UserSummary.model_validate(user),
                status=freq.status,
                created_at=freq.created_at,
            )
        )

    return schemas.ListIncomingFriendRequestsResponse(requests=requests)


@router.get(
    "/requests/outgoing",
    response_model=schemas.ListOutgoingFriendRequestsResponse,
)
async def list_outgoing_friend_requests(
    limit: int = Query(20, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List the caller's pending/active friend requests.

    Used by a new device (or after IndexedDB is cleared) to discover outgoing
    handshakes and fetch their wrapped ephemeral keys.
    """
    stmt = (
        select(FriendRequest, User)
        .join(User, FriendRequest.to_user_id == User.id)
        .where(
            FriendRequest.from_user_id == current_user.id,
            FriendRequest.status.in_(["pending", "active"]),
        )
        .order_by(FriendRequest.created_at.desc())
        .limit(limit)
    )
    rows = (await db.execute(stmt)).all()

    request_ids = [freq.friend_request_id for freq, _ in rows]
    keyed_request_ids: set[UUID] = set()
    if request_ids:
        key_rows = await db.execute(
            select(PendingHandshakeKey.friend_request_id).where(
                PendingHandshakeKey.friend_request_id.in_(request_ids),
                PendingHandshakeKey.user_id == current_user.id,
                PendingHandshakeKey.expires_at > datetime.now(timezone.utc),
            )
        )
        keyed_request_ids = {row[0] for row in key_rows.all()}

    requests = [
        schemas.FriendRequestOutgoingItem(
            friend_request_id=freq.friend_request_id,
            to_user=UserSummary.model_validate(user),
            status=freq.status,
            created_at=freq.created_at,
            has_wrapped_ephemeral_key=freq.friend_request_id in keyed_request_ids,
        )
        for freq, user in rows
    ]

    return schemas.ListOutgoingFriendRequestsResponse(requests=requests)


@router.get(
    "/requests/{friend_request_id}/ephemeral-key",
    response_model=schemas.WrappedEphemeralKeyResponse,
)
async def get_pending_ephemeral_key(
    friend_request_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return the initiator's wrapped ephemeral private key, if still pending."""
    freq = (
        await db.execute(
            select(FriendRequest).where(
                FriendRequest.friend_request_id == friend_request_id,
                FriendRequest.from_user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if not freq or freq.status not in ("pending", "active"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Pending handshake not found",
        )

    row = (
        await db.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == friend_request_id,
                PendingHandshakeKey.user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Wrapped ephemeral key not found",
        )

    if _as_utc(row.expires_at) < datetime.now(timezone.utc):
        await db.delete(row)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Wrapped ephemeral key expired",
        )

    return schemas.WrappedEphemeralKeyResponse(
        wrapped_ephemeral_private_key=_wrapped_key_envelope(row)
    )


@router.put(
    "/requests/{friend_request_id}/ephemeral-key",
    response_model=StatusOk,
)
async def upsert_pending_ephemeral_key(
    friend_request_id: UUID,
    request: schemas.UpsertWrappedEphemeralKeyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Upload or replace the wrapped ephemeral key for an existing request.

    Used to migrate handshakes that were started before cross-device recovery
    existed (their private key was local-only), and to retry an upload.
    """
    freq = (
        await db.execute(
            select(FriendRequest).where(
                FriendRequest.friend_request_id == friend_request_id,
                FriendRequest.from_user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if not freq or freq.status not in ("pending", "active"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Pending handshake not found",
        )

    wrapped = request.wrapped_ephemeral_private_key
    row = (
        await db.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id == friend_request_id,
                PendingHandshakeKey.user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()

    expires_at = datetime.now(timezone.utc) + PENDING_HANDSHAKE_KEY_TTL
    if row:
        row.ciphertext_b64 = wrapped.ciphertext_b64
        row.alg = wrapped.alg
        row.nonce_b64 = wrapped.nonce_b64
        row.aad_b64 = wrapped.aad_b64
        row.version = wrapped.version
        row.expires_at = expires_at
    else:
        db.add(
            PendingHandshakeKey(
                friend_request_id=friend_request_id,
                user_id=current_user.id,
                ciphertext_b64=wrapped.ciphertext_b64,
                alg=wrapped.alg,
                nonce_b64=wrapped.nonce_b64,
                aad_b64=wrapped.aad_b64,
                version=wrapped.version,
                expires_at=expires_at,
            )
        )

    await db.commit()
    return StatusOk()


@router.delete(
    "/requests/{friend_request_id}/ephemeral-key",
    response_model=StatusOk,
)
async def delete_pending_ephemeral_key(
    friend_request_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete the wrapped ephemeral key once the initiator has completed.

    Idempotent: deleting a missing key is still a success.
    """
    await db.execute(
        delete(PendingHandshakeKey).where(
            PendingHandshakeKey.friend_request_id == friend_request_id,
            PendingHandshakeKey.user_id == current_user.id,
        )
    )
    await db.commit()
    return StatusOk()


async def _get_participant_friend_request(
    db: AsyncSession, *, friend_request_id: UUID, user_id: UUID
) -> FriendRequest:
    """Fetch a friend request, but only if `user_id` is the sender or recipient.

    Returning 404 (rather than 403) avoids leaking whether a request exists.
    """
    result = await db.execute(
        select(FriendRequest).where(
            FriendRequest.friend_request_id == friend_request_id,
            or_(
                FriendRequest.from_user_id == user_id,
                FriendRequest.to_user_id == user_id,
            ),
        )
    )
    freq = result.scalar_one_or_none()
    if not freq:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Friend request not found"
        )
    return freq


@router.get(
    "/requests/{friend_request_id}/handshake-messages",
    response_model=schemas.ListHandshakeMessagesResponse,
)
async def list_handshake_messages(
    friend_request_id: UUID,
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await _get_participant_friend_request(
        db, friend_request_id=friend_request_id, user_id=current_user.id
    )

    stmt = (
        select(HandshakeMessage)
        .where(HandshakeMessage.friend_request_id == friend_request_id)
        .order_by(HandshakeMessage.created_at.asc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    messages = result.scalars().all()

    items = []
    for msg in messages:
        direction = "outgoing" if msg.sender_id == current_user.id else "incoming"
        items.append(
            schemas.HandshakeMessageItem(
                message_id=msg.message_id,
                direction=direction,
                handshake_message=schemas.StoredHandshakeMessage(
                    type=msg.type,
                    sender_identity_version=msg.sender_identity_version,
                    sender_ephemeral_public_key_b64=msg.sender_ephemeral_public_key_b64,
                    payload_cipher=(
                        schemas.CipherEnvelope(
                            ciphertext_b64=msg.payload_ciphertext,
                            alg=msg.payload_alg,
                            nonce_b64=msg.payload_nonce,
                            aad_b64=msg.payload_aad,
                            version=msg.payload_version,
                        )
                        if msg.payload_ciphertext is not None
                        else None
                    ),
                    signature_b64=msg.signature_b64,
                ),
                created_at=msg.created_at,
            )
        )

    return schemas.ListHandshakeMessagesResponse(messages=items)


@router.post(
    "/requests/{friend_request_id}/handshake-messages",
    response_model=schemas.PostHandshakeMessageResponse,
)
async def post_handshake_message(
    friend_request_id: UUID,
    request: schemas.PostHandshakeMessageRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Post a handshake message for a friend request (relayed through server)."""
    await _get_participant_friend_request(
        db, friend_request_id=friend_request_id, user_id=current_user.id
    )

    hs = request.handshake_message
    payload = hs.payload_cipher
    msg = HandshakeMessage(
        friend_request_id=friend_request_id,
        sender_id=current_user.id,
        type=hs.type,
        sender_identity_version=hs.sender_identity_version,
        sender_ephemeral_public_key_b64=hs.sender_ephemeral_public_key_b64,
        payload_ciphertext=payload.ciphertext_b64 if payload else None,
        payload_alg=payload.alg if payload else None,
        payload_nonce=payload.nonce_b64 if payload else None,
        payload_aad=payload.aad_b64 if payload else None,
        payload_version=payload.version if payload else None,
        signature_b64=hs.signature_b64,
    )
    db.add(msg)
    await db.commit()
    return schemas.PostHandshakeMessageResponse(
        message_id=msg.message_id, created_at=msg.created_at
    )


@router.post("/requests/{friend_request_id}/accept", response_model=StatusOk)
async def accept_friend_request(
    friend_request_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(FriendRequest).where(
            FriendRequest.friend_request_id == friend_request_id,
            FriendRequest.to_user_id == current_user.id,
        )
    )
    freq = result.scalar_one_or_none()

    if not freq:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Friend request not found"
        )
    if freq.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Friend request is no longer pending",
        )

    # Guard against a concurrent double-accept creating duplicate friendships.
    existing_friendship = (
        await db.execute(
            select(Friendship).where(
                Friendship.user1_id == current_user.id,
                Friendship.user2_id == freq.from_user_id,
            )
        )
    ).scalar_one_or_none()
    if existing_friendship:
        freq.status = "active"
        await db.commit()
        return StatusOk()

    freq.status = "active"

    # Create friendships
    f1 = Friendship(user1_id=current_user.id, user2_id=freq.from_user_id)
    f2 = Friendship(user1_id=freq.from_user_id, user2_id=current_user.id)
    db.add_all([f1, f2])

    await db.commit()
    return StatusOk()


@router.post("/requests/{friend_request_id}/reject", response_model=StatusOk)
async def reject_friend_request(
    friend_request_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(FriendRequest).where(
            FriendRequest.friend_request_id == friend_request_id,
            FriendRequest.to_user_id == current_user.id,
        )
    )
    freq = result.scalar_one_or_none()

    if not freq:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Friend request not found"
        )
    if freq.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Friend request is no longer pending",
        )

    freq.status = "rejected"
    await db.execute(
        delete(PendingHandshakeKey).where(
            PendingHandshakeKey.friend_request_id == freq.friend_request_id
        )
    )
    await db.commit()
    return StatusOk()


@router.delete("/{friendship_id}", response_model=StatusOk)
async def remove_friend(
    friendship_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # Find the friendship where current_user is user1_id (the reverse also exists)
    result = await db.execute(
        select(Friendship).where(
            Friendship.friendship_id == friendship_id,
            Friendship.user1_id == current_user.id,
        )
    )
    fs = result.scalar_one_or_none()

    if not fs:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Friendship not found"
        )

    # Also delete the reverse friendship
    reverse_result = await db.execute(
        select(Friendship).where(
            Friendship.user1_id == fs.user2_id, Friendship.user2_id == current_user.id
        )
    )
    reverse_fs = reverse_result.scalar_one_or_none()

    # Drop any wrapped handshake keys for requests between this pair, including
    # the active request that produced the friendship.
    pair_request_ids = select(FriendRequest.friend_request_id).where(
        or_(
            and_(
                FriendRequest.from_user_id == current_user.id,
                FriendRequest.to_user_id == fs.user2_id,
            ),
            and_(
                FriendRequest.from_user_id == fs.user2_id,
                FriendRequest.to_user_id == current_user.id,
            ),
        )
    )
    await db.execute(
        delete(PendingHandshakeKey).where(
            PendingHandshakeKey.friend_request_id.in_(pair_request_ids)
        )
    )

    # Cancel the active request that produced this friendship, so the pair can
    # send a new request after removing and re-adding each other.
    await db.execute(
        update(FriendRequest)
        .where(
            FriendRequest.status == "active",
            or_(
                and_(
                    FriendRequest.from_user_id == current_user.id,
                    FriendRequest.to_user_id == fs.user2_id,
                ),
                and_(
                    FriendRequest.from_user_id == fs.user2_id,
                    FriendRequest.to_user_id == current_user.id,
                ),
            ),
        )
        .values(status="cancelled")
    )

    await db.delete(fs)
    if reverse_fs:
        await db.delete(reverse_fs)
    await db.commit()
    return StatusOk()


@router.get("", response_model=schemas.ListFriendsResponse)
async def list_friends(
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)
):
    stmt = (
        select(Friendship, User)
        .join(User, Friendship.user2_id == User.id)
        .where(Friendship.user1_id == current_user.id)
    )
    result = await db.execute(stmt)
    rows = result.all()

    friends = []
    for fs, user in rows:
        friends.append(
            schemas.FriendshipListItem(
                friendship_id=fs.friendship_id,
                user=UserSummary.model_validate(user),
                created_at=fs.created_at,
            )
        )

    return schemas.ListFriendsResponse(friends=friends)


@router.post("/search", response_model=SearchUsersResponse)
async def search_users(
    request: SearchUsersRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Search for users by email. Returns matching users except the current user."""
    stmt = (
        select(User)
        .where(User.email.ilike(f"%{request.email}%"), User.id != current_user.id)
        .limit(10)
    )
    result = await db.execute(stmt)
    users = result.scalars().all()
    return SearchUsersResponse(users=[UserSummary.model_validate(u) for u in users])

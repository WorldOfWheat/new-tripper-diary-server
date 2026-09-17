from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_
from sqlalchemy.orm import selectinload
from uuid import UUID

from app.schemas import friends as schemas
from app.schemas.core import StatusOk, UserSummary
from app.db.database import get_db
from app.models.user import User
from app.models.crypto import FriendRequest, HandshakeMessage, Friendship
from app.api.deps import get_current_user

from pydantic import BaseModel, field_validator
from typing import List
import re

router = APIRouter(prefix="/friends", tags=["Friends"])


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
    freq = FriendRequest(
        from_user_id=current_user.id, to_user_id=request.to_user_id, status="pending"
    )
    db.add(freq)
    await db.flush()

    msg = HandshakeMessage(
        friend_request_id=freq.friend_request_id,
        sender_id=current_user.id,
        type=request.handshake_message.type,
        sender_identity_version=request.handshake_message.sender_identity_version,
        recipient_prekey_id=request.handshake_message.recipient_prekey_id,
        sender_ephemeral_public_key_b64=request.handshake_message.sender_ephemeral_public_key_b64,
        payload_ciphertext=request.handshake_message.payload_cipher.ciphertext_b64,
        payload_alg=request.handshake_message.payload_cipher.alg,
        payload_nonce=request.handshake_message.payload_cipher.nonce_b64,
        payload_aad=request.handshake_message.payload_cipher.aad_b64,
        payload_version=request.handshake_message.payload_cipher.version,
        signature_b64=request.handshake_message.signature_b64,
    )
    db.add(msg)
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
    "/requests/{friend_request_id}/handshake-messages",
    response_model=schemas.ListHandshakeMessagesResponse,
)
async def list_handshake_messages(
    friend_request_id: UUID,
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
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
                handshake_message=schemas.FriendHandshakeMessage(
                    type=msg.type,
                    sender_identity_version=msg.sender_identity_version,
                    recipient_prekey_id=msg.recipient_prekey_id,
                    sender_ephemeral_public_key_b64=msg.sender_ephemeral_public_key_b64,
                    payload_cipher=schemas.CipherEnvelope(
                        ciphertext_b64=msg.payload_ciphertext,
                        alg=msg.payload_alg,
                        nonce_b64=msg.payload_nonce,
                        aad_b64=msg.payload_aad,
                        version=msg.payload_version,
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
    """Post a reply handshake message for a friend request (relayed through server)."""
    msg = HandshakeMessage(
        friend_request_id=friend_request_id,
        sender_id=current_user.id,
        type=request.handshake_message.type,
        sender_identity_version=request.handshake_message.sender_identity_version,
        recipient_prekey_id=request.handshake_message.recipient_prekey_id,
        sender_ephemeral_public_key_b64=request.handshake_message.sender_ephemeral_public_key_b64,
        payload_ciphertext=request.handshake_message.payload_cipher.ciphertext_b64,
        payload_alg=request.handshake_message.payload_cipher.alg,
        payload_nonce=request.handshake_message.payload_cipher.nonce_b64,
        payload_aad=request.handshake_message.payload_cipher.aad_b64,
        payload_version=request.handshake_message.payload_cipher.version,
        signature_b64=request.handshake_message.signature_b64,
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

    freq.status = "rejected"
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

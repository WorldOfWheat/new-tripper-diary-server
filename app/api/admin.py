from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID

from app.schemas.core import StatusOk, UserSummary
from app.db.database import get_db
from app.models.user import User, MasterKeyVerifier, MasterKeyChallenge
from app.models.crypto import (
    CryptoIdentity,
    Prekey,
    FriendRequest,
    HandshakeMessage,
    Friendship,
)
from app.models.entry import Entry
from app.api.deps import get_current_admin, get_current_user
from app.core.config import settings

from pydantic import BaseModel
from typing import List
from datetime import datetime

router = APIRouter(prefix="/admin", tags=["Admin"])


class AdminCheckResponse(BaseModel):
    is_admin: bool


@router.get("/check", response_model=AdminCheckResponse)
async def admin_check(
    current_user: User = Depends(get_current_user),
):
    """Check if the current user is an admin."""
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    is_admin = (
        current_user.email is not None and current_user.email.lower() in admin_emails
    )
    return AdminCheckResponse(is_admin=is_admin)


class AdminUserItem(BaseModel):
    user_id: UUID
    email: str | None = None
    display_name: str
    avatar_url: str | None = None
    has_master_key: bool = False
    entry_count: int = 0
    created_at: datetime


class ListUsersResponse(BaseModel):
    users: list[AdminUserItem]


@router.get("/users", response_model=ListUsersResponse)
async def list_users(
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """List all users (admin only)."""
    result = await db.execute(select(User).order_by(User.created_at.desc()))
    users = result.scalars().all()

    items = []
    for u in users:
        # Check if user has master key verifier
        v_result = await db.execute(
            select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == u.id)
        )
        has_mk = v_result.scalar_one_or_none() is not None

        # Count entries
        e_result = await db.execute(select(Entry).where(Entry.user_id == u.id))
        entry_count = len(e_result.scalars().all())

        items.append(
            AdminUserItem(
                user_id=u.id,
                email=u.email,
                display_name=u.display_name,
                avatar_url=u.avatar_url,
                has_master_key=has_mk,
                entry_count=entry_count,
                created_at=u.created_at,
            )
        )

    return ListUsersResponse(users=items)


@router.delete("/users/{user_id}", response_model=StatusOk)
async def delete_user(
    user_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Delete a user and all their data (admin only)."""
    # Find user
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    # Cannot delete yourself
    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account via admin panel",
        )

    # Cannot delete another admin
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    if user.email and user.email.lower() in admin_emails:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot delete another admin",
        )

    # Increment token_version to force re-login
    user.token_version += 1

    # Manually delete related records
    # Master key challenges
    result = await db.execute(
        select(MasterKeyChallenge).where(MasterKeyChallenge.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Master key verifier
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Crypto identity
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Prekeys
    result = await db.execute(select(Prekey).where(Prekey.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Handshake messages (as sender)
    result = await db.execute(
        select(HandshakeMessage).where(HandshakeMessage.sender_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Friend requests (as from or to)
    result = await db.execute(
        select(FriendRequest).where(
            (FriendRequest.from_user_id == user_id)
            | (FriendRequest.to_user_id == user_id)
        )
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Friendships
    result = await db.execute(
        select(Friendship).where(
            (Friendship.user1_id == user_id) | (Friendship.user2_id == user_id)
        )
    )
    for item in result.scalars().all():
        await db.delete(item)

    # OAuth accounts
    from app.models.user import OAuthAccount

    result = await db.execute(
        select(OAuthAccount).where(OAuthAccount.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Entries
    result = await db.execute(select(Entry).where(Entry.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Finally delete the user
    await db.delete(user)
    await db.commit()

    return StatusOk()


@router.delete("/users/{user_id}/master-key", response_model=StatusOk)
async def delete_user_master_key(
    user_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Delete a user's master key verifier and crypto identity (admin only).
    This forces the user to re-setup their master key."""
    # Find user
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    # Cannot reset your own master key
    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot reset your own master key via admin panel",
        )

    # Cannot reset another admin's master key
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    if user.email and user.email.lower() in admin_emails:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify another admin",
        )

    # Increment token_version to force re-login
    user.token_version += 1

    # Delete master key verifier
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Delete master key challenges
    result = await db.execute(
        select(MasterKeyChallenge).where(MasterKeyChallenge.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Delete crypto identity (forces re-upload)
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Delete prekeys
    result = await db.execute(select(Prekey).where(Prekey.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Load entries and clear encryption fields so they become readable as plaintext
    result = await db.execute(select(Entry).where(Entry.user_id == user_id))
    for entry in result.scalars().all():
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


@router.delete("/entries/{entry_id}", response_model=StatusOk)
async def delete_public_entry(
    entry_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Delete any public entry (admin only)."""
    result = await db.execute(
        select(Entry).where(
            Entry.entry_id == entry_id,
            Entry.visibility == "public",
        )
    )
    entry = result.scalar_one_or_none()

    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Public entry not found",
        )

    await db.delete(entry)
    await db.commit()
    return StatusOk()

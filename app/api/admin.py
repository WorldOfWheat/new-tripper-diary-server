from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from uuid import UUID

from app.schemas.core import StatusOk
from app.db.database import get_db
from app.models.user import User, MasterKeyVerifier, MasterKeyChallenge
from app.models.crypto import (
    CryptoIdentity,
    Prekey,
    FriendRequest,
    HandshakeMessage,
    Friendship,
)
from app.models.entry import Entry, ObjectMeta
from app.api.deps import get_current_admin
from app.core.config import settings
from app.core.s3 import get_s3_client
from app.core.audit_logger import log_admin_action

from pydantic import BaseModel
from typing import List
from datetime import datetime
import os
import httpx

router = APIRouter(prefix="/admin", tags=["Admin"])

# Maximum lines to return per request
AUDIT_LOG_PAGE_SIZE = 100


class AdminCheckResponse(BaseModel):
    is_admin: bool


@router.get("/check", response_model=AdminCheckResponse)
async def admin_check(
    current_user: User = Depends(get_current_admin),
):
    """Check if the current user is an admin."""
    # If we reach here, the user is already verified as admin by get_current_admin
    return AdminCheckResponse(is_admin=True)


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

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="delete_user",
        target_user_id=str(user_id),
        target_email=user.email,
    )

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

    # Login records
    from app.models.user import LoginRecord

    result = await db.execute(select(LoginRecord).where(LoginRecord.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Refresh tokens
    from app.models.user import RefreshToken

    result = await db.execute(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Telegram link codes
    from app.models.user import TelegramLinkCode

    result = await db.execute(
        select(TelegramLinkCode).where(TelegramLinkCode.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Crypto identity
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Prekeys (as owner, and clear claimed_by references)
    result = await db.execute(select(Prekey).where(Prekey.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Clear claimed_by references on prekeys claimed by this user
    await db.execute(delete(Prekey).where(Prekey.claimed_by == user_id))

    # Friend requests (as from or to)
    result = await db.execute(
        select(FriendRequest).where(
            (FriendRequest.from_user_id == user_id)
            | (FriendRequest.to_user_id == user_id)
        )
    )
    friend_requests = result.scalars().all()
    friend_request_ids = [fr.friend_request_id for fr in friend_requests]

    # Delete handshake messages referencing these friend requests first
    if friend_request_ids:
        await db.execute(
            delete(HandshakeMessage).where(
                HandshakeMessage.friend_request_id.in_(friend_request_ids)
            )
        )

    for item in friend_requests:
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

    # Passkey credentials
    from app.models.user import PasskeyCredential

    result = await db.execute(
        select(PasskeyCredential).where(PasskeyCredential.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Friend secrets (both as user_id and friend_user_id)
    from app.models.crypto import FriendSecret

    result = await db.execute(
        select(FriendSecret).where(
            (FriendSecret.user_id == user_id) | (FriendSecret.friend_user_id == user_id)
        )
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Shares (both as from_user and to_user)
    from app.models.entry import Share

    result = await db.execute(
        select(Share).where(
            (Share.from_user_id == user_id) | (Share.to_user_id == user_id)
        )
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Also delete shares that reference this user's entries
    # (e.g. another user shares this user's entry with someone else)
    # Use a direct DELETE statement (not ORM delete) so it executes immediately,
    # avoiding the FK violation: the entries are also pending deletion and a
    # subquery would see zero matching rows at flush time.
    await db.execute(
        delete(Share).where(
            Share.entry_id.in_(select(Entry.entry_id).where(Entry.user_id == user_id))
        )
    )

    # Delete S3 objects (both from S3 bucket and database records)
    s3_client = get_s3_client()
    result = await db.execute(select(ObjectMeta).where(ObjectMeta.user_id == user_id))
    objects = result.scalars().all()
    for obj in objects:
        try:
            object_key = f"{user_id}/{obj.object_id}"
            s3_client.delete_object(Bucket=settings.S3_BUCKET_NAME, Key=object_key)
        except Exception:
            pass  # Best-effort deletion; don't block user deletion if S3 fails
        await db.delete(obj)

    # Entries
    result = await db.execute(select(Entry).where(Entry.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Finally delete the user
    await db.delete(user)
    await db.commit()

    return StatusOk()


class AdminEntryItem(BaseModel):
    entry_id: UUID
    title: str
    visibility: str
    starred: bool
    occurred_on: str
    created_at: str


class ListUserEntriesResponse(BaseModel):
    entries: list[AdminEntryItem]


@router.get("/users/{user_id}/entries", response_model=ListUserEntriesResponse)
async def list_user_entries(
    user_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """List all entries for a specific user (admin only)."""
    result = await db.execute(
        select(Entry).where(Entry.user_id == user_id).order_by(Entry.created_at.desc())
    )
    entries = result.scalars().all()
    items = [
        AdminEntryItem(
            entry_id=e.entry_id,
            title=e.title,
            visibility=e.visibility,
            starred=e.starred,
            occurred_on=e.occurred_on.isoformat(),
            created_at=e.created_at.isoformat(),
        )
        for e in entries
    ]
    return ListUserEntriesResponse(entries=items)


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

    # Look up entry owner for audit
    owner_result = await db.execute(select(User).where(User.id == entry.user_id))
    owner = owner_result.scalar_one_or_none()

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="delete_public_entry",
        target_user_id=str(entry.user_id),
        target_email=owner.email if owner else None,
        extra={"entry_id": str(entry_id), "entry_title": entry.title},
    )

    await db.delete(entry)
    await db.commit()
    return StatusOk()


@router.delete("/users/{user_id}/master-key", response_model=StatusOk)
async def reset_master_key(
    user_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Reset master key for a user: deletes verifier, challenges, crypto identity, prekeys,
    and clears entry encryption fields (admin only)."""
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
            detail="Cannot reset your own master key",
        )

    # Cannot reset another admin's master key
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    if user.email and user.email.lower() in admin_emails:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot reset another admin's master key",
        )

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="reset_master_key",
        target_user_id=str(user_id),
        target_email=user.email,
    )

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

    # Delete crypto identity
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Delete prekeys
    result = await db.execute(select(Prekey).where(Prekey.user_id == user_id))
    for item in result.scalars().all():
        await db.delete(item)

    # Clear entry encryption fields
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


class AuditLogEntry(BaseModel):
    line: str
    valid: bool = True


class AuditLogResponse(BaseModel):
    entries: list[AuditLogEntry]
    truncated: bool
    total_lines: int
    chain_valid: bool = True
    chain_error: str = ""


@router.get("/audit-log", response_model=AuditLogResponse)
async def get_audit_log(
    current_user: User = Depends(get_current_admin),
    limit: int = AUDIT_LOG_PAGE_SIZE,
    offset: int = 0,
):
    """Read audit log entries (admin only). Read-only — no modification possible.

    Supports offset-based pagination. Returns entries newest-first.
    offset=0 returns the most recent `limit` lines, offset=50 skips 50 newest lines, etc.

    Each entry includes hash-chain verification (blockchain-style).
    If the chain is broken or any HMAC is invalid, chain_valid will be False
    and chain_error will describe the first issue found.
    """
    log_path = settings.AUDIT_LOG_PATH
    entries: list[AuditLogEntry] = []
    total_lines = 0
    truncated = False

    if not log_path or not os.path.isfile(log_path):
        return AuditLogResponse(entries=[], truncated=False, total_lines=0)

    # Cap limit
    if limit < 1:
        limit = AUDIT_LOG_PAGE_SIZE
    if limit > 500:
        limit = 500
    if offset < 0:
        offset = 0

    try:
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
            total_lines = len(lines)
            # Return lines newest-first: skip `offset` from the end, take `limit`
            end = total_lines - offset
            start = max(0, end - limit)
            batch = lines[start:end]
            # Reverse so newest entries come first
            for line in reversed(batch):
                stripped = line.rstrip("\n").rstrip("\r")
                if stripped:
                    entries.append(AuditLogEntry(line=stripped))
            truncated = start > 0
    except OSError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to read audit log",
        )

    # Verify the hash chain on all returned lines
    from app.core.audit_logger import verify_chain

    raw_lines = [e.line for e in entries]
    valid, bad_idx, reason = verify_chain(raw_lines)

    chain_valid = valid
    chain_error = reason if reason else ""

    return AuditLogResponse(
        entries=entries,
        truncated=truncated,
        total_lines=total_lines,
        chain_valid=chain_valid,
        chain_error=chain_error,
    )


# ── Telegram Bot webhook management ────────────────────────────────────


class TelegramWebhookInfo(BaseModel):
    configured: bool
    url: str | None = None
    has_custom_certificate: bool = False
    pending_update_count: int = 0
    error: str | None = None


@router.get("/telegram/webhook-status", response_model=TelegramWebhookInfo)
async def get_telegram_webhook_status(
    current_user: User = Depends(get_current_admin),
):
    """Get the current Telegram webhook configuration (admin only)."""
    if not settings.TELEGRAM_BOT_TOKEN:
        return TelegramWebhookInfo(
            configured=False,
            error="TELEGRAM_BOT_TOKEN is not set",
        )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/getWebhookInfo"
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(url, timeout=10)
            data = resp.json()
            if not data.get("ok"):
                return TelegramWebhookInfo(
                    configured=False,
                    error=data.get("description", "Unknown error"),
                )
            result = data.get("result", {})
            webhook_url = result.get("url", "")
            return TelegramWebhookInfo(
                configured=bool(webhook_url),
                url=webhook_url or None,
                has_custom_certificate=result.get("has_custom_certificate", False),
                pending_update_count=result.get("pending_update_count", 0),
            )
    except Exception as e:
        return TelegramWebhookInfo(
            configured=False,
            error=str(e),
        )


class SetTelegramWebhookRequest(BaseModel):
    url: str


class SetTelegramWebhookResponse(BaseModel):
    ok: bool
    description: str


@router.post("/telegram/set-webhook", response_model=SetTelegramWebhookResponse)
async def set_telegram_webhook(
    request: SetTelegramWebhookRequest,
    current_user: User = Depends(get_current_admin),
):
    """Set the Telegram bot webhook URL (admin only)."""
    if not settings.TELEGRAM_BOT_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TELEGRAM_BOT_TOKEN is not set",
        )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/setWebhook"
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                url,
                json={"url": request.url},
                timeout=10,
            )
            data = resp.json()
            log_admin_action(
                admin_id=str(current_user.id),
                admin_email=str(current_user.email),
                action="set_telegram_webhook",
                extra={"url": request.url, "result": data.get("description", "")},
            )
            return SetTelegramWebhookResponse(
                ok=data.get("ok", False),
                description=data.get("description", "Unknown response"),
            )
    except Exception as e:
        return SetTelegramWebhookResponse(ok=False, description=str(e))


@router.post("/telegram/delete-webhook", response_model=SetTelegramWebhookResponse)
async def delete_telegram_webhook(
    current_user: User = Depends(get_current_admin),
):
    """Delete the Telegram bot webhook (admin only)."""
    if not settings.TELEGRAM_BOT_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TELEGRAM_BOT_TOKEN is not set",
        )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/deleteWebhook"
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(url, timeout=10)
            data = resp.json()
            log_admin_action(
                admin_id=str(current_user.id),
                admin_email=str(current_user.email),
                action="delete_telegram_webhook",
                extra={"result": data.get("description", "")},
            )
            return SetTelegramWebhookResponse(
                ok=data.get("ok", False),
                description=data.get("description", "Unknown response"),
            )
    except Exception as e:
        return SetTelegramWebhookResponse(ok=False, description=str(e))

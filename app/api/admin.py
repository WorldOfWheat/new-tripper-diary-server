from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete, or_, text
from uuid import UUID

from app.schemas.core import StatusOk
from app.db.database import get_db
from app.models.user import User, MasterKeyVerifier, MasterKeyChallenge
from app.models.crypto import (
    CryptoIdentity,
    FriendRequest,
    HandshakeMessage,
    PendingHandshakeKey,
    Friendship,
)
from app.models.entry import Entry, ObjectMeta
from app.models.user import LoginRecord
from app.api.deps import get_current_admin
from app.core.config import settings
from app.core.s3 import get_s3_client
from app.core.audit_logger import log_admin_action
from app.core.email import send_admin_action_notification

from pydantic import BaseModel
from typing import List
from datetime import datetime, timezone, timedelta
import os
import uuid as uuid_lib
import logging
import httpx


logger = logging.getLogger(__name__)


# ── Helper: notify all admins via Telegram ──────────────────────────────


_ADMIN_ACTION_LABELS: dict[str, str] = {
    "delete_user": "🗑️ Delete User",
    "reset_master_key": "🔑 Reset Master Key",
    "delete_public_entry": "📝 Delete Public Entry",
    "set_telegram_webhook": "🤖 Set Telegram Webhook",
    "delete_telegram_webhook": "🤖 Delete Telegram Webhook",
    "cleanup_s3_orphans": "🧹 Cleanup S3 Orphans",
}


async def _send_telegram_message(chat_id: str, text: str) -> None:
    """Send a plain message to a Telegram chat via Bot API (fire-and-forget)."""
    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        async with httpx.AsyncClient() as client:
            await client.post(
                url,
                json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
                timeout=10,
            )
    except Exception as e:
        logger.warning("Failed to send Telegram message to %s: %s", chat_id, e)


async def _notify_admins_telegram(
    db: AsyncSession,
    actor_email: str | None,
    action: str,
    admin_id: str,
    details: str,
) -> None:
    """Send a Telegram notification about an admin action to all admins who have linked Telegram.

    Fire-and-forget — failures are logged but not propagated.
    """
    if not settings.TELEGRAM_BOT_TOKEN:
        return

    # Find all admin users that have linked Telegram
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    if not admin_emails:
        return

    result = await db.execute(
        select(User).where(
            User.email.isnot(None),
            User.telegram_chat_id.isnot(None),
        )
    )
    admin_users = [
        u for u in result.scalars().all() if u.email and u.email.lower() in admin_emails
    ]

    if not admin_users:
        return

    action_label = _ADMIN_ACTION_LABELS.get(action, action.replace("_", " ").title())

    text = (
        f"🔐 *Admin Action Logged*\n\n"
        f"• Admin: {actor_email or admin_id[:8]}\n"
        f"• Action: {action_label}\n"
        f"• Details: {details}"
    )

    tasks = []
    for admin_user in admin_users:
        tasks.append(_send_telegram_message(admin_user.telegram_chat_id, text))

    import asyncio

    await asyncio.gather(*tasks, return_exceptions=True)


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
    passkey_count: int = 0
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

        # Count passkeys
        from app.models.user import PasskeyCredential

        pk_result = await db.execute(
            select(PasskeyCredential).where(PasskeyCredential.user_id == u.id)
        )
        passkey_count = len(pk_result.scalars().all())

        items.append(
            AdminUserItem(
                user_id=u.id,
                email=u.email,
                display_name=u.display_name,
                avatar_url=u.avatar_url,
                has_master_key=has_mk,
                entry_count=entry_count,
                passkey_count=passkey_count,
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

    # Fire-and-forget notification to the deleted user
    await send_admin_action_notification(
        email_to=user.email,
        display_name=user.display_name,
        action="delete_user",
        action_details=f"Your account has been deleted by an administrator.",
        telegram_chat_id=user.telegram_chat_id,
    )

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="delete_user",
        target_user_id=str(user_id),
        target_email=user.email,
    )

    # Notify all admins via Telegram
    await _notify_admins_telegram(
        db=db,
        actor_email=current_user.email,
        action="delete_user",
        admin_id=str(current_user.id),
        details=f"Deleted user {user.email or user.display_name} ({user_id})",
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

    # Friend requests (as from or to)
    result = await db.execute(
        select(FriendRequest).where(
            (FriendRequest.from_user_id == user_id)
            | (FriendRequest.to_user_id == user_id)
        )
    )
    friend_requests = result.scalars().all()
    friend_request_ids = [fr.friend_request_id for fr in friend_requests]

    # Delete handshake messages and wrapped pending keys referencing these
    # friend requests first.
    if friend_request_ids:
        await db.execute(
            delete(HandshakeMessage).where(
                HandshakeMessage.friend_request_id.in_(friend_request_ids)
            )
        )
        await db.execute(
            delete(PendingHandshakeKey).where(
                PendingHandshakeKey.friend_request_id.in_(friend_request_ids)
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

    # Passkey key envelopes (must go before credentials/users)
    from app.models.user import (
        PasskeyCredential,
        PasskeyKeyEnvelope,
        RecoveryKeyEnvelope,
    )

    result = await db.execute(
        select(PasskeyKeyEnvelope).where(PasskeyKeyEnvelope.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Recovery passphrase envelope
    result = await db.execute(
        select(RecoveryKeyEnvelope).where(RecoveryKeyEnvelope.user_id == user_id)
    )
    for item in result.scalars().all():
        await db.delete(item)

    # Passkey credentials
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


class LoginRecordItem(BaseModel):
    id: UUID
    ip_address: str
    auth_method: str
    created_at: datetime


class ListLoginRecordsResponse(BaseModel):
    login_records: list[LoginRecordItem]


@router.get("/users/{user_id}/login-records", response_model=ListLoginRecordsResponse)
async def list_user_login_records(
    user_id: UUID,
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
    limit: int = 50,
    offset: int = 0,
):
    """List login records for a specific user (admin only).

    Returns records ordered newest-first.
    """
    # Verify user exists
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    # Clamp pagination
    if limit < 1:
        limit = 50
    if limit > 200:
        limit = 200
    if offset < 0:
        offset = 0

    result = await db.execute(
        select(LoginRecord)
        .where(LoginRecord.user_id == user_id)
        .order_by(LoginRecord.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    records = result.scalars().all()

    items = [
        LoginRecordItem(
            id=r.id,
            ip_address=r.ip_address,
            auth_method=r.auth_method,
            created_at=r.created_at,
        )
        for r in records
    ]

    return ListLoginRecordsResponse(login_records=items)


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

    # Fire-and-forget notification to the entry owner
    if owner:
        await send_admin_action_notification(
            email_to=owner.email,
            display_name=owner.display_name,
            action="delete_public_entry",
            action_details=f'Your public entry "{entry.title}" has been deleted by an administrator.',
            telegram_chat_id=owner.telegram_chat_id,
        )

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="delete_public_entry",
        target_user_id=str(entry.user_id),
        target_email=owner.email if owner else None,
        extra={"entry_id": str(entry_id), "entry_title": entry.title},
    )

    # Notify all admins via Telegram
    await _notify_admins_telegram(
        db=db,
        actor_email=current_user.email,
        action="delete_public_entry",
        admin_id=str(current_user.id),
        details=f'Deleted public entry "{entry.title}" (owner: {owner.display_name if owner else "unknown"})',
    )

    await db.delete(entry)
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
    db: AsyncSession = Depends(get_db),
):
    """Set the Telegram bot webhook URL (admin only)."""
    if not settings.TELEGRAM_BOT_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TELEGRAM_BOT_TOKEN is not set",
        )

    url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/setWebhook"
    webhook_payload: dict[str, str] = {"url": request.url}
    if settings.TELEGRAM_WEBHOOK_SECRET:
        webhook_payload["secret_token"] = settings.TELEGRAM_WEBHOOK_SECRET
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                url,
                json=webhook_payload,
                timeout=10,
            )
            data = resp.json()
            log_admin_action(
                admin_id=str(current_user.id),
                admin_email=str(current_user.email),
                action="set_telegram_webhook",
                extra={"url": request.url, "result": data.get("description", "")},
            )
            await _notify_admins_telegram(
                db=db,
                actor_email=current_user.email,
                action="set_telegram_webhook",
                admin_id=str(current_user.id),
                details=f"Set webhook URL to {request.url} (result: {data.get('description', '')})",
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
    db: AsyncSession = Depends(get_db),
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
            await _notify_admins_telegram(
                db=db,
                actor_email=current_user.email,
                action="delete_telegram_webhook",
                admin_id=str(current_user.id),
                details=f"Deleted webhook (result: {data.get('description', '')})",
            )
            return SetTelegramWebhookResponse(
                ok=data.get("ok", False),
                description=data.get("description", "Unknown response"),
            )
    except Exception as e:
        return SetTelegramWebhookResponse(ok=False, description=str(e))


# ── Orphaned S3 object cleanup ──────────────────────────────────────────


class OrphanedS3Item(BaseModel):
    object_id: UUID | None = None
    user_id: UUID | None = None
    kind: str = "unknown"
    status: str = "ghost"
    byte_size: int = 0
    created_at: str = ""
    reason: str  # "presigned_expired" | "orphaned_no_entry" | "ghost_in_s3"
    s3_key: str | None = None


class CleanupS3Response(BaseModel):
    total_candidates: int
    deleted_count: int
    failed_count: int
    orphaned: list[OrphanedS3Item]
    errors: list[str]


@router.get("/s3-orphans", response_model=CleanupS3Response)
async def list_s3_orphans(
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """List orphaned S3 objects (admin only, dry-run).

    Returns objects that are candidates for cleanup without deleting anything.
    Orphans are:
      1. ObjectMeta with status='presigned' and created > 24h ago (stale presigned uploads)
      2. ObjectMeta that are not referenced by any Entry's text_object_id or image_object_ids
         and are older than 24h (uploaded but never linked to an entry)
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    orphans: list[OrphanedS3Item] = []
    errors: list[str] = []

    # 1. Stale presigned objects (status='presigned', created > 24h ago)
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.status == "presigned",
            ObjectMeta.created_at < cutoff,
        )
    )
    for obj in result.scalars().all():
        orphans.append(
            OrphanedS3Item(
                object_id=obj.object_id,
                user_id=obj.user_id,
                kind=obj.kind,
                status=obj.status,
                byte_size=obj.byte_size,
                created_at=obj.created_at.isoformat(),
                reason="presigned_expired",
            )
        )

    # 2. ObjectMeta not referenced by any entry (both text_object_id and image_object_ids)
    # Fetch all ObjectMeta that are committed (or presigned but recently created — those
    # will be found by the above query after 24h) and check if any entry references them.
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.status == "committed",
        )
    )
    all_committed = result.scalars().all()

    if all_committed:
        # Collect all referenced object IDs from entries
        entry_result = await db.execute(select(Entry))
        entries = entry_result.scalars().all()

        referenced_ids: set[uuid_lib.UUID] = set()
        for entry in entries:
            if entry.text_object_id:
                referenced_ids.add(entry.text_object_id)
            if entry.image_object_ids:
                for oid in entry.image_object_ids:
                    try:
                        referenced_ids.add(UUID(str(oid)))
                    except (ValueError, TypeError):
                        pass

        for obj in all_committed:
            if obj.object_id not in referenced_ids:
                orphans.append(
                    OrphanedS3Item(
                        object_id=obj.object_id,
                        user_id=obj.user_id,
                        kind=obj.kind,
                        status=obj.status,
                        byte_size=obj.byte_size,
                        created_at=obj.created_at.isoformat(),
                        reason="orphaned_no_entry",
                    )
                )

    # 3. Ghost objects in S3 with no ObjectMeta record in DB
    try:
        s3_client = get_s3_client()
        paginator = s3_client.get_paginator("list_objects_v2")
        all_db_object_ids = set()
        db_result = await db.execute(select(ObjectMeta.object_id))
        for row in db_result.all():
            all_db_object_ids.add(str(row[0]))

        for s3_page in paginator.paginate(Bucket=settings.S3_BUCKET_NAME):
            contents = s3_page.get("Contents", [])
            for s3_obj in contents:
                key: str = s3_obj["Key"]
                # Keys are formatted as "{user_id}/{object_id}"
                parts = key.split("/", 1)
                if len(parts) == 2:
                    object_id_str = parts[1]
                    if object_id_str not in all_db_object_ids:
                        orphans.append(
                            OrphanedS3Item(
                                object_id=None,
                                user_id=None,
                                kind="unknown",
                                status="ghost",
                                byte_size=s3_obj.get("Size", 0),
                                created_at=s3_obj.get("LastModified", "").isoformat()
                                if hasattr(s3_obj.get("LastModified", ""), "isoformat")
                                else str(s3_obj.get("LastModified", "")),
                                reason="ghost_in_s3",
                                s3_key=key,
                            )
                        )
    except Exception as e:
        logger.warning("Failed to list S3 objects for ghost detection: %s", e)
        errors.append(f"S3 ghost detection failed: {e}")

    return CleanupS3Response(
        total_candidates=len(orphans),
        deleted_count=0,
        failed_count=0,
        orphaned=orphans,
        errors=errors,
    )


@router.post("/s3-orphans/cleanup", response_model=CleanupS3Response)
async def cleanup_s3_orphans(
    current_user: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Delete orphaned S3 objects and their ObjectMeta records (admin only).

    This performs the actual deletion — use GET /s3-orphans first for a dry-run.
    """
    # First, get the orphan candidates using the same logic as list_s3_orphans
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    orphans_to_delete: list[ObjectMeta] = []
    errors: list[str] = []

    # 1. Stale presigned objects
    result = await db.execute(
        select(ObjectMeta).where(
            ObjectMeta.status == "presigned",
            ObjectMeta.created_at < cutoff,
        )
    )
    orphans_to_delete.extend(result.scalars().all())

    # 2. Committed objects not referenced by any entry
    result = await db.execute(
        select(ObjectMeta).where(ObjectMeta.status == "committed")
    )
    all_committed = result.scalars().all()

    if all_committed:
        entry_result = await db.execute(select(Entry))
        entries = entry_result.scalars().all()

        referenced_ids: set[uuid_lib.UUID] = set()
        for entry in entries:
            if entry.text_object_id:
                referenced_ids.add(entry.text_object_id)
            if entry.image_object_ids:
                for oid in entry.image_object_ids:
                    try:
                        referenced_ids.add(UUID(str(oid)))
                    except (ValueError, TypeError):
                        pass

        for obj in all_committed:
            if obj.object_id not in referenced_ids:
                orphans_to_delete.append(obj)

    # 3. Actually delete
    s3_client = get_s3_client()
    deleted_count = 0
    failed_count = 0
    deleted_items: list[OrphanedS3Item] = []

    for obj in orphans_to_delete:
        reason = (
            "presigned_expired" if obj.status == "presigned" else "orphaned_no_entry"
        )
        object_key = f"{obj.user_id}/{obj.object_id}"
        try:
            s3_client.delete_object(Bucket=settings.S3_BUCKET_NAME, Key=object_key)
        except Exception as e:
            logger.warning("Failed to delete S3 object %s: %s", object_key, e)
            errors.append(f"Failed to delete S3 key {object_key}: {e}")
            failed_count += 1
            continue

        await db.delete(obj)
        deleted_count += 1
        deleted_items.append(
            OrphanedS3Item(
                object_id=obj.object_id,
                user_id=obj.user_id,
                kind=obj.kind,
                status=obj.status,
                byte_size=obj.byte_size,
                created_at=obj.created_at.isoformat(),
                reason=reason,
            )
        )

    await db.commit()

    # Audit log
    log_admin_action(
        admin_id=str(current_user.id),
        admin_email=current_user.email,
        action="cleanup_s3_orphans",
        extra={
            "total_candidates": len(orphans_to_delete),
            "deleted_count": deleted_count,
            "failed_count": failed_count,
        },
    )

    # Notify all admins via Telegram
    await _notify_admins_telegram(
        db=db,
        actor_email=current_user.email,
        action="cleanup_s3_orphans",
        admin_id=str(current_user.id),
        details=f"Deleted {deleted_count} orphaned S3 objects ({failed_count} failed, {len(orphans_to_delete)} total)",
    )

    return CleanupS3Response(
        total_candidates=len(orphans_to_delete),
        deleted_count=deleted_count,
        failed_count=failed_count,
        orphaned=deleted_items,
        errors=errors,
    )

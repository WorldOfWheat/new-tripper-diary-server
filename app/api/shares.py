from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID

from app.schemas import shares as schemas
from app.schemas.core import UserSummary
from app.db.database import get_db
from app.models.user import User
from app.models.entry import Share
from app.api.deps import get_current_user

router = APIRouter(prefix="/shares", tags=["Shares"])

@router.post("", response_model=schemas.CreateShareResponse)
async def create_share(
    request: schemas.CreateShareRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Re-sharing (for example after editing an entry, which rotates its entry
    # key) replaces the active row for this (entry, recipient) pair instead of
    # inserting another one. Older duplicate active rows are revoked.
    result = await db.execute(
        select(Share)
        .where(
            Share.entry_id == request.entry_id,
            Share.to_user_id == request.to_user_id,
            Share.revoked_at.is_(None),
        )
        .order_by(Share.created_at.desc(), Share.share_id.desc())
    )
    active_shares = result.scalars().all()

    if active_shares:
        share = active_shares[0]
        now = datetime.now(timezone.utc)
        for duplicate in active_shares[1:]:
            duplicate.revoked_at = now
    else:
        share = Share(
            entry_id=request.entry_id,
            from_user_id=current_user.id,
            to_user_id=request.to_user_id,
        )
        db.add(share)

    share.from_user_id = current_user.id
    share.key_ciphertext = request.entry_key_wrapped_for_recipient.ciphertext_b64
    share.key_alg = request.entry_key_wrapped_for_recipient.alg
    share.key_nonce = request.entry_key_wrapped_for_recipient.nonce_b64
    share.key_aad = request.entry_key_wrapped_for_recipient.aad_b64
    share.key_version = request.entry_key_wrapped_for_recipient.version

    if request.note_cipher:
        share.note_ciphertext = request.note_cipher.ciphertext_b64
        share.note_alg = request.note_cipher.alg
        share.note_nonce = request.note_cipher.nonce_b64
        share.note_aad = request.note_cipher.aad_b64
        share.note_version = request.note_cipher.version
    else:
        share.note_ciphertext = None
        share.note_alg = None
        share.note_nonce = None
        share.note_aad = None
        share.note_version = None

    await db.commit()
    await db.refresh(share)

    return schemas.CreateShareResponse(
        share_id=share.share_id,
        status="sent",
        created_at=share.created_at
    )

@router.get("/incoming", response_model=schemas.ListIncomingSharesResponse)
async def list_incoming_shares(
    limit: int = Query(20, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(Share, User).join(User, Share.from_user_id == User.id).where(Share.to_user_id == current_user.id, Share.revoked_at.is_(None)).limit(limit)
    result = await db.execute(stmt)
    rows = result.all()
    
    shares = []
    for share, user in rows:
        shares.append(schemas.ShareIncomingListItem(
            share_id=share.share_id,
            from_user=UserSummary.model_validate(user),
            entry_id=share.entry_id,
            created_at=share.created_at
        ))
        
    return schemas.ListIncomingSharesResponse(shares=shares)

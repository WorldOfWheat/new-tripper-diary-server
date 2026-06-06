from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from uuid import UUID

from app.schemas import prekeys as schemas
from app.db.database import get_db
from app.models.user import User
from app.models.crypto import Prekey, CryptoIdentity
from app.api.deps import get_current_user

router = APIRouter(tags=["Prekeys"])


@router.post("/me/prekeys", response_model=schemas.UploadPrekeysResponse)
async def upload_prekeys(
    request: schemas.UploadPrekeysRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    accepted_count = 0
    for pk in request.prekeys:
        # Check if prekey_id already exists for this user
        result = await db.execute(
            select(Prekey).where(
                Prekey.user_id == current_user.id, Prekey.prekey_id == pk.prekey_id
            )
        )
        existing = result.scalar_one_or_none()

        if not existing:
            new_prekey = Prekey(
                user_id=current_user.id,
                prekey_id=pk.prekey_id,
                identity_version=request.identity_version,
                public_key_b64=pk.public_key_b64,
                signature_b64=pk.signature_b64,
            )
            db.add(new_prekey)
            accepted_count += 1

    await db.commit()
    return schemas.UploadPrekeysResponse(accepted=accepted_count)


@router.get("/me/prekeys/status", response_model=schemas.PrekeyStatusResponse)
async def get_prekey_status(
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)
):
    # Count remaining unclaimed prekeys
    result = await db.execute(
        select(func.count(Prekey.id)).where(
            Prekey.user_id == current_user.id, Prekey.claimed_by.is_(None)
        )
    )
    count = result.scalar()

    # Get last uploaded
    result = await db.execute(
        select(Prekey.uploaded_at)
        .where(Prekey.user_id == current_user.id)
        .order_by(Prekey.uploaded_at.desc())
        .limit(1)
    )
    last_uploaded = result.scalar_one_or_none()

    return schemas.PrekeyStatusResponse(
        remaining_one_time_prekeys=count, last_uploaded_at=last_uploaded
    )


@router.get("/prekeys/identity/{user_id}", response_model=schemas.ClaimPrekeyResponse)
async def get_user_crypto_identity(
    user_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get a user's crypto identity without claiming a prekey."""
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Crypto identity not found"
        )

    return schemas.ClaimPrekeyResponse(
        user_id=identity.user_id,
        identity_version=identity.identity_version,
        signing_public_key_b64=identity.signing_public_key_b64,
        key_agreement_public_key_b64=identity.key_agreement_public_key_b64,
        one_time_prekey=schemas.Prekey(
            prekey_id=1,
            public_key_b64="",
            signature_b64="",
        ),
    )


@router.post("/prekeys/claim", response_model=schemas.ClaimPrekeyResponse)
async def claim_prekey(
    request: schemas.ClaimPrekeyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # Get user's crypto identity
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == request.user_id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Crypto identity not found"
        )

    # Claim one prekey
    result = await db.execute(
        select(Prekey)
        .where(Prekey.user_id == request.user_id, Prekey.claimed_by.is_(None))
        .limit(1)
    )
    prekey = result.scalar_one_or_none()

    if not prekey:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No prekeys available"
        )

    prekey.claimed_by = current_user.id
    await db.commit()
    await db.refresh(prekey)

    return schemas.ClaimPrekeyResponse(
        user_id=identity.user_id,
        identity_version=identity.identity_version,
        signing_public_key_b64=identity.signing_public_key_b64,
        key_agreement_public_key_b64=identity.key_agreement_public_key_b64,
        one_time_prekey=schemas.Prekey(
            prekey_id=prekey.prekey_id,
            public_key_b64=prekey.public_key_b64,
            signature_b64=prekey.signature_b64,
        ),
    )

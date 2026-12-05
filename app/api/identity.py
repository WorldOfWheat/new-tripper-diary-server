from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID

from app.schemas import identity as schemas
from app.db.database import get_db
from app.models.crypto import CryptoIdentity
from app.models.user import User
from app.api.deps import get_current_user

router = APIRouter(tags=["Identity"])


@router.get("/identity/{user_id}", response_model=schemas.UserIdentityResponse)
async def get_user_crypto_identity(
    user_id: UUID,
    _current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return a user's long-lived public identity keys.

    The private halves never leave the owner's device. This endpoint replaces the
    old prekey bundle: handshakes are interactive and only need each party's
    static identity keys, so there is no key pool to publish or claim.
    """
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Crypto identity not found"
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    return schemas.UserIdentityResponse(
        user_id=identity.user_id,
        identity_version=identity.identity_version,
        signing_public_key_b64=identity.signing_public_key_b64,
        key_agreement_public_key_b64=identity.key_agreement_public_key_b64,
        display_name=user.display_name if user else None,
    )

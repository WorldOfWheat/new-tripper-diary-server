from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from uuid import UUID

from app.schemas import prekeys as schemas
from app.db.database import get_db
from app.models.user import User
from app.models.crypto import Prekey, CryptoIdentity, PrekeyPrivateKey
from app.api.deps import get_current_user
from app.core.config import settings

router = APIRouter(tags=["Prekeys"])

# Bounds for the claim path. These stop a single account from draining another
# user's prekey pool (which would silently force the weaker legacy handshake).
_PREKEY_CLAIM_WINDOW = timedelta(hours=1)
_PREKEY_CLAIM_ATTEMPTS = 5
_MAX_PREKEY_UPLOAD_BATCH = 200


def _insert_prekeys_ignore(db: AsyncSession, values: list[dict]):
    """INSERT ... ON CONFLICT DO NOTHING for the prekey idempotency key."""
    dialect = db.bind.dialect.name if db.bind is not None else "postgresql"
    insert = sqlite_insert if dialect == "sqlite" else pg_insert
    return (
        insert(Prekey)
        .values(values)
        .on_conflict_do_nothing(index_elements=["user_id", "prekey_id"])
    )


@router.post("/me/prekeys", response_model=schemas.UploadPrekeysResponse)
async def upload_prekeys(
    request: schemas.UploadPrekeysRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # Reject prekeys for a stale/unknown identity. Without this a client could
    # upload keys signed by an old identity that no verifier will accept.
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == current_user.id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Crypto identity not found. Set up your identity before uploading prekeys.",
        )
    if identity.identity_version != request.identity_version:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="identity_version does not match the current crypto identity.",
        )

    if len(request.prekeys) > _MAX_PREKEY_UPLOAD_BATCH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Too many prekeys in one batch (max {_MAX_PREKEY_UPLOAD_BATCH}).",
        )

    # De-duplicate within the request; the unique (user_id, prekey_id) constraint
    # plus ON CONFLICT DO NOTHING makes the write idempotent across devices.
    by_id = {pk.prekey_id: pk for pk in request.prekeys}
    values = [
        {
            "user_id": current_user.id,
            "prekey_id": pk.prekey_id,
            "identity_version": request.identity_version,
            "public_key_b64": pk.public_key_b64,
            "signature_b64": pk.signature_b64,
        }
        for pk in by_id.values()
    ]

    result = await db.execute(_insert_prekeys_ignore(db, values))
    await db.commit()

    accepted_count = (
        result.rowcount if result.rowcount is not None and result.rowcount >= 0 else 0
    )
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
    """Get a user's crypto identity WITHOUT claiming a prekey.

    The returned `one_time_prekey` is a non-claiming preview of the next available
    prekey (or an empty placeholder when the user has none). Callers that intend to
    actually use the prekey MUST call `POST /prekeys/claim`, which atomically marks
    it as claimed and prevents reuse.
    """
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == user_id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Crypto identity not found"
        )

    # Peek at the next unclaimed prekey without mutating it. Callers MUST use
    # POST /prekeys/claim before actually using a prekey in a handshake.
    result = await db.execute(
        select(Prekey)
        .where(Prekey.user_id == user_id, Prekey.claimed_by.is_(None))
        .order_by(Prekey.prekey_id.asc())
        .limit(1)
    )
    prekey = result.scalar_one_or_none()

    if prekey:
        one_time_prekey = schemas.Prekey(
            prekey_id=prekey.prekey_id,
            public_key_b64=prekey.public_key_b64,
            signature_b64=prekey.signature_b64,
        )
    else:
        one_time_prekey = schemas.Prekey(
            prekey_id=1,
            public_key_b64="",
            signature_b64="",
        )

    return schemas.ClaimPrekeyResponse(
        user_id=identity.user_id,
        identity_version=identity.identity_version,
        signing_public_key_b64=identity.signing_public_key_b64,
        key_agreement_public_key_b64=identity.key_agreement_public_key_b64,
        one_time_prekey=one_time_prekey,
    )


async def _count_recent_claims(
    db: AsyncSession, *, owner_id: UUID, claimer_id: UUID | None = None
) -> int:
    """Count prekeys owned by `owner_id` claimed in the recent window.

    When `claimer_id` is given the count is scoped to that claimer, which lets us
    cap how many keys a single account can take from one victim.
    """
    now = datetime.now(timezone.utc)
    stmt = select(func.count(Prekey.id)).where(
        Prekey.user_id == owner_id,
        Prekey.claimed_at.is_not(None),
        Prekey.claimed_at >= now - _PREKEY_CLAIM_WINDOW,
    )
    if claimer_id is not None:
        stmt = stmt.where(Prekey.claimed_by == claimer_id)
    result = await db.execute(stmt)
    return int(result.scalar() or 0)


async def _claim_one_prekey(
    db: AsyncSession, *, owner_id: UUID, claimer_id: UUID
) -> Prekey | None:
    """Atomically claim one unclaimed prekey from `owner_id`.

    The candidate SELECT is only a hint; the conditional UPDATE
    (`claimed_by IS NULL`) is what makes the claim atomic across concurrent
    requests. If another request won the race, we retry with the next candidate.
    """
    now = datetime.now(timezone.utc)
    for _ in range(_PREKEY_CLAIM_ATTEMPTS):
        result = await db.execute(
            select(Prekey)
            .where(Prekey.user_id == owner_id, Prekey.claimed_by.is_(None))
            .order_by(Prekey.prekey_id.asc())
            .limit(1)
        )
        candidate = result.scalar_one_or_none()
        if candidate is None:
            return None

        update_result = await db.execute(
            update(Prekey)
            .where(Prekey.id == candidate.id, Prekey.claimed_by.is_(None))
            .values(claimed_by=claimer_id, claimed_at=now)
        )
        if update_result.rowcount:
            await db.commit()
            await db.refresh(candidate)
            return candidate

        # Lost the race. Roll back the no-op transaction and try the next key.
        await db.rollback()

    return None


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

    # Snapshot the identity fields before the claim path, which may roll back and
    # expire ORM objects. Reading an expired attribute outside a greenlet context
    # raises MissingGreenlet in async SQLAlchemy.
    identity_user_id = identity.user_id
    identity_version = identity.identity_version
    identity_signing_public_key = identity.signing_public_key_b64
    identity_agreement_public_key = identity.key_agreement_public_key_b64

    # Anti-drain limits: a single account must not be able to exhaust another
    # user's prekeys (which would silently downgrade future handshakes).
    per_target = await _count_recent_claims(
        db, owner_id=request.user_id, claimer_id=current_user.id
    )
    if per_target >= settings.PREKEY_CLAIM_LIMIT_PER_TARGET_PER_HOUR:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": {
                    "code": "prekey_claim_limit",
                    "message": "Too many prekey claims for this user. Try again later.",
                }
            },
        )

    global_claims = await _count_recent_claims(
        db, owner_id=request.user_id, claimer_id=None
    )
    if global_claims >= settings.PREKEY_CLAIM_GLOBAL_LIMIT_PER_TARGET_PER_HOUR:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": {
                    "code": "prekey_claim_limit",
                    "message": "This user's prekey pool is temporarily rate-limited.",
                }
            },
        )

    prekey = await _claim_one_prekey(
        db, owner_id=request.user_id, claimer_id=current_user.id
    )
    if not prekey:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No prekeys available"
        )

    return schemas.ClaimPrekeyResponse(
        user_id=identity_user_id,
        identity_version=identity_version,
        signing_public_key_b64=identity_signing_public_key,
        key_agreement_public_key_b64=identity_agreement_public_key,
        one_time_prekey=schemas.Prekey.model_validate(prekey),
    )


def _insert_ignore(db: AsyncSession, values: list[dict]):
    """Build an INSERT ... ON CONFLICT DO NOTHING for the active dialect.

    SQLite (used in tests) and PostgreSQL (production) have different insert
    constructs, so we pick the right one at runtime.
    """
    dialect = db.bind.dialect.name if db.bind is not None else "postgresql"
    if dialect == "sqlite":
        return (
            sqlite_insert(PrekeyPrivateKey)
            .values(values)
            .on_conflict_do_nothing(index_elements=["user_id", "prekey_id"])
        )
    return (
        pg_insert(PrekeyPrivateKey)
        .values(values)
        .on_conflict_do_nothing(index_elements=["user_id", "prekey_id"])
    )


@router.post(
    "/me/prekey-private-keys",
    response_model=schemas.UploadPrekeyPrivateKeysResponse,
)
async def upload_prekey_private_keys(
    request: schemas.UploadPrekeyPrivateKeysRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Append wrapped prekey private keys.

    This endpoint is APPEND-ONLY: re-uploading an existing `prekey_id` is a
    no-op and never overwrites the stored value. That makes it safe to call
    concurrently from multiple devices — a device that has a stale view of the
    key set can never clobber another device's prekey private keys.
    """
    values = [
        {
            "user_id": current_user.id,
            "prekey_id": pk.prekey_id,
            "ciphertext_b64": pk.ciphertext_b64,
            "alg": pk.alg,
            "nonce_b64": pk.nonce_b64,
            "version": pk.version,
        }
        for pk in request.prekeys
    ]

    result = await db.execute(_insert_ignore(db, values))
    await db.commit()

    accepted = (
        result.rowcount if result.rowcount is not None and result.rowcount >= 0 else 0
    )
    skipped = len(values) - accepted
    return schemas.UploadPrekeyPrivateKeysResponse(accepted=accepted, skipped=skipped)


@router.get(
    "/me/prekey-private-keys",
    response_model=schemas.ListPrekeyPrivateKeysResponse,
)
async def list_prekey_private_keys(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List ALL wrapped prekey private keys owned by the caller.

    Used by the client during a re-key to re-wrap every stored prekey private
    key with the new Master Key. Values remain encrypted with the owner's
    Master Key, so the server cannot read them.
    """
    result = await db.execute(
        select(PrekeyPrivateKey)
        .where(PrekeyPrivateKey.user_id == current_user.id)
        .order_by(PrekeyPrivateKey.prekey_id)
    )
    records = result.scalars().all()
    return schemas.ListPrekeyPrivateKeysResponse(
        prekeys=[
            schemas.PrekeyPrivateKeyResponse(
                prekey_id=r.prekey_id,
                ciphertext_b64=r.ciphertext_b64,
                alg=r.alg,
                nonce_b64=r.nonce_b64,
                version=r.version,
            )
            for r in records
        ]
    )


@router.get(
    "/me/prekey-private-keys/{prekey_id}",
    response_model=schemas.PrekeyPrivateKeyResponse,
)
async def get_prekey_private_key(
    prekey_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Fetch ONE wrapped prekey private key by id.

    Only the owner can read their own prekey private keys. The value is still
    encrypted with the owner's Master Key, so the server cannot read it.
    """
    result = await db.execute(
        select(PrekeyPrivateKey).where(
            PrekeyPrivateKey.user_id == current_user.id,
            PrekeyPrivateKey.prekey_id == prekey_id,
        )
    )
    record = result.scalar_one_or_none()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Prekey private key not found",
        )

    return schemas.PrekeyPrivateKeyResponse(
        prekey_id=record.prekey_id,
        ciphertext_b64=record.ciphertext_b64,
        alg=record.alg,
        nonce_b64=record.nonce_b64,
        version=record.version,
    )

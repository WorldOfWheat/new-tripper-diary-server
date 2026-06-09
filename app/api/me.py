from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone, timedelta
import base64
import os
import secrets
import nacl.bindings

from app.schemas import me as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.models.user import (
    User,
    MasterKeyChallenge,
    MasterKeyVerifier,
    LoginRecord,
    TelegramLinkCode,
)
from app.models.crypto import CryptoIdentity
from app.api.deps import get_current_user
from app.core.config import settings

router = APIRouter(prefix="/me", tags=["Me", "CryptoIdentity"])


@router.get("", response_model=schemas.MeResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/master-key/challenge", response_model=schemas.MasterKeyChallengeResponse)
async def get_master_key_challenge(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # First check if verifier exists (admin may have reset it)
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    verifier = result.scalar_one_or_none()

    if not verifier:
        # No master key verifier exists (e.g., admin reset) → tell user to set up
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "master_key_not_setup",
                    "message": "Master key has not been set up",
                }
            },
        )

    challenge_b64 = base64.b64encode(os.urandom(32)).decode("utf-8")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    challenge = MasterKeyChallenge(
        user_id=current_user.id, challenge_b64=challenge_b64, expires_at=expires_at
    )
    db.add(challenge)

    await db.commit()
    await db.refresh(challenge)

    resp = schemas.MasterKeyChallengeResponse.model_validate(challenge)
    resp.salt_b64 = verifier.salt_b64
    resp.kdf_m = verifier.m
    resp.kdf_t = verifier.t
    resp.kdf_p = verifier.p

    return resp


@router.post("/master-key/verifier", response_model=StatusOk)
async def upsert_master_key_verifier(
    request: schemas.MasterKeyVerifierUpsertRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    verifier = result.scalar_one_or_none()

    if verifier:
        verifier.version = request.verifier_version
        verifier.kdf_name = request.kdf_params.name
        verifier.m = request.kdf_params.m
        verifier.t = request.kdf_params.t
        verifier.p = request.kdf_params.p
        verifier.salt_b64 = request.salt_b64
        verifier.verifier_b64 = request.verifier_b64
        verifier.hint = request.hint
    else:
        verifier = MasterKeyVerifier(
            user_id=current_user.id,
            version=request.verifier_version,
            kdf_name=request.kdf_params.name,
            m=request.kdf_params.m,
            t=request.kdf_params.t,
            p=request.kdf_params.p,
            salt_b64=request.salt_b64,
            verifier_b64=request.verifier_b64,
            hint=request.hint,
        )
        db.add(verifier)

    await db.commit()
    return StatusOk()


@router.post(
    "/telegram/request-link", response_model=schemas.TelegramLinkRequestResponse
)
async def request_telegram_link(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Generate a one-time verification code for linking a Telegram account."""
    if not settings.TELEGRAM_BOT_TOKEN or not settings.TELEGRAM_BOT_USERNAME:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Telegram bot is not configured",
        )

    # Invalidate any existing unused codes for this user
    existing = await db.execute(
        select(TelegramLinkCode).where(
            TelegramLinkCode.user_id == current_user.id,
            TelegramLinkCode.used == False,
            TelegramLinkCode.expires_at > datetime.now(timezone.utc),
        )
    )
    for code in existing.scalars().all():
        code.used = True

    # Generate a new code
    code = secrets.token_hex(8)  # 16-char hex code
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

    link_code = TelegramLinkCode(
        user_id=current_user.id,
        code=code,
        expires_at=expires_at,
    )
    db.add(link_code)
    await db.commit()

    return schemas.TelegramLinkRequestResponse(
        code=code,
        bot_username=settings.TELEGRAM_BOT_USERNAME,
        expires_at=expires_at,
    )


@router.get("/telegram/status", response_model=schemas.TelegramLinkStatusResponse)
async def telegram_link_status(
    current_user: User = Depends(get_current_user),
):
    """Check if the current user has a Telegram account linked."""
    return schemas.TelegramLinkStatusResponse(
        linked=bool(current_user.telegram_chat_id),
        chat_id=current_user.telegram_chat_id,
    )


@router.get("/login-history", response_model=schemas.LoginHistoryResponse)
async def get_login_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get the current user's login history (IP and timestamp)."""
    result = await db.execute(
        select(LoginRecord)
        .where(LoginRecord.user_id == current_user.id)
        .order_by(LoginRecord.created_at.desc())
        .limit(50)
    )
    records = list(result.scalars().all())
    return schemas.LoginHistoryResponse(records=records)


@router.post("/master-key/verify", response_model=schemas.MasterKeyVerifyResponse)
async def verify_master_key(
    request: schemas.MasterKeyVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    import uuid as _uuid

    # Fetch the challenge
    result = await db.execute(
        select(MasterKeyChallenge).where(
            MasterKeyChallenge.challenge_id == _uuid.UUID(request.challenge_id),
            MasterKeyChallenge.user_id == current_user.id,
        )
    )
    challenge = result.scalar_one_or_none()

    if not challenge:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Challenge not found"
        )

    expires_at = challenge.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Challenge expired"
        )

    # Fetch the verifier (Ed25519 public key)
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    verifier = result.scalar_one_or_none()

    if not verifier:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Verifier not found"
        )

    # Verify the signature using Ed25519 via crypto_sign_open
    # Prepend the signature to the message and call crypto_sign_open
    try:
        challenge_bytes = base64.b64decode(challenge.challenge_b64)
        signature_bytes = base64.b64decode(request.proof_b64)
        verifier_bytes = base64.b64decode(verifier.verifier_b64)

        # crypto_sign_open returns the original message if verification succeeds
        signed_message = signature_bytes + challenge_bytes
        nacl.bindings.crypto_sign_open(signed_message, verifier_bytes)
        return schemas.MasterKeyVerifyResponse(valid=True)
    except nacl.exceptions.BadSignatureError:
        return schemas.MasterKeyVerifyResponse(valid=False)
    except Exception:
        return schemas.MasterKeyVerifyResponse(valid=False)


@router.put("/crypto-identity", response_model=StatusOk)
async def upsert_crypto_identity(
    request: schemas.CryptoIdentityUpsertRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == current_user.id)
    )
    identity = result.scalar_one_or_none()

    if identity:
        identity.identity_version = request.identity_version
        identity.signing_public_key_b64 = request.signing_public_key_b64
        identity.key_agreement_public_key_b64 = request.key_agreement_public_key_b64
        identity.pk_ciphertext = request.private_keys_wrapped_by_master.ciphertext_b64
        identity.pk_alg = request.private_keys_wrapped_by_master.alg
        identity.pk_nonce = request.private_keys_wrapped_by_master.nonce_b64
        identity.pk_aad = request.private_keys_wrapped_by_master.aad_b64
        identity.pk_version = request.private_keys_wrapped_by_master.version
        identity.device_label = request.device_label
    else:
        identity = CryptoIdentity(
            user_id=current_user.id,
            identity_version=request.identity_version,
            signing_public_key_b64=request.signing_public_key_b64,
            key_agreement_public_key_b64=request.key_agreement_public_key_b64,
            pk_ciphertext=request.private_keys_wrapped_by_master.ciphertext_b64,
            pk_alg=request.private_keys_wrapped_by_master.alg,
            pk_nonce=request.private_keys_wrapped_by_master.nonce_b64,
            pk_aad=request.private_keys_wrapped_by_master.aad_b64,
            pk_version=request.private_keys_wrapped_by_master.version,
            device_label=request.device_label,
        )
        db.add(identity)

    await db.commit()
    return StatusOk()

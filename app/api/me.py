from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone, timedelta
import base64
import os
import secrets
import nacl.bindings

from app.schemas import me as schemas
from app.schemas.core import StatusOk, CipherEnvelope
from app.db.database import get_db
from app.models.user import (
    User,
    PasskeyKeyEnvelope,
    RecoveryKeyEnvelope,
    MasterKeyChallenge,
    MasterKeyVerifier,
    LoginRecord,
    TelegramLinkCode,
)
from app.models.crypto import CryptoIdentity
from app.api.deps import get_current_user
from app.core.config import settings

router = APIRouter(prefix="/me", tags=["Me", "CryptoIdentity"])


async def _verify_master_key_proof(
    challenge_id: str,
    proof_b64: str,
    user_id,
    db: AsyncSession,
) -> None:
    """Verify a signed master-key challenge for the given user.

    Raises the same HTTP errors as the existing re-key/verify flows. Used by
    endpoints that mutate key material tied to the unlocked Master Key.
    """
    import uuid as _uuid

    try:
        challenge_uuid = _uuid.UUID(challenge_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Challenge not found"
        )

    result = await db.execute(
        select(MasterKeyChallenge).where(
            MasterKeyChallenge.challenge_id == challenge_uuid,
            MasterKeyChallenge.user_id == user_id,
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

    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == user_id)
    )
    verifier = result.scalar_one_or_none()
    if not verifier:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No master key verifier found",
        )

    try:
        challenge_bytes = base64.b64decode(challenge.challenge_b64)
        signature_bytes = base64.b64decode(proof_b64)
        verifier_bytes = base64.b64decode(verifier.verifier_b64)
        nacl.bindings.crypto_sign_open(
            signature_bytes + challenge_bytes, verifier_bytes
        )
    except nacl.exceptions.BadSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Master key proof is invalid",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Master key verification failed",
        )


def _validate_recovery_key(data: schemas.RecoveryKeyData) -> None:
    """Validate the shape of a recovery-passphrase Master Key envelope."""
    envelope = data.envelope
    if envelope.alg != "XChaCha20-Poly1305":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported envelope algorithm.",
        )
    if envelope.version < 2 or not envelope.aad_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery key envelopes must be AAD-bound (version >= 2).",
        )
    if not envelope.ciphertext_b64 or not envelope.nonce_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Envelope ciphertext and nonce are required.",
        )
    if data.kdf_params.name != "argon2id":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery key KDF must be argon2id.",
        )
    if data.kdf_params.m <= 0 or data.kdf_params.t <= 0 or data.kdf_params.p <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid recovery key KDF parameters.",
        )
    if not data.salt_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Recovery key KDF salt is required.",
        )


@router.get("", response_model=schemas.MeResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/master-key/challenge", response_model=schemas.MasterKeyChallengeResponse)
async def get_master_key_challenge(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    verifier = result.scalar_one_or_none()

    if not verifier:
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


@router.get("/recovery-key", response_model=schemas.RecoveryKeyResponse)
async def get_recovery_key(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return the recovery-passphrase envelope for the current user, if configured."""
    result = await db.execute(
        select(RecoveryKeyEnvelope).where(
            RecoveryKeyEnvelope.user_id == current_user.id
        )
    )
    row = result.scalar_one_or_none()
    if not row:
        return schemas.RecoveryKeyResponse(configured=False)
    return schemas.RecoveryKeyResponse(
        configured=True,
        kdf_params=schemas.KDFParamsIn(
            name=row.kdf_name, m=row.m, t=row.t, p=row.p
        ),
        salt_b64=row.salt_b64,
        envelope=CipherEnvelope(
            ciphertext_b64=row.ciphertext_b64,
            alg=row.alg,
            nonce_b64=row.nonce_b64,
            aad_b64=row.aad_b64,
            version=row.version,
        ),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.put("/recovery-key", response_model=StatusOk)
async def upsert_recovery_key(
    request: schemas.RecoveryKeyUpsertRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Store/replace the recovery-passphrase Master Key envelope.

    Requires a fresh master-key proof so an authenticated session alone cannot
    overwrite the recovery path. The server only receives ciphertext and KDF
    parameters; the passphrase and KEK stay in the browser.
    """
    await _verify_master_key_proof(
        request.challenge_id, request.proof_b64, current_user.id, db
    )
    _validate_recovery_key(request)

    result = await db.execute(
        select(RecoveryKeyEnvelope).where(
            RecoveryKeyEnvelope.user_id == current_user.id
        )
    )
    row = result.scalar_one_or_none()
    envelope = request.envelope
    if row:
        row.kdf_name = request.kdf_params.name
        row.m = request.kdf_params.m
        row.t = request.kdf_params.t
        row.p = request.kdf_params.p
        row.salt_b64 = request.salt_b64
        row.ciphertext_b64 = envelope.ciphertext_b64
        row.alg = envelope.alg
        row.nonce_b64 = envelope.nonce_b64
        row.aad_b64 = envelope.aad_b64
        row.version = envelope.version
    else:
        row = RecoveryKeyEnvelope(
            user_id=current_user.id,
            kdf_name=request.kdf_params.name,
            m=request.kdf_params.m,
            t=request.kdf_params.t,
            p=request.kdf_params.p,
            salt_b64=request.salt_b64,
            ciphertext_b64=envelope.ciphertext_b64,
            alg=envelope.alg,
            nonce_b64=envelope.nonce_b64,
            aad_b64=envelope.aad_b64,
            version=envelope.version,
        )
        db.add(row)

    await db.commit()
    return StatusOk()


@router.delete("/recovery-key", response_model=StatusOk)
async def delete_recovery_key(
    request: schemas.RecoveryKeyDeleteRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Disable the recovery-passphrase path (requires a master-key proof)."""
    await _verify_master_key_proof(
        request.challenge_id, request.proof_b64, current_user.id, db
    )
    result = await db.execute(
        select(RecoveryKeyEnvelope).where(
            RecoveryKeyEnvelope.user_id == current_user.id
        )
    )
    row = result.scalar_one_or_none()
    if row:
        await db.delete(row)
        await db.commit()
    return StatusOk()


@router.post("/re-key", response_model=StatusOk)
async def re_key(
    request: schemas.ReKeyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Single atomic operation to change master key and re-wrap all encrypted data.

    All updates happen in a single transaction — if anything fails, everything rolls back.
    """
    import uuid as _uuid

    if request.new_recovery_key is not None:
        _validate_recovery_key(request.new_recovery_key)

    # 1. Verify old master key proof
    result = await db.execute(
        select(MasterKeyChallenge).where(
            MasterKeyChallenge.challenge_id == _uuid.UUID(request.old_challenge_id),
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

    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    old_verifier = result.scalar_one_or_none()
    if not old_verifier:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No master key verifier found"
        )

    try:
        challenge_bytes = base64.b64decode(challenge.challenge_b64)
        signature_bytes = base64.b64decode(request.old_proof_b64)
        verifier_bytes = base64.b64decode(old_verifier.verifier_b64)
        signed_message = signature_bytes + challenge_bytes
        nacl.bindings.crypto_sign_open(signed_message, verifier_bytes)
    except nacl.exceptions.BadSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Old master key proof is invalid",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Old master key verification failed",
        )

    # 2. Update MasterKeyVerifier with new params
    new_ver = request.new_verifier
    old_verifier.version = new_ver.verifier_version
    old_verifier.kdf_name = new_ver.kdf_params.name
    old_verifier.m = new_ver.kdf_params.m
    old_verifier.t = new_ver.kdf_params.t
    old_verifier.p = new_ver.kdf_params.p
    old_verifier.salt_b64 = new_ver.salt_b64
    old_verifier.verifier_b64 = new_ver.verifier_b64
    old_verifier.hint = new_ver.hint

    # 3. Update CryptoIdentity private keys
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == current_user.id)
    )
    identity = result.scalar_one_or_none()
    if identity:
        identity.pk_ciphertext = (
            request.new_private_keys_wrapped_by_master.ciphertext_b64
        )
        identity.pk_alg = request.new_private_keys_wrapped_by_master.alg
        identity.pk_nonce = request.new_private_keys_wrapped_by_master.nonce_b64
        identity.pk_aad = request.new_private_keys_wrapped_by_master.aad_b64
        identity.pk_version = request.new_private_keys_wrapped_by_master.version

    # 4. Batch update all entry keys (re-wrapped with new master key)
    from app.models.entry import Entry as EntryModel
    from app.models.crypto import FriendSecret, PendingHandshakeKey

    if request.entries:
        entry_map = {str(e.entry_id): e for e in request.entries}
        entry_ids = [e.entry_id for e in request.entries]
        result = await db.execute(
            select(EntryModel).where(
                EntryModel.entry_id.in_(entry_ids),
                EntryModel.user_id == current_user.id,
            )
        )
        for entry in result.scalars().all():
            rewrapped = entry_map.get(str(entry.entry_id))
            if rewrapped:
                entry.entry_key_ciphertext = rewrapped.entry_key_ciphertext
                entry.entry_key_alg = rewrapped.entry_key_alg
                entry.entry_key_nonce = rewrapped.entry_key_nonce
                entry.entry_key_aad = rewrapped.entry_key_aad
                entry.entry_key_version = rewrapped.entry_key_version

    # 5. Batch update all friend secrets
    if request.friend_secrets:
        fs_map = {str(fs.friend_user_id): fs for fs in request.friend_secrets}
        result = await db.execute(
            select(FriendSecret).where(FriendSecret.user_id == current_user.id)
        )
        for fs in result.scalars().all():
            rewrapped = fs_map.get(str(fs.friend_user_id))
            if rewrapped:
                fs.ciphertext_b64 = rewrapped.ciphertext_b64
                fs.alg = rewrapped.alg
                fs.nonce_b64 = rewrapped.nonce_b64
                fs.aad_b64 = rewrapped.aad_b64
                fs.version = rewrapped.version

    # 6. Batch update wrapped pending-handshake ephemeral keys
    if request.pending_handshake_keys:
        key_map = {
            str(k.friend_request_id): k for k in request.pending_handshake_keys
        }
        result = await db.execute(
            select(PendingHandshakeKey).where(
                PendingHandshakeKey.user_id == current_user.id
            )
        )
        for row in result.scalars().all():
            rewrapped = key_map.get(str(row.friend_request_id))
            if rewrapped:
                row.ciphertext_b64 = rewrapped.ciphertext_b64
                row.alg = rewrapped.alg
                row.nonce_b64 = rewrapped.nonce_b64
                row.aad_b64 = rewrapped.aad_b64
                row.version = rewrapped.version

    # 7. Passkey key envelopes wrap the OLD Master Key. Drop them so stale
    #    envelopes are not advertised as usable; users re-enable quick unlock
    #    for each passkey after the re-key (the PRF output cannot be recomputed
    #    server-side or without a fresh user gesture).
    result = await db.execute(
        select(PasskeyKeyEnvelope).where(
            PasskeyKeyEnvelope.user_id == current_user.id
        )
    )
    for envelope in result.scalars().all():
        await db.delete(envelope)

    # 8. Recovery envelope also wraps the OLD Master Key. During a recovery
    #    flow the client supplies a new envelope wrapping the NEW Master Key
    #    with the same recovery passphrase; a normal password change omits it,
    #    so the stale recovery path is removed.
    result = await db.execute(
        select(RecoveryKeyEnvelope).where(
            RecoveryKeyEnvelope.user_id == current_user.id
        )
    )
    existing_recovery = result.scalar_one_or_none()
    new_recovery = request.new_recovery_key
    if new_recovery is not None:
        envelope = new_recovery.envelope
        if existing_recovery:
            existing_recovery.kdf_name = new_recovery.kdf_params.name
            existing_recovery.m = new_recovery.kdf_params.m
            existing_recovery.t = new_recovery.kdf_params.t
            existing_recovery.p = new_recovery.kdf_params.p
            existing_recovery.salt_b64 = new_recovery.salt_b64
            existing_recovery.ciphertext_b64 = envelope.ciphertext_b64
            existing_recovery.alg = envelope.alg
            existing_recovery.nonce_b64 = envelope.nonce_b64
            existing_recovery.aad_b64 = envelope.aad_b64
            existing_recovery.version = envelope.version
        else:
            db.add(
                RecoveryKeyEnvelope(
                    user_id=current_user.id,
                    kdf_name=new_recovery.kdf_params.name,
                    m=new_recovery.kdf_params.m,
                    t=new_recovery.kdf_params.t,
                    p=new_recovery.kdf_params.p,
                    salt_b64=new_recovery.salt_b64,
                    ciphertext_b64=envelope.ciphertext_b64,
                    alg=envelope.alg,
                    nonce_b64=envelope.nonce_b64,
                    aad_b64=envelope.aad_b64,
                    version=envelope.version,
                )
            )
    elif existing_recovery:
        await db.delete(existing_recovery)

    await db.commit()
    return StatusOk()


@router.post(
    "/telegram/request-link", response_model=schemas.TelegramLinkRequestResponse
)
async def request_telegram_link(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not settings.TELEGRAM_BOT_TOKEN or not settings.TELEGRAM_BOT_USERNAME:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Telegram bot is not configured",
        )

    existing = await db.execute(
        select(TelegramLinkCode).where(
            TelegramLinkCode.user_id == current_user.id,
            TelegramLinkCode.used == False,
            TelegramLinkCode.expires_at > datetime.now(timezone.utc),
        )
    )
    for code in existing.scalars().all():
        code.used = True

    code = secrets.token_hex(8)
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
    return schemas.TelegramLinkStatusResponse(
        linked=bool(current_user.telegram_chat_id),
        chat_id=current_user.telegram_chat_id,
    )


@router.post("/telegram/unlink", response_model=schemas.TelegramUnlinkResponse)
async def unlink_telegram(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.telegram_chat_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "telegram_not_linked",
                    "message": "No Telegram account is currently linked",
                }
            },
        )

    current_user.telegram_chat_id = None
    await db.commit()
    return schemas.TelegramUnlinkResponse()


@router.get("/login-history", response_model=schemas.LoginHistoryResponse)
async def get_login_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(LoginRecord)
        .where(LoginRecord.user_id == current_user.id)
        .order_by(LoginRecord.created_at.desc())
        .limit(5)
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

    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == current_user.id)
    )
    verifier = result.scalar_one_or_none()

    if not verifier:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Verifier not found"
        )

    try:
        challenge_bytes = base64.b64decode(challenge.challenge_b64)
        signature_bytes = base64.b64decode(request.proof_b64)
        verifier_bytes = base64.b64decode(verifier.verifier_b64)
        signed_message = signature_bytes + challenge_bytes
        nacl.bindings.crypto_sign_open(signed_message, verifier_bytes)
        return schemas.MasterKeyVerifyResponse(valid=True)
    except nacl.exceptions.BadSignatureError:
        return schemas.MasterKeyVerifyResponse(valid=False)
    except Exception:
        return schemas.MasterKeyVerifyResponse(valid=False)


@router.get("/crypto-identity", response_model=schemas.CryptoIdentityResponse)
async def get_crypto_identity(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(CryptoIdentity).where(CryptoIdentity.user_id == current_user.id)
    )
    identity = result.scalar_one_or_none()
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": {
                    "code": "crypto_identity_not_found",
                    "message": "No crypto identity found",
                }
            },
        )

    return schemas.CryptoIdentityResponse(
        identity_version=identity.identity_version,
        signing_public_key_b64=identity.signing_public_key_b64,
        key_agreement_public_key_b64=identity.key_agreement_public_key_b64,
        private_keys_wrapped_by_master=CipherEnvelope(
            ciphertext_b64=identity.pk_ciphertext,
            alg=identity.pk_alg,
            nonce_b64=identity.pk_nonce,
            aad_b64=identity.pk_aad,
            version=identity.pk_version,
        ),
        device_label=identity.device_label,
    )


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

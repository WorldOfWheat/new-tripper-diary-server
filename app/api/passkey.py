"""Passkey (WebAuthn) authentication endpoints.

Works alongside OAuth as a first-class authentication method.
Master key / E2EE functionality is completely untouched.
"""

import uuid
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from jose import jwt

from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
)
from webauthn.helpers.structs import (
    RegistrationCredential,
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    AuthenticationCredential,
    AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse,
)
from webauthn.helpers.exceptions import (
    InvalidRegistrationResponse,
    InvalidAuthenticationResponse,
)

from app.schemas import auth as schemas
from app.schemas.core import CipherEnvelope, UserSummary, StatusOk
from app.db.database import get_db
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.models.user import (
    User,
    PasskeyCredential,
    PasskeyKeyEnvelope,
    RefreshToken,
    LoginRecord,
)
from app.api.deps import get_current_user
from app.api.auth import _get_client_ip, _create_token_pair, _record_failed_login
from app.core.email import send_login_notification

router = APIRouter(prefix="/auth/passkey", tags=["Passkey"])

# We store temporary registration state (challenge) in memory.
# In production, use Redis/DB for this. For now a simple dict works.
# Maps session_id/user_state -> registration options challenge
_pending_registrations: dict[str, dict[str, Any]] = {}
_pending_authentications: dict[str, dict[str, Any]] = {}

import base64

RP_ID = "localhost"
RP_NAME = "Tripper Diary"
RP_ORIGIN = "http://localhost:3000"


def _get_rp_id() -> str:
    """Get the relying party ID from settings or default."""
    return getattr(settings, "PASSKEY_RP_ID", None) or RP_ID


def _get_rp_origin() -> str:
    """Get the relying party origin from settings or default."""
    return getattr(settings, "PASSKEY_RP_ORIGIN", None) or RP_ORIGIN


async def _get_user_by_id(db: AsyncSession, user_id: uuid.UUID) -> User | None:
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


async def _get_credentials_for_user(
    db: AsyncSession, user_id: uuid.UUID
) -> list[PasskeyCredential]:
    result = await db.execute(
        select(PasskeyCredential).where(PasskeyCredential.user_id == user_id)
    )
    return list(result.scalars().all())


async def _get_credential_by_credential_id(
    db: AsyncSession, credential_id: str
) -> PasskeyCredential | None:
    result = await db.execute(
        select(PasskeyCredential).where(
            PasskeyCredential.credential_id == credential_id
        )
    )
    return result.scalar_one_or_none()


async def _get_key_envelope(
    db: AsyncSession, user_id: uuid.UUID, credential_id: str
) -> PasskeyKeyEnvelope | None:
    result = await db.execute(
        select(PasskeyKeyEnvelope).where(
            PasskeyKeyEnvelope.user_id == user_id,
            PasskeyKeyEnvelope.credential_id == credential_id,
        )
    )
    return result.scalar_one_or_none()


def _serialize_envelope(envelope: PasskeyKeyEnvelope) -> CipherEnvelope:
    return CipherEnvelope(
        ciphertext_b64=envelope.ciphertext_b64,
        alg=envelope.alg,
        nonce_b64=envelope.nonce_b64,
        aad_b64=envelope.aad_b64,
        version=envelope.version,
    )


# ─── Check if passkey is available ──────────────────────────────────────


@router.get("/status", response_model=schemas.PasskeyProvidersResponse)
async def passkey_status():
    return schemas.PasskeyProvidersResponse(passkey_enabled=True)


# ─── List & delete credentials ────────────────────────────────────────


@router.get("/credentials", response_model=schemas.PasskeyCredentialListResponse)
async def passkey_list_credentials(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List the current user's registered passkeys."""
    credentials = await _get_credentials_for_user(db, current_user.id)
    credential_ids = [cred.credential_id for cred in credentials]
    envelope_ids: set[str] = set()
    if credential_ids:
        result = await db.execute(
            select(PasskeyKeyEnvelope.credential_id).where(
                PasskeyKeyEnvelope.user_id == current_user.id,
                PasskeyKeyEnvelope.credential_id.in_(credential_ids),
            )
        )
        envelope_ids = set(result.scalars().all())
    items = [
        schemas.PasskeyCredentialItem(
            credential_id=cred.credential_id,
            display_name=cred.display_name,
            created_at=cred.created_at,
            has_key_envelope=cred.credential_id in envelope_ids,
        )
        for cred in credentials
    ]
    return schemas.PasskeyCredentialListResponse(credentials=items)


@router.patch(
    "/credentials/{credential_id}", response_model=schemas.PasskeyCredentialItem
)
async def passkey_rename_credential(
    credential_id: str,
    request: schemas.PasskeyRenameRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Rename a passkey credential for the current user."""
    cred = await _get_credential_by_credential_id(db, credential_id)
    if not cred or cred.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey credential not found.",
        )

    if not request.display_name.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Display name cannot be empty.",
        )

    cred.display_name = request.display_name.strip()
    await db.commit()

    envelope = await _get_key_envelope(db, current_user.id, credential_id)
    return schemas.PasskeyCredentialItem(
        credential_id=cred.credential_id,
        display_name=cred.display_name,
        created_at=cred.created_at,
        has_key_envelope=envelope is not None,
    )


@router.delete(
    "/credentials/{credential_id}", response_model=schemas.PasskeyDeleteResponse
)
async def passkey_delete_credential(
    credential_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Unlink/delete a passkey credential for the current user."""
    cred = await _get_credential_by_credential_id(db, credential_id)
    if not cred or cred.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey credential not found.",
        )

    envelope = await _get_key_envelope(db, current_user.id, credential_id)
    if envelope:
        await db.delete(envelope)
    await db.delete(cred)
    await db.commit()

    return schemas.PasskeyDeleteResponse(status="ok")


# ─── Master Key envelope (WebAuthn PRF unlock) ──────────────────────────


@router.put(
    "/credentials/{credential_id}/envelope", response_model=StatusOk
)
async def passkey_upsert_key_envelope(
    credential_id: str,
    request: schemas.PasskeyKeyEnvelopeUpsertRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Store a Master Key envelope wrapped by this passkey's PRF-derived KEK.

    The server only receives ciphertext. The PRF output and KEK stay in the
    browser, so this endpoint cannot decrypt anything.
    """
    cred = await _get_credential_by_credential_id(db, credential_id)
    if not cred or cred.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey credential not found.",
        )

    if request.alg != "XChaCha20-Poly1305":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported envelope algorithm.",
        )
    if request.version < 2 or not request.aad_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passkey key envelopes must be AAD-bound (version >= 2).",
        )
    if not request.ciphertext_b64 or not request.nonce_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Envelope ciphertext and nonce are required.",
        )

    envelope = await _get_key_envelope(db, current_user.id, credential_id)
    if envelope:
        envelope.ciphertext_b64 = request.ciphertext_b64
        envelope.alg = request.alg
        envelope.nonce_b64 = request.nonce_b64
        envelope.aad_b64 = request.aad_b64
        envelope.version = request.version
    else:
        envelope = PasskeyKeyEnvelope(
            user_id=current_user.id,
            credential_id=credential_id,
            ciphertext_b64=request.ciphertext_b64,
            alg=request.alg,
            nonce_b64=request.nonce_b64,
            aad_b64=request.aad_b64,
            version=request.version,
        )
        db.add(envelope)

    await db.commit()
    return StatusOk()


@router.get(
    "/credentials/{credential_id}/envelope", response_model=CipherEnvelope
)
async def passkey_get_key_envelope(
    credential_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Fetch the wrapped Master Key envelope for one of the user's passkeys."""
    cred = await _get_credential_by_credential_id(db, credential_id)
    if not cred or cred.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey credential not found.",
        )

    envelope = await _get_key_envelope(db, current_user.id, credential_id)
    if not envelope:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey key envelope not found.",
        )
    return _serialize_envelope(envelope)


# ─── Registration (requires authenticated user) ─────────────────────────


@router.post("/register/begin", response_model=schemas.PasskeyRegisterBeginResponse)
async def passkey_register_begin(
    request: schemas.PasskeyRegisterBeginRequest,
    current_user: User = Depends(get_current_user),
):
    """Start passkey registration for the currently logged-in user."""
    rp_id = _get_rp_id()

    registration_options = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_id=str(current_user.id).encode("utf-8"),
        user_name=current_user.display_name,
        user_display_name=request.display_name or current_user.display_name,
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )

    # Store the challenge temporarily (as bytes — webauthn lib needs bytes).
    # Registration is single-flight per user: drop any older pending entries so
    # abandoned attempts cannot leave stale challenges behind.
    user_id_str = str(current_user.id)
    for stale_id in [
        sid
        for sid, s in _pending_registrations.items()
        if s["user_id"] == user_id_str
    ]:
        del _pending_registrations[stale_id]

    state_id = str(uuid.uuid4())
    _pending_registrations[state_id] = {
        "challenge": registration_options.challenge,
        "user_id": user_id_str,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    challenge_b64 = base64.b64encode(registration_options.challenge).decode("utf-8")
    user_id_b64 = base64.b64encode(registration_options.user.id).decode("utf-8")

    options_dict = {
        "rp": {"id": rp_id, "name": RP_NAME},
        "user": {
            "id": user_id_b64,
            "name": registration_options.user.name,
            "displayName": registration_options.user.display_name,
        },
        "challenge": challenge_b64,
        "pubKeyCredParams": [
            {"alg": p.alg, "type": p.type}
            for p in registration_options.pub_key_cred_params
        ],
        "timeout": registration_options.timeout or 60000,
        "attestation": registration_options.attestation,
        "authenticatorSelection": {
            "userVerification": "preferred",
        },
        # Advertise support for the WebAuthn PRF extension so clients can
        # derive a KEK for wrapping the Master Key (optional per credential).
        "extensions": {"prf": {}},
    }

    return schemas.PasskeyRegisterBeginResponse(
        challenge_id=state_id,
        creation_options=options_dict,
    )


@router.post(
    "/register/complete", response_model=schemas.PasskeyRegisterCompleteResponse
)
async def passkey_register_complete(
    raw_request: Request,
    request: schemas.PasskeyRegisterCompleteRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Complete passkey registration."""
    rp_id = _get_rp_id()
    rp_origin = _get_rp_origin()

    user_id_str = str(current_user.id)
    state = None
    state_id = None

    if request.challenge_id:
        candidate = _pending_registrations.get(request.challenge_id)
        if candidate and candidate["user_id"] == user_id_str:
            state = candidate
            state_id = request.challenge_id
    else:
        # Backwards-compatible path for clients that do not send challenge_id:
        # match the one-time challenge embedded in clientDataJSON instead of
        # blindly taking the first pending state for the user.
        client_data_raw = request.credential.get("response", {}).get(
            "clientDataJSON"
        )
        if client_data_raw:
            try:
                client_data = json.loads(base64.b64decode(client_data_raw))
                challenge_b64url = client_data.get("challenge", "")
                padding = 4 - len(challenge_b64url) % 4
                if padding != 4:
                    challenge_b64url += "=" * padding
                decoded_challenge = base64.urlsafe_b64decode(challenge_b64url)
            except Exception:
                decoded_challenge = None

            if decoded_challenge:
                for sid, s in _pending_registrations.items():
                    if (
                        s["user_id"] == user_id_str
                        and s["challenge"] == decoded_challenge
                    ):
                        state = s
                        state_id = sid
                        break

    if not state or state_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pending registration. Call /register/begin first.",
        )

    # Consume the pending challenge before verifying so failed attempts cannot
    # poison the next registration attempt.
    del _pending_registrations[state_id]

    try:
        credential = RegistrationCredential(
            id=request.credential["id"],
            raw_id=base64.b64decode(request.credential["rawId"]),
            response=AuthenticatorAttestationResponse(
                client_data_json=base64.b64decode(
                    request.credential["response"]["clientDataJSON"]
                ),
                attestation_object=base64.b64decode(
                    request.credential["response"]["attestationObject"]
                ),
                transports=request.credential.get("transports", []),
            ),
            type=request.credential.get("type", "public-key"),
        )

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=state["challenge"],
            expected_rp_id=rp_id,
            expected_origin=rp_origin,
        )
    except (InvalidRegistrationResponse, Exception) as e:
        import logging

        logging.getLogger(__name__).error("Passkey registration failed: %s", e)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passkey registration failed. Please try again.",
        )

    credential_b64 = request.credential["id"]

    existing = await _get_credential_by_credential_id(db, credential_b64)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This passkey is already registered.",
        )

    public_key_b64 = (
        base64.b64encode(verification.credential_public_key).decode("utf-8")
        if verification.credential_public_key
        else ""
    )

    passkey_cred = PasskeyCredential(
        user_id=current_user.id,
        credential_id=credential_b64,
        public_key_b64=public_key_b64,
        sign_count=verification.sign_count or 0,
        display_name=request.credential.get("displayName", "Passkey"),
    )
    db.add(passkey_cred)
    await db.commit()

    return schemas.PasskeyRegisterCompleteResponse(status="ok")


# ─── Authentication (login) ────────────────────────────────────────────


@router.post("/login/begin", response_model=schemas.PasskeyLoginBeginResponse)
async def passkey_login_begin(
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Start passkey authentication. Returns challenge options for the browser."""
    rp_id = _get_rp_id()

    authentication_options = generate_authentication_options(
        rp_id=rp_id,
        user_verification=UserVerificationRequirement.PREFERRED,
    )

    # Store the challenge as raw bytes (the webauthn library expects raw bytes for verification)
    challenge_b64 = base64.b64encode(authentication_options.challenge).decode("utf-8")

    challenge_id = str(uuid.uuid4())
    _pending_authentications[challenge_id] = {
        "challenge": authentication_options.challenge,  # Store raw bytes, not base64
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    options_dict = {
        "challenge": challenge_b64,
        "timeout": authentication_options.timeout or 60000,
        "rpId": rp_id,
        "userVerification": "preferred",
    }

    return schemas.PasskeyLoginBeginResponse(
        challenge_id=challenge_id,
        request_options=options_dict,
    )


@router.post("/login/complete", response_model=schemas.PasskeyLoginCompleteResponse)
async def passkey_login_complete(
    raw_request: Request,
    request: schemas.PasskeyLoginCompleteRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Complete passkey authentication. Returns JWT tokens."""
    rp_id = _get_rp_id()
    rp_origin = _get_rp_origin()
    ip = _get_client_ip(raw_request)

    credential_id = request.credential["id"]

    passkey_cred = await _get_credential_by_credential_id(db, credential_id)
    if not passkey_cred:
        await _record_failed_login(db, ip, "passkey")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey not found. Please register first.",
        )

    user = await _get_user_by_id(db, passkey_cred.user_id)
    if not user:
        await _record_failed_login(db, ip, "passkey")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found.",
        )

    # Decode clientDataJSON to extract the challenge (base64url-encoded per WebAuthn spec)
    client_data_json = request.credential["response"]["clientDataJSON"]
    client_data_bytes = base64.b64decode(client_data_json)
    client_data = json.loads(client_data_bytes)
    client_challenge_b64url = client_data.get("challenge", "")

    # Find the matching pending challenge by comparing raw bytes
    matched_challenge_id = None
    challenge_bytes = None
    for cid, auth_state in list(_pending_authentications.items()):
        stored_challenge = auth_state["challenge"]
        # clientDataJSON.challenge is base64url-encoded (RFC 4648 §5, no padding)
        # Add padding then use urlsafe_b64decode to handle URL-safe characters
        padding = 4 - len(client_challenge_b64url) % 4
        if padding != 4:
            client_challenge_b64url += "=" * padding
        decoded_client_challenge = base64.urlsafe_b64decode(client_challenge_b64url)
        if stored_challenge == decoded_client_challenge:
            matched_challenge_id = cid
            challenge_bytes = stored_challenge
            break

    if not challenge_bytes:
        await _record_failed_login(db, ip, "passkey")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey authentication failed. No matching challenge found.",
        )

    # Decode stored public key
    stored_pub_key = (
        base64.b64decode(passkey_cred.public_key_b64)
        if passkey_cred.public_key_b64
        else None
    )
    if not stored_pub_key:
        await _record_failed_login(db, ip, "passkey")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey credential has no public key.",
        )

    try:
        authentication_credential = AuthenticationCredential(
            id=request.credential["id"],
            raw_id=base64.b64decode(request.credential["rawId"]),
            response=AuthenticatorAssertionResponse(
                client_data_json=base64.b64decode(
                    request.credential["response"]["clientDataJSON"]
                ),
                authenticator_data=base64.b64decode(
                    request.credential["response"]["authenticatorData"]
                ),
                signature=base64.b64decode(request.credential["response"]["signature"]),
            ),
            type=request.credential.get("type", "public-key"),
        )

        verification = verify_authentication_response(
            credential=authentication_credential,
            expected_challenge=challenge_bytes,
            expected_rp_id=rp_id,
            expected_origin=rp_origin,
            credential_public_key=stored_pub_key,
            credential_current_sign_count=passkey_cred.sign_count,
            require_user_verification=False,
        )

        passkey_cred.sign_count = verification.new_sign_count
        await db.commit()

    except (InvalidAuthenticationResponse, Exception) as e:
        import logging

        logging.getLogger(__name__).error("Passkey authentication failed: %s", e)
        await _record_failed_login(db, ip, "passkey", user=user)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey authentication failed. Please try again.",
        )

    if matched_challenge_id:
        del _pending_authentications[matched_challenge_id]

    # Check if user has master key set up (onboarding)
    from app.models.user import MasterKeyVerifier

    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == user.id)
    )
    verifier = result.scalar_one_or_none()
    onboarding_required = verifier is None

    key_envelope_row = await _get_key_envelope(db, user.id, credential_id)
    key_envelope = (
        _serialize_envelope(key_envelope_row) if key_envelope_row else None
    )

    access_token, refresh_token_str, expires_in = await _create_token_pair(user, db)

    from app.core.cookies import set_access_token_cookie, set_refresh_token_cookie

    # Record successful login
    login_record = LoginRecord(
        user_id=user.id,
        ip_address=ip,
        auth_method="passkey",
        success=True,
    )
    db.add(login_record)
    await db.commit()

    # Fire-and-forget login notification
    if user.email or user.telegram_chat_id:
        await send_login_notification(
            email_to=user.email or "",
            display_name=user.display_name,
            ip_address=ip,
            auth_method="passkey",
            timestamp=login_record.created_at,
            telegram_chat_id=user.telegram_chat_id,
            locale=user.locale or "en",
        )

    set_access_token_cookie(response, access_token)
    set_refresh_token_cookie(response, refresh_token_str)

    return schemas.PasskeyLoginCompleteResponse(
        access_token=access_token,
        refresh_token=refresh_token_str,
        expires_in=expires_in,
        user=UserSummary(
            id=user.id,
            display_name=user.display_name,
            email=user.email,
            avatar_url=user.avatar_url,
        ),
        onboarding_required=onboarding_required,
        key_envelope=key_envelope,
    )

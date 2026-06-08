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
)
from webauthn.helpers.exceptions import (
    InvalidRegistrationResponse,
    InvalidAuthenticationResponse,
)

from app.schemas import auth as schemas
from app.schemas.core import UserSummary, StatusOk
from app.db.database import get_db
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.models.user import User, PasskeyCredential, RefreshToken
from app.api.deps import get_current_user
from app.api.auth import _get_client_ip, _create_token_pair

router = APIRouter(prefix="/auth/passkey", tags=["Passkey"])

# We store temporary registration state (challenge) in memory.
# In production, use Redis/DB for this. For now a simple dict works.
# Maps session_id/user_state -> registration options challenge
_pending_registrations: dict[str, dict[str, Any]] = {}
_pending_authentications: dict[str, dict[str, Any]] = {}

RP_ID = "localhost"  # In production, set to the actual domain
RP_NAME = "Tripper Diary"
RP_ORIGIN = "http://localhost:3000"  # In production, use actual frontend URL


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


# ─── Check if passkey is available ──────────────────────────────────────


@router.get("/status", response_model=schemas.PasskeyProvidersResponse)
async def passkey_status():
    return schemas.PasskeyProvidersResponse(passkey_enabled=True)


# ─── Registration (requires authenticated user) ─────────────────────────


@router.post("/register/begin", response_model=schemas.PasskeyRegisterBeginResponse)
async def passkey_register_begin(
    request: schemas.PasskeyRegisterBeginRequest,
    current_user: User = Depends(get_current_user),
):
    """Start passkey registration for the currently logged-in user."""
    rp_id = _get_rp_id()
    rp_origin = _get_rp_origin()

    # Generate a unique challenge
    challenge = str(uuid.uuid4())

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

    # Store the challenge temporarily
    state_id = str(uuid.uuid4())
    _pending_registrations[state_id] = {
        "challenge": registration_options.challenge,
        "user_id": str(current_user.id),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    # Serialize registration options to a dict the frontend can use
    options_dict = {
        "rp": {"id": rp_id, "name": RP_NAME},
        "user": {
            "id": registration_options.user.id,
            "name": registration_options.user.name,
            "displayName": registration_options.user.display_name,
        },
        "challenge": registration_options.challenge,
        "pubKeyCredParams": [
            {"alg": p.alg, "type": p.type}
            for p in registration_options.pub_key_cred_params
        ],
        "timeout": registration_options.timeout or 60000,
        "attestation": registration_options.attestation,
        "authenticatorSelection": {
            "userVerification": "preferred",
        },
    }

    return schemas.PasskeyRegisterBeginResponse(creation_options=options_dict)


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

    # Find the pending registration state (we need the challenge)
    # We'll find it by matching user_id
    state = None
    state_id = None
    for sid, s in _pending_registrations.items():
        if s["user_id"] == str(current_user.id):
            state = s
            state_id = sid
            break

    if not state:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pending registration. Call /register/begin first.",
        )

    try:
        credential = RegistrationCredential(
            id=request.credential["id"],
            raw_id=request.credential["rawId"],
            response={
                "clientDataJSON": request.credential["response"]["clientDataJSON"],
                "attestationObject": request.credential["response"][
                    "attestationObject"
                ],
            },
            type=request.credential.get("type", "public-key"),
            client_extension_results=request.credential.get(
                "clientExtensionResults", {}
            ),
            transports=request.credential.get("transports", []),
        )

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=state["challenge"],
            expected_rp_id=rp_id,
            expected_origin=rp_origin,
        )
    except (InvalidRegistrationResponse, Exception) as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Passkey registration verification failed: {e}",
        )

    # Save the credential
    # The credential_id from WebAuthn is the base64url-encoded rawId
    credential_b64 = request.credential["id"]  # This is the base64url id

    # Check if this credential already exists
    existing = await _get_credential_by_credential_id(db, credential_b64)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This passkey is already registered.",
        )

    # Extract the public key in base64 format
    import base64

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

    # Clean up pending state
    del _pending_registrations[state_id]

    return schemas.PasskeyRegisterCompleteResponse(status="ok")


# ─── Authentication (login) ────────────────────────────────────────────


@router.post("/login/begin", response_model=schemas.PasskeyLoginBeginResponse)
async def passkey_login_begin(
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Start passkey authentication. Returns challenge options for the browser."""
    rp_id = _get_rp_id()
    rp_origin = _get_rp_origin()

    challenge = str(uuid.uuid4())

    authentication_options = generate_authentication_options(
        rp_id=rp_id,
        user_verification=UserVerificationRequirement.PREFERRED,
    )

    # Store the challenge
    challenge_id = str(uuid.uuid4())
    _pending_authentications[challenge_id] = {
        "challenge": authentication_options.challenge,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    options_dict = {
        "challenge": authentication_options.challenge,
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

    # Find the stored challenge (we need it from the pending auth state)
    # The challenge_id is embedded in the credential's clientDataJSON challenge
    # We'll match by looking at pending authentications
    # Since the challenge is embedded in the credential response, we try to find it

    credential_id = request.credential["id"]

    # Look up the credential in our database
    passkey_cred = await _get_credential_by_credential_id(db, credential_id)
    if not passkey_cred:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey not found. Please register first.",
        )

    # Get the user
    user = await _get_user_by_id(db, passkey_cred.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found.",
        )

    # We need to find which pending challenge matches this authentication
    # Since we stored multiple challenges, try each one
    import base64

    verified = False
    matched_challenge_id = None

    for cid, auth_state in list(_pending_authentications.items()):
        try:
            # Decode clientDataJSON to extract the challenge
            client_data_json = request.credential["response"]["clientDataJSON"]
            client_data_bytes = base64.b64decode(client_data_json)
            client_data = json.loads(client_data_bytes)
            client_challenge = client_data.get("challenge", "")

            # Check if this client challenge matches our stored challenge
            if client_challenge != auth_state["challenge"]:
                continue

            authentication_credential = AuthenticationCredential(
                id=request.credential["id"],
                raw_id=request.credential["rawId"],
                response={
                    "clientDataJSON": request.credential["response"]["clientDataJSON"],
                    "authenticatorData": request.credential["response"][
                        "authenticatorData"
                    ],
                    "signature": request.credential["response"]["signature"],
                },
                type=request.credential.get("type", "public-key"),
                client_extension_results=request.credential.get(
                    "clientExtensionResults", {}
                ),
            )

            # Decode the stored public key from base64
            stored_pub_key = (
                base64.b64decode(passkey_cred.public_key_b64)
                if passkey_cred.public_key_b64
                else None
            )

            if not stored_pub_key:
                continue

            verification = verify_authentication_response(
                credential=authentication_credential,
                expected_challenge=auth_state["challenge"],
                expected_rp_id=rp_id,
                expected_origin=rp_origin,
                credential_public_key=stored_pub_key,
                credential_current_sign_count=passkey_cred.sign_count,
                require_user_verification=False,
            )

            # Update sign count
            passkey_cred.sign_count = verification.new_sign_count
            await db.commit()

            verified = True
            matched_challenge_id = cid
            break

        except (InvalidAuthenticationResponse, Exception):
            continue

    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey authentication failed.",
        )

    # Clean up pending state
    if matched_challenge_id:
        del _pending_authentications[matched_challenge_id]

    # Check if user has master key set up (onboarding)
    from app.models.user import MasterKeyVerifier

    result = await db.execute(
        select(MasterKeyVerifier).where(MasterKeyVerifier.user_id == user.id)
    )
    verifier = result.scalar_one_or_none()
    onboarding_required = verifier is None

    # Create tokens
    access_token, refresh_token_str, expires_in = await _create_token_pair(user, db)

    from app.core.cookies import set_access_token_cookie, set_refresh_token_cookie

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
    )

import asyncio
import logging
import secrets
import time
from typing import Any
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from jose import jwt, JWTError
from requests_oauthlib import OAuth2Session

from app.schemas import auth as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.models.user import User, OAuthAccount, RefreshToken, LoginRecord
from app.api.deps import get_current_user
from app.core.email import send_login_notification
from app.core.cookies import (
    set_access_token_cookie,
    set_refresh_token_cookie,
    clear_auth_cookies,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Auth"])

# ── OAuth state CSRF protection ─────────────────────────────────────────

# In-memory store for OAuth state tokens: {state_token: expiry_timestamp}
_oauth_states: dict[str, float] = {}
_OAUTH_STATE_TTL = 10 * 60  # 10 minutes


async def _record_failed_login(
    db: AsyncSession,
    ip: str,
    auth_method: str,
    user: User | None = None,
) -> None:
    """Record a failed login attempt (fire-and-forget style, logs on error).

    If a user is provided, also sends a failure notification via email and Telegram.
    """
    try:
        record = LoginRecord(
            user_id=user.id if user else None,
            ip_address=ip,
            auth_method=auth_method,
            success=False,
        )
        db.add(record)
        await db.commit()
        await db.refresh(record)
    except Exception:
        await db.rollback()
        return

    # Fire-and-forget notification if we know the user
    if user and (user.email or user.telegram_chat_id):
        from app.core.email import send_failed_login_notification

        await send_failed_login_notification(
            email_to=user.email or "",
            display_name=user.display_name,
            ip_address=ip,
            auth_method=auth_method,
            timestamp=record.created_at,
            telegram_chat_id=user.telegram_chat_id,
            locale=user.locale or "en",
        )


def _generate_oauth_state(provider: str) -> str:
    """Generate a random state token that encodes the provider, store it in memory."""
    state = f"{provider}:{secrets.token_urlsafe(32)}"
    _oauth_states[state] = time.time() + _OAUTH_STATE_TTL
    return state


def _validate_oauth_state(state: str) -> bool:
    """Validate and consume a state token. Returns True if valid."""
    expiry = _oauth_states.pop(state, None)
    if expiry is None:
        return False
    if time.time() > expiry:
        return False
    return True


def _cleanup_expired_states():
    """Remove expired state tokens from memory."""
    now = time.time()
    expired = [k for k, v in _oauth_states.items() if now > v]
    for k in expired:
        _oauth_states.pop(k, None)


# OAuth2 provider configurations
GOOGLE_AUTHORIZATION_BASE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
GOOGLE_SCOPE = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
]

GITHUB_AUTHORIZATION_BASE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"
GITHUB_USER_EMAILS_URL = "https://api.github.com/user/emails"
GITHUB_SCOPE = ["user:email"]

# Third-party OAuth uses OpenID Connect discovery
OIDC_SCOPE = ["openid", "profile", "email"]

# Provider id used before the generic OIDC rename. Kept for reading existing rows.
LEGACY_OIDC_PROVIDER = "keycloak"


async def _discover_oidc_config() -> dict[str, Any] | None:
    """Fetch the OpenID Connect discovery document from the configured issuer."""
    if not settings.OIDC_ISSUER_URL:
        return None
    discovery_url = (
        f"{settings.OIDC_ISSUER_URL.rstrip('/')}/.well-known/openid-configuration"
    )
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(discovery_url, timeout=10)
            resp.raise_for_status()
            return resp.json()
    except Exception as e:
        logger.warning("Failed to fetch OIDC discovery: %s", e)
        return None


def _build_oidc_auth_url(redirect_uri: str, oidc_config: dict) -> str:
    """Build the third-party OAuth authorization URL using OIDC discovery."""
    session = OAuth2Session(
        client_id=settings.OIDC_CLIENT_ID,
        redirect_uri=redirect_uri,
        scope=OIDC_SCOPE,
    )
    auth_endpoint = oidc_config["authorization_endpoint"]
    state = _generate_oauth_state("oidc")
    auth_url, _state = session.authorization_url(
        auth_endpoint,
        state=state,
    )
    return auth_url


async def _exchange_oidc_token(
    code: str, redirect_uri: str, oidc_config: dict
) -> dict[str, Any]:
    """Exchange authorization code for tokens + fetch userinfo from the OIDC provider."""
    session = OAuth2Session(
        client_id=settings.OIDC_CLIENT_ID,
        redirect_uri=redirect_uri,
    )
    token_endpoint = oidc_config["token_endpoint"]
    session.fetch_token(
        token_endpoint,
        client_secret=settings.OIDC_CLIENT_SECRET,
        code=code,
    )
    # Fetch userinfo from the OIDC userinfo endpoint
    userinfo_endpoint = oidc_config["userinfo_endpoint"]
    resp = session.get(userinfo_endpoint)
    resp.raise_for_status()
    userinfo = resp.json()
    return {
        "sub": userinfo["sub"],
        "email": userinfo.get("email"),
        "display_name": userinfo.get("name") or userinfo.get("preferred_username", ""),
        "avatar_url": userinfo.get("picture"),
    }


def _build_google_auth_url(redirect_uri: str) -> str:
    """Build the Google OAuth2 authorization URL."""
    session = OAuth2Session(
        client_id=settings.GOOGLE_CLIENT_ID,
        redirect_uri=redirect_uri,
        scope=GOOGLE_SCOPE,
    )
    state = _generate_oauth_state("google")
    auth_url, _state = session.authorization_url(
        GOOGLE_AUTHORIZATION_BASE_URL,
        access_type="offline",
        prompt="consent",
        state=state,
    )
    return auth_url


def _build_github_auth_url(redirect_uri: str) -> str:
    """Build the GitHub OAuth2 authorization URL."""
    session = OAuth2Session(
        client_id=settings.GITHUB_CLIENT_ID,
        redirect_uri=redirect_uri,
        scope=GITHUB_SCOPE,
    )
    state = _generate_oauth_state("github")
    auth_url, _state = session.authorization_url(
        GITHUB_AUTHORIZATION_BASE_URL,
        state=state,
    )
    return auth_url


def _exchange_google_token(code: str, redirect_uri: str) -> dict[str, Any]:
    """Exchange authorization code for tokens + fetch userinfo from Google."""
    session = OAuth2Session(
        client_id=settings.GOOGLE_CLIENT_ID,
        redirect_uri=redirect_uri,
    )
    session.fetch_token(
        GOOGLE_TOKEN_URL,
        client_secret=settings.GOOGLE_CLIENT_SECRET,
        code=code,
    )
    resp = session.get(GOOGLE_USERINFO_URL)
    resp.raise_for_status()
    userinfo = resp.json()
    return {
        "sub": userinfo["sub"],
        "email": userinfo.get("email"),
        "display_name": userinfo.get("name", userinfo.get("email", "")),
        "avatar_url": userinfo.get("picture"),
    }


def _exchange_github_token(code: str, redirect_uri: str) -> dict[str, Any]:
    """Exchange authorization code for tokens + fetch userinfo from GitHub."""
    session = OAuth2Session(
        client_id=settings.GITHUB_CLIENT_ID,
        redirect_uri=redirect_uri,
    )
    session.fetch_token(
        GITHUB_TOKEN_URL,
        client_secret=settings.GITHUB_CLIENT_SECRET,
        code=code,
    )
    resp = session.get(GITHUB_USER_URL)
    resp.raise_for_status()
    github_user = resp.json()

    emails_resp = session.get(GITHUB_USER_EMAILS_URL)
    emails_resp.raise_for_status()
    emails = emails_resp.json()
    primary_email = next(
        (e["email"] for e in emails if e.get("primary")),
        emails[0]["email"] if emails else None,
    )

    return {
        "sub": str(github_user["id"]),
        "email": github_user.get("email") or primary_email,
        "display_name": github_user.get("name") or github_user.get("login", ""),
        "avatar_url": github_user.get("avatar_url"),
    }


async def _run_in_executor(func, *args):
    """Run a synchronous function in a thread pool executor."""
    return await asyncio.get_event_loop().run_in_executor(None, func, *args)


@router.get("/oauth/providers", response_model=schemas.OAuthProvidersResponse)
async def get_oauth_providers():
    providers = []
    if settings.GOOGLE_CLIENT_ID and settings.GOOGLE_REDIRECT_URI:
        auth_url = await _run_in_executor(
            _build_google_auth_url, settings.GOOGLE_REDIRECT_URI
        )
        providers.append(schemas.OAuthProvider(provider="google", auth_url=auth_url))
    if settings.GITHUB_CLIENT_ID and settings.GITHUB_REDIRECT_URI:
        auth_url = await _run_in_executor(
            _build_github_auth_url, settings.GITHUB_REDIRECT_URI
        )
        providers.append(schemas.OAuthProvider(provider="github", auth_url=auth_url))
    if (
        settings.OIDC_CLIENT_ID
        and settings.OIDC_REDIRECT_URI
        and settings.OIDC_ISSUER_URL
    ):
        oidc_config = await _discover_oidc_config()
        if oidc_config:
            auth_url = _build_oidc_auth_url(settings.OIDC_REDIRECT_URI, oidc_config)
            providers.append(schemas.OAuthProvider(provider="oidc", auth_url=auth_url))
    return schemas.OAuthProvidersResponse(
        providers=providers,
        registration_enabled=settings.REGISTRATION_ENABLED,
    )


async def _create_token_pair(user: User, db: AsyncSession) -> tuple[str, str, int]:
    """Create an access token + refresh token pair."""
    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )
    refresh_token_str, jti = create_refresh_token(subject=str(user.id))

    payload = jwt.decode(
        refresh_token_str,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    rt = RefreshToken(
        jti=jti,
        user_id=user.id,
        expires_at=expires_at,
    )
    db.add(rt)
    await db.commit()

    return access_token, refresh_token_str, settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


def _get_client_ip(request: Request) -> str:
    """Extract client IP from request.

    Forwarding headers are only trusted when TRUST_PROXY_HEADERS is enabled.
    Otherwise any client can spoof X-Forwarded-For and bypass rate limits.
    """
    if settings.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
    client = request.client
    if client:
        return client.host
    return "unknown"


@router.post("/oauth/callback", response_model=schemas.OAuthCallbackResponse)
async def oauth_callback(
    raw_request: Request,
    request: schemas.OAuthCallbackRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    ip = _get_client_ip(raw_request)
    auth_method = f"oauth:{request.provider}"

    # Validate OAuth state token (CSRF protection)
    _cleanup_expired_states()
    if not _validate_oauth_state(request.state):
        logger.warning(
            "OAuth callback with invalid/missing state (provider=%s, ip=%s)",
            request.provider,
            ip,
        )
        await _record_failed_login(db, ip, auth_method)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": {
                    "code": "invalid_oauth_state",
                    "message": "Invalid or expired OAuth state token. This may be a CSRF attack.",
                }
            },
        )

    if request.provider == "google":
        if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Google OAuth is not configured",
            )
        try:
            userinfo = await _run_in_executor(
                _exchange_google_token, request.code, request.redirect_uri
            )
        except Exception as e:
            logger.error("Google token exchange failed: %s", e)
            await _record_failed_login(db, ip, auth_method)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="OAuth provider returned an error. Please try again later.",
            )
    elif request.provider == "oidc":
        if (
            not settings.OIDC_CLIENT_ID
            or not settings.OIDC_CLIENT_SECRET
            or not settings.OIDC_ISSUER_URL
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Third-party OAuth is not configured",
            )
        oidc_config = await _discover_oidc_config()
        if not oidc_config:
            await _record_failed_login(db, ip, auth_method)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to fetch OIDC configuration",
            )
        try:
            userinfo = await _exchange_oidc_token(
                request.code, request.redirect_uri, oidc_config
            )
        except Exception as e:
            logger.error("OIDC token exchange failed: %s", e)
            await _record_failed_login(db, ip, auth_method)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="OAuth provider returned an error. Please try again later.",
            )
    elif request.provider == "github":
        if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="GitHub OAuth is not configured",
            )
        try:
            userinfo = await _run_in_executor(
                _exchange_github_token, request.code, request.redirect_uri
            )
        except Exception as e:
            logger.error("GitHub token exchange failed: %s", e)
            await _record_failed_login(db, ip, auth_method)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="OAuth provider returned an error. Please try again later.",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported OAuth provider.",
        )

    # Check if oauth account exists. Generic OIDC also reads the legacy provider
    # id so accounts created before the rename keep resolving to the same user.
    provider_values = [request.provider]
    if request.provider == "oidc":
        provider_values.append(LEGACY_OIDC_PROVIDER)
    result = await db.execute(
        select(OAuthAccount).where(
            OAuthAccount.provider.in_(provider_values),
            OAuthAccount.sub == userinfo["sub"],
        )
    )
    oauth_acc = result.scalar_one_or_none()

    onboarding_required = False
    if not oauth_acc:
        if not settings.REGISTRATION_ENABLED:
            await _record_failed_login(db, ip, auth_method)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": {
                        "code": "registration_disabled",
                        "message": "New user registration is currently disabled",
                    }
                },
            )
        # Create user
        user = User(
            display_name=userinfo["display_name"],
            email=userinfo.get("email"),
            avatar_url=userinfo.get("avatar_url"),
        )
        db.add(user)
        await db.flush()

        oauth_acc = OAuthAccount(
            provider=request.provider, sub=userinfo["sub"], user_id=user.id
        )
        db.add(oauth_acc)
        await db.commit()
        await db.refresh(user)
        onboarding_required = True
    else:
        # Normalize the legacy provider id on first login after the rename.
        if oauth_acc.provider != request.provider:
            oauth_acc.provider = request.provider
        # Get user
        result = await db.execute(select(User).where(User.id == oauth_acc.user_id))
        user = result.scalar_one()

    access_token, refresh_token_str, expires_in = await _create_token_pair(user, db)

    # Record successful login
    login_record = LoginRecord(
        user_id=user.id,
        ip_address=ip,
        auth_method=auth_method,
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
            auth_method=auth_method,
            timestamp=login_record.created_at,
            telegram_chat_id=user.telegram_chat_id,
            locale=user.locale or "en",
        )

    set_access_token_cookie(response, access_token)
    set_refresh_token_cookie(response, refresh_token_str)

    return schemas.OAuthCallbackResponse(
        access_token=access_token,
        refresh_token=refresh_token_str,
        expires_in=expires_in,
        user=user,
        onboarding_required=onboarding_required,
    )


@router.post("/refresh", response_model=schemas.RefreshTokenResponse)
async def refresh_token(
    request: schemas.RefreshTokenRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    try:
        payload = jwt.decode(
            request.refresh_token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "invalid_token",
                    "message": "Invalid or expired refresh token",
                }
            },
        )

    if payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {"code": "invalid_token", "message": "Invalid token type"}
            },
        )

    jti = payload.get("jti")
    sub = payload.get("sub")
    if not jti or not sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {"code": "invalid_token", "message": "Invalid token payload"}
            },
        )

    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.jti == jti,
            RefreshToken.revoked_at.is_(None),
        )
    )
    rt = result.scalar_one_or_none()

    if not rt:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "token_revoked",
                    "message": "Refresh token has been revoked",
                }
            },
        )

    rt.revoked_at = datetime.now(timezone.utc)

    result = await db.execute(select(User).where(User.id == rt.user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": {"code": "invalid_token", "message": "User not found"}},
        )

    access_token, refresh_token_str, expires_in = await _create_token_pair(user, db)
    set_access_token_cookie(response, access_token)
    set_refresh_token_cookie(response, refresh_token_str)

    return schemas.RefreshTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token_str,
        expires_in=expires_in,
    )


@router.post("/logout", response_model=StatusOk)
async def logout(
    request: schemas.LogoutRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke the provided refresh token to invalidate the session."""
    if request.refresh_token:
        try:
            payload = jwt.decode(
                request.refresh_token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            jti = payload.get("jti")
            if jti:
                result = await db.execute(
                    select(RefreshToken).where(
                        RefreshToken.jti == jti,
                        RefreshToken.user_id == current_user.id,
                        RefreshToken.revoked_at.is_(None),
                    )
                )
                rt = result.scalar_one_or_none()
                if rt:
                    rt.revoked_at = datetime.now(timezone.utc)
                    await db.commit()
        except JWTError:
            pass

    clear_auth_cookies(response)
    return StatusOk()

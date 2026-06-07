import asyncio
from typing import Any
from datetime import datetime, timezone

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
from app.models.user import User, OAuthAccount, RefreshToken
from app.api.deps import get_current_user
from app.core.audit_logger import log_auth_failure
from app.core.cookies import (
    set_access_token_cookie,
    set_refresh_token_cookie,
    clear_auth_cookies,
)

router = APIRouter(prefix="/auth", tags=["Auth"])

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


def _build_google_auth_url(redirect_uri: str) -> str:
    """Build the Google OAuth2 authorization URL. Runs synchronously (no network)."""
    session = OAuth2Session(
        client_id=settings.GOOGLE_CLIENT_ID,
        redirect_uri=redirect_uri,
        scope=GOOGLE_SCOPE,
    )
    auth_url, _state = session.authorization_url(
        GOOGLE_AUTHORIZATION_BASE_URL,
        access_type="offline",
        prompt="consent",
        state="google",
    )
    return auth_url


def _build_github_auth_url(redirect_uri: str) -> str:
    """Build the GitHub OAuth2 authorization URL. Runs synchronously (no network)."""
    session = OAuth2Session(
        client_id=settings.GITHUB_CLIENT_ID,
        redirect_uri=redirect_uri,
        scope=GITHUB_SCOPE,
    )
    auth_url, _state = session.authorization_url(
        GITHUB_AUTHORIZATION_BASE_URL,
        state="github",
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
    # Fetch user info with the access token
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
    # Fetch GitHub user profile
    resp = session.get(GITHUB_USER_URL)
    resp.raise_for_status()
    github_user = resp.json()

    # Fetch emails (GitHub may not return email in /user)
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
    """Run a synchronous function in a thread pool executor to avoid blocking."""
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
    return schemas.OAuthProvidersResponse(providers=providers)


async def _create_token_pair(user: User, db: AsyncSession) -> tuple[str, str, int]:
    """Create an access token + refresh token pair and persist the refresh token jti."""
    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )
    refresh_token_str, jti = create_refresh_token(subject=str(user.id))

    # Decode to get expiry for storage
    payload = jwt.decode(
        refresh_token_str,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    # Store refresh token in database for revocation checks
    rt = RefreshToken(
        jti=jti,
        user_id=user.id,
        expires_at=expires_at,
    )
    db.add(rt)
    await db.commit()

    return access_token, refresh_token_str, settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60


def _get_client_ip(request: Request) -> str:
    """Extract client IP from request, respecting proxies."""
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
            log_auth_failure(
                ip=ip,
                reason="google_token_exchange_failed",
                provider="google",
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to exchange Google token: {e}",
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
            log_auth_failure(
                ip=ip,
                reason="github_token_exchange_failed",
                provider="github",
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to exchange GitHub token: {e}",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported provider: {request.provider}",
        )

    # Check if oauth account exists
    result = await db.execute(
        select(OAuthAccount).where(
            OAuthAccount.provider == request.provider,
            OAuthAccount.sub == userinfo["sub"],
        )
    )
    oauth_acc = result.scalar_one_or_none()

    onboarding_required = False
    if not oauth_acc:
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
        # Get user
        result = await db.execute(select(User).where(User.id == oauth_acc.user_id))
        user = result.scalar_one()

    access_token, refresh_token_str, expires_in = await _create_token_pair(user, db)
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

    # Verify it's a refresh token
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

    # Check that the refresh token exists in DB and is not revoked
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

    # Revoke the old refresh token (token rotation)
    rt.revoked_at = datetime.now(timezone.utc)

    # Fetch user to validate token_version
    result = await db.execute(select(User).where(User.id == rt.user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": {"code": "invalid_token", "message": "User not found"}},
        )

    # Issue new token pair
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
            pass  # Silently ignore invalid tokens on logout

    clear_auth_cookies(response)
    return StatusOk()

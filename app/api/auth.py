import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from requests_oauthlib import OAuth2Session

from app.schemas import auth as schemas
from app.schemas.core import StatusOk
from app.db.database import get_db
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from app.models.user import User, OAuthAccount
from app.api.deps import get_current_user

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
    token = session.fetch_token(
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
    token = session.fetch_token(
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


@router.post("/oauth/callback", response_model=schemas.OAuthCallbackResponse)
async def oauth_callback(
    request: schemas.OAuthCallbackRequest, db: AsyncSession = Depends(get_db)
):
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

    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )
    refresh_token = create_refresh_token(subject=str(user.id))

    return schemas.OAuthCallbackResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=user,
        onboarding_required=onboarding_required,
    )


@router.post("/refresh", response_model=schemas.RefreshTokenResponse)
async def refresh_token(request: schemas.RefreshTokenRequest):
    # In reality, verify the refresh token. For now, this is a mock.
    access_token = create_access_token(subject="mock_subject")
    return schemas.RefreshTokenResponse(
        access_token=access_token, expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )


@router.post("/logout", response_model=StatusOk)
async def logout(current_user: User = Depends(get_current_user)):
    # Invalidate refresh token logic would go here
    return StatusOk()

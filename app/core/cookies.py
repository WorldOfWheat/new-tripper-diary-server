from datetime import datetime, timedelta, timezone
from fastapi import Response

from app.core.config import settings


def set_access_token_cookie(response: Response, token: str) -> None:
    """Set the JWT access token as an httpOnly, Secure, SameSite=Strict cookie."""
    max_age = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    response.set_cookie(
        key="access_token",
        value=token,
        max_age=max_age,
        expires=int(
            (datetime.now(timezone.utc) + timedelta(seconds=max_age)).timestamp()
        ),
        httponly=True,
        secure=True,  # Only sent over HTTPS
        samesite="strict",  # Never sent on cross-site requests
        path="/",
    )


def set_refresh_token_cookie(response: Response, token: str) -> None:
    """Set the refresh token as an httpOnly, Secure, SameSite=Strict cookie."""
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    response.set_cookie(
        key="refresh_token",
        value=token,
        max_age=max_age,
        expires=int(
            (datetime.now(timezone.utc) + timedelta(seconds=max_age)).timestamp()
        ),
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    """Clear auth cookies (used on logout)."""
    response.set_cookie(
        key="access_token",
        value="",
        max_age=0,
        expires=0,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value="",
        max_age=0,
        expires=0,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )

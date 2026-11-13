from datetime import datetime, timedelta, timezone
from fastapi import Response

from app.core.config import settings


def _cookie_security_flags() -> dict:
    """Return the security flags for auth cookies.

    In production the cookies are Secure + SameSite=Strict. When ENV=TEST we
    relax them so integration tests can exercise the real cookie flow over
    plain HTTP on localhost (browsers refuse to send Secure cookies over HTTP).
    """
    if settings.is_test:
        return {"secure": False, "samesite": "lax"}
    return {"secure": True, "samesite": "strict"}


def set_access_token_cookie(response: Response, token: str) -> None:
    """Set the JWT access token as an httpOnly cookie."""
    max_age = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    response.set_cookie(
        key="access_token",
        value=token,
        max_age=max_age,
        expires=int(
            (datetime.now(timezone.utc) + timedelta(seconds=max_age)).timestamp()
        ),
        httponly=True,
        path="/",
        **_cookie_security_flags(),
    )


def set_refresh_token_cookie(response: Response, token: str) -> None:
    """Set the refresh token as an httpOnly cookie."""
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    response.set_cookie(
        key="refresh_token",
        value=token,
        max_age=max_age,
        expires=int(
            (datetime.now(timezone.utc) + timedelta(seconds=max_age)).timestamp()
        ),
        httponly=True,
        path="/",
        **_cookie_security_flags(),
    )


def clear_auth_cookies(response: Response) -> None:
    """Clear auth cookies (used on logout)."""
    flags = _cookie_security_flags()
    response.set_cookie(
        key="access_token",
        value="",
        max_age=0,
        expires=0,
        httponly=True,
        path="/",
        **flags,
    )
    response.set_cookie(
        key="refresh_token",
        value="",
        max_age=0,
        expires=0,
        httponly=True,
        path="/",
        **flags,
    )

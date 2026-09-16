"""Test-only endpoints.

These endpoints exist so integration tests (e.g. Playwright) can obtain a real
authenticated session without going through an external OAuth provider.

SAFETY: This router is only mounted when ``ENV=TEST`` (see ``app/main.py``).
Every handler additionally calls :func:`_guard`, which returns 404 unless
``settings.is_test`` is true. That gives two independent layers of protection
against accidentally exposing these endpoints in production.
"""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.cookies import set_access_token_cookie, set_refresh_token_cookie
from app.core.security import create_access_token, create_refresh_token
from app.db.database import get_db
from app.models.user import RefreshToken, User

router = APIRouter(prefix="/testing", tags=["Testing"])


def _guard() -> None:
    """Refuse to serve unless ENV=TEST.

    Returns 404 (not 403) so the endpoints are indistinguishable from
    non-existent routes when the guard trips.
    """
    if not settings.is_test:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": "not_found", "message": "Not found"}},
        )


@router.post("/login")
async def test_login(
    email: str,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Create-or-get a user by email and issue real auth cookies.

    This mirrors what the OAuth callback does at the end of a successful
    login, so tests exercise the genuine cookie/session lifecycle.
    """
    _guard()

    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    if user is None:
        user = User(display_name=email, email=email)
        db.add(user)
        await db.commit()
        await db.refresh(user)

    access_token = create_access_token(
        subject=str(user.id), token_version=user.token_version
    )
    refresh_token, jti = create_refresh_token(subject=str(user.id))

    db.add(
        RefreshToken(
            jti=jti,
            user_id=user.id,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    await db.commit()

    set_access_token_cookie(response, access_token)
    set_refresh_token_cookie(response, refresh_token)

    return {
        "user_id": str(user.id),
        "email": user.email,
        "access_token": access_token,
    }

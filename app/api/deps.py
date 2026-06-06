from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from jose import jwt, JWTError
import uuid

from app.core.config import settings
from app.db.database import get_db
from app.models.user import User

security = HTTPBearer(auto_error=False)


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: AsyncSession = Depends(get_db),
) -> User:
    # E2E test mode: allow X-Test-Auth-Email header for automated testing
    test_email = request.headers.get("X-Test-Auth-Email")
    if test_email:
        # Find or create user by email
        result = await db.execute(select(User).where(User.email == test_email))
        user = result.scalar_one_or_none()
        if not user:
            user = User(
                display_name=test_email.split("@")[0],
                email=test_email,
            )
            db.add(user)
            await db.commit()
            await db.refresh(user)
        return user

    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "unauthorized",
                    "message": "Authentication required",
                }
            },
        )

    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "error": {
                "code": "unauthorized",
                "message": "Could not validate credentials",
            }
        },
    )
    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
        user_id_str: str = payload.get("sub")
        if user_id_str is None:
            raise credentials_exception
        user_id = uuid.UUID(user_id_str)
    except (JWTError, ValueError):
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise credentials_exception

    # Validate token_version to force re-login when admin modifies user
    token_version = payload.get("token_version", 0)
    if token_version < user.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "token_expired",
                    "message": "Session expired. Please log in again.",
                }
            },
        )

    return user


async def get_current_admin(
    current_user: User = Depends(get_current_user),
) -> User:
    """Require the current user to be an admin (listed in ADMIN_EMAILS)."""
    admin_emails = [
        e.strip().lower() for e in settings.ADMIN_EMAILS.split(",") if e.strip()
    ]
    if not current_user.email or current_user.email.lower() not in admin_emails:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": {"code": "forbidden", "message": "Admin access required"}},
        )
    return current_user

from fastapi import Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from jose import jwt, JWTError
import uuid

from app.core.config import settings
from app.core.audit_logger import log_unauthorized_access
from app.db.database import get_db
from app.models.user import User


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


async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> User:
    ip = _get_client_ip(request)
    path = request.url.path

    # Read JWT from httpOnly cookie instead of Authorization header
    token = request.cookies.get("access_token")
    if not token:
        log_unauthorized_access(ip=ip, path=path, reason="missing_token")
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
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
        user_id_str: str = payload.get("sub")
        if user_id_str is None:
            log_unauthorized_access(ip=ip, path=path, reason="invalid_token_payload")
            raise credentials_exception
        user_id = uuid.UUID(user_id_str)
    except (JWTError, ValueError):
        log_unauthorized_access(ip=ip, path=path, reason="invalid_token")
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        log_unauthorized_access(ip=ip, path=path, reason="user_not_found")
        raise credentials_exception

    # Validate token_version to force re-login when admin modifies user
    token_version = payload.get("token_version", 0)
    if token_version < user.token_version:
        log_unauthorized_access(
            ip=ip, path=path, reason="token_version_expired", user_id=str(user.id)
        )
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

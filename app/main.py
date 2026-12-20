import logging
import os
import subprocess
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
import uvicorn


logger = logging.getLogger(__name__)


def _get_commit_hash() -> str:
    """Get the current Git commit hash for use as version string.
    In Docker builds, the GIT_COMMIT env var is injected by the CI workflow."""
    commit = os.environ.get("GIT_COMMIT")
    if commit:
        return commit
    try:
        return (
            subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                stderr=subprocess.DEVNULL,
                cwd=os.path.dirname(os.path.abspath(__file__)),
            )
            .decode()
            .strip()
        )
    except Exception:
        return "unknown"


COMMIT_HASH = _get_commit_hash()


from app.api import (
    auth,
    me,
    identity,
    objects,
    entries,
    friends,
    friend_secrets,
    shares,
    admin,
    passkey,
    telegram_bot,
)
from app.core.ratelimit import RateLimitMiddleware
from app.core.request_logger import RequestLogMiddleware
from app.core.error_handler import (
    http_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from app.core.config import settings  # noqa: E402
from app.db.database import engine
from app.models.base import Base
import app.models  # ensure all models are registered


from app.core.cleanup import run_periodic_cleanup
from app.core.startup_check import perform_startup_checks
import asyncio


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Run startup self-checks
    await perform_startup_checks(COMMIT_HASH)

    # Create all tables on startup as a development convenience. Production
    # deployments must use Alembic so every schema change is reviewed.
    if not settings.is_production:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    # Start background cleanup task
    cleanup_task = asyncio.create_task(run_periodic_cleanup(engine))

    yield

    # Cleanup on shutdown
    cleanup_task.cancel()
    try:
        await cleanup_task
    except asyncio.CancelledError:
        pass


logger.info("Starting E2EE Journal API (commit: %s)", COMMIT_HASH)

app = FastAPI(
    title="E2EE Journal API",
    version=COMMIT_HASH,
    lifespan=lifespan,
)

# Register global exception handlers
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(Exception, unhandled_exception_handler)


# Security headers middleware
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        # Skip security headers on CORS preflight responses
        if request.method == "OPTIONS":
            return response
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        # Prevents Cloudflare / CDNs from caching API responses with stale CORS headers
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Vary"] = "Origin"
        # CSP for API responses: restrictive but no sandbox (breaks CORS preflight cookies)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "frame-src 'none'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'none'"
        )
        return response


# Request logging (outermost — logs every request before anything else)
app.add_middleware(RequestLogMiddleware)

# Rate limiting
app.add_middleware(RateLimitMiddleware)

# Security headers (inner — adds headers to all responses)
app.add_middleware(SecurityHeadersMiddleware)

# CORS middleware must be the outermost (last added) so it handles OPTIONS preflights first
cors_origins = settings.cors_origin_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(auth.router, prefix="/api/v1")
app.include_router(me.router, prefix="/api/v1")
app.include_router(identity.router, prefix="/api/v1")
app.include_router(objects.router, prefix="/api/v1")
app.include_router(entries.router, prefix="/api/v1")
app.include_router(friends.router, prefix="/api/v1")
app.include_router(friend_secrets.router, prefix="/api/v1")
app.include_router(shares.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")
app.include_router(passkey.router, prefix="/api/v1")
app.include_router(telegram_bot.router, prefix="/api/v1")

# Test-only router. The router is always registered so that the ENV check is
# evaluated per-request (not at import time), but every handler self-guards and
# returns 404 unless ENV=TEST. See app/api/testing.py.
from app.api import testing  # noqa: E402

app.include_router(testing.router, prefix="/api/v1")
if settings.is_test:
    logger.warning(
        "TESTING ROUTER ACTIVE (/api/v1/testing/*) — ENV=TEST. "
        "Never run this configuration in production."
    )


@app.get("/health")
def health_check():
    return {"status": "ok", "version": COMMIT_HASH}


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)

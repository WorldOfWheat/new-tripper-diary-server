import time
import asyncio
from collections import defaultdict
from typing import Callable, Awaitable

from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.core.config import settings


class InMemoryRateLimiter:
    """Simple in-memory sliding window rate limiter."""

    def __init__(self):
        # {key: [(timestamp, count), ...]}
        self._windows: dict[str, list[tuple[float, int]]] = defaultdict(list)
        self._lock = asyncio.Lock()

    async def check(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds

        async with self._lock:
            # Prune old entries
            self._windows[key] = [
                (ts, c) for ts, c in self._windows[key] if ts > cutoff
            ]

            # Count total requests in the current window
            total = sum(c for _, c in self._windows[key])

            if total >= max_requests:
                return False

            # Record this request
            if self._windows[key] and self._windows[key][-1][0] == now:
                # Same timestamp, increment count
                self._windows[key][-1] = (now, self._windows[key][-1][1] + 1)
            else:
                self._windows[key].append((now, 1))

            return True


# Shared rate limiter instance
_limiter = InMemoryRateLimiter()

# Per-route rate limit settings
RATE_LIMITS: dict[str, tuple[int, int]] = {
    # (path_prefix): (max_requests, window_seconds)
    "/api/v1/auth/oauth/providers": (10, 60),  # 10 requests per minute
    "/api/v1/auth/oauth/callback": (20, 60),  # 20 requests per minute
    "/api/v1/auth/refresh": (20, 60),  # 20 requests per minute
    "/api/v1/auth/logout": (30, 60),  # 30 requests per minute
    "/api/v1/me/master-key/challenge": (30, 60),  # 30 requests per minute
    "/api/v1/me/master-key/verify": (20, 60),  # 20 requests per minute
    "/api/v1/me/re-key": (10, 60),  # 10 requests per minute (sensitive)
    "/api/v1/me/telegram": (20, 60),  # 20 requests per minute
    "/api/v1/telegram": (300, 60),  # 300 requests per minute (Telegram bot webhook)
    "/api/v1/admin": (30, 60),  # 30 requests per minute
    "/api/v1/entries": (60, 60),  # 60 requests per minute
    "/api/v1/objects": (60, 60),  # 60 requests per minute
    "/api/v1/friends": (60, 60),  # 60 requests per minute
    # Claim is more sensitive than the rest of the prekey endpoints: keep it
    # below the broader /prekeys limit so a single client cannot drain a pool.
    "/api/v1/prekeys/claim": (30, 60),  # 30 claims per minute
    "/api/v1/prekeys": (60, 60),  # 60 requests per minute
    "/api/v1/shares": (60, 60),  # 60 requests per minute
    "/api/v1/me": (60, 60),  # 60 requests per minute
}

# Default limit for unmatched routes
DEFAULT_RATE_LIMIT = (120, 60)  # 120 requests per minute


def _get_path_limit(path: str) -> tuple[int, int]:
    """Find the most specific rate limit for the given path."""
    for prefix, limit in RATE_LIMITS.items():
        if path.startswith(prefix):
            return limit
    return DEFAULT_RATE_LIMIT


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


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Only rate-limit API routes; skip OPTIONS for CORS preflight
        path = request.url.path
        if request.method == "OPTIONS" or not path.startswith("/api/v1"):
            return await call_next(request)

        max_requests, window_seconds = _get_path_limit(path)
        client_ip = _get_client_ip(request)
        key = f"{client_ip}:{path}"

        allowed = await _limiter.check(key, max_requests, window_seconds)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "error": {
                        "code": "rate_limit_exceeded",
                        "message": "Too many requests. Please try again later.",
                    }
                },
            )

        response = await call_next(request)
        return response

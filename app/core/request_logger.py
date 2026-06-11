"""Request logging middleware that logs every API request to console.

Provides structured logging for all HTTP requests including method, path,
status code, duration, user agent, and client IP. This is separate from
the audit logger which records only security-relevant events.
"""

import logging
import time
from typing import Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger("request")
logger.setLevel(logging.INFO)

# Prevent duplicate handlers on hot reload
logger.handlers.clear()

handler = logging.StreamHandler()
handler.setFormatter(
    logging.Formatter(
        "%(asctime)s | %(levelname)-5s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
)
logger.addHandler(handler)


class RequestLogMiddleware(BaseHTTPMiddleware):
    """Logs every request with method, path, status, and duration."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.perf_counter()
        method = request.method
        path = request.url.path
        query = str(request.url.query) if request.url.query else ""
        full_path = f"{path}?{query}" if query else path

        # Extract client info
        client_ip = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if not client_ip:
            client_ip = request.headers.get("X-Real-IP", "")
        if not client_ip:
            client_ip = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("User-Agent", "")[:120]

        try:
            response = await call_next(request)
            status = response.status_code
        except Exception as exc:
            # Log the error and re-raise so FastAPI handles it
            elapsed = time.perf_counter() - start
            logger.error(
                f"{client_ip:15s} | {method:7s} | {full_path:50s} | "
                f"ERROR  | {elapsed * 1000:7.1f}ms | {type(exc).__name__}"
            )
            raise

        elapsed = time.perf_counter() - start

        # Skip static / health check noise if needed, but log everything
        log_line = (
            f"{client_ip:15s} | {method:7s} | {full_path:50s} | "
            f"{status:<5d} | {elapsed * 1000:7.1f}ms"
        )

        if status >= 500:
            logger.error(log_line)
        elif status >= 400:
            logger.warning(log_line)
        else:
            logger.info(log_line)

        return response

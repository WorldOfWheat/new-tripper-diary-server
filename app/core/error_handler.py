"""Global exception handlers for the FastAPI application.

Catches all HTTPExceptions and unhandled exceptions, logs them to the
request logger, and returns safe error messages to the client.
"""

import logging

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("request")


async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """Log every HTTP exception and return it as-is to the client.

    HTTPExceptions already contain safe, static error messages designed
    for client consumption, so we just log them and pass through.
    """
    # Determine log level based on status code
    status_code = exc.status_code
    path = request.url.path
    method = request.method

    detail = exc.detail
    # FastAPI sometimes wraps detail in a dict
    if isinstance(detail, dict):
        detail_str = str(detail.get("error", {}).get("message", detail))
    else:
        detail_str = str(detail)

    if status_code >= 500:
        logger.error(
            "%s %s -> %d: %s",
            method,
            path,
            status_code,
            detail_str,
        )
    elif status_code >= 400:
        logger.warning(
            "%s %s -> %d: %s",
            method,
            path,
            status_code,
            detail_str,
        )
    else:
        logger.info(
            "%s %s -> %d: %s",
            method,
            path,
            status_code,
            detail_str,
        )

    return JSONResponse(
        status_code=status_code,
        content=exc.detail if isinstance(exc.detail, dict) else {"detail": exc.detail},
        headers=getattr(exc, "headers", None),
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch any exception that wasn't caught by HTTPException handlers.

    Returns a generic 500 error to the client without leaking internal details.
    """
    path = request.url.path
    method = request.method

    logger.exception(
        "Unhandled exception: %s %s -> %s: %s",
        method,
        path,
        type(exc).__name__,
        str(exc),
    )

    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "internal_error",
                "message": "An unexpected error occurred. Please try again later.",
            }
        },
    )

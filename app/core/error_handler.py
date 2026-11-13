"""Global exception handlers for the FastAPI application.

Catches all HTTPExceptions and unhandled exceptions, logs them to the
request logger, and returns safe error messages to the client.
"""

import logging

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logger = logging.getLogger("request")

_STATUS_ERROR_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    422: "validation_error",
    429: "rate_limit_exceeded",
    500: "internal_error",
    503: "service_unavailable",
}


def _error_envelope(status_code: int, detail: object) -> dict:
    """Normalise an HTTPException detail into the standard error envelope.

    Handlers may raise either a ready-made envelope
    ``{"error": {"code", "message"}}`` or a plain string message. Dict details
    are passed through so domain-specific codes survive; strings are wrapped
    with a status-derived code. This keeps every API error in one shape.
    """
    if isinstance(detail, dict):
        return detail
    message = str(detail) if detail is not None else "Request failed."
    return {
        "error": {
            "code": _STATUS_ERROR_CODES.get(status_code, "http_error"),
            "message": message,
        }
    }


def _format_validation_message(exc: RequestValidationError) -> str:
    """Build a human-readable message from a RequestValidationError.

    Pydantic prefixes custom ``ValueError`` messages with ``"Value error, "``
    and includes the field location. We strip that noise so the client can
    display the message directly.
    """
    parts: list[str] = []
    for error in exc.errors():
        msg = str(error.get("msg", "")).strip()
        # Strip Pydantic's "Value error, " / "Assertion failed, " prefixes
        for prefix in ("Value error, ", "Assertion failed, "):
            if msg.startswith(prefix):
                msg = msg[len(prefix) :]
                break
        if msg and msg not in parts:
            parts.append(msg)
    return "; ".join(parts) or "Invalid request payload."


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return FastAPI 422 validation errors in the app's standard error shape.

    FastAPI's default 422 body is ``{"detail": [ ... ]}`` where ``detail`` is a
    list of error objects. The frontend expects a consistent
    ``{"error": {"code", "message"}}`` envelope, so we normalise it here.
    """
    message = _format_validation_message(exc)

    logger.warning(
        "%s %s -> 422: %s",
        request.method,
        request.url.path,
        message,
    )

    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": message,
            }
        },
    )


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
        content=_error_envelope(status_code, exc.detail),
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

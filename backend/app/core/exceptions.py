"""Consistent domain exceptions and FastAPI exception handlers."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class AppError(Exception):
    """Base application error carrying HTTP status, machine code, and optional details."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        code: str = "bad_request",
        details: Any | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details


class UnauthorizedError(AppError):
    """Authentication failure (401)."""

    def __init__(
        self, message: str = "Authentication required.", code: str = "unauthorized"
    ) -> None:
        super().__init__(message, status_code=status.HTTP_401_UNAUTHORIZED, code=code)


class ForbiddenError(AppError):
    """Authorization failure (403)."""

    def __init__(self, message: str = "Access denied.", code: str = "forbidden") -> None:
        super().__init__(message, status_code=status.HTTP_403_FORBIDDEN, code=code)


class NotFoundError(AppError):
    """Missing resource error (404)."""

    def __init__(self, message: str = "Resource not found.", code: str = "not_found") -> None:
        super().__init__(message, status_code=status.HTTP_404_NOT_FOUND, code=code)


class ConflictError(AppError):
    """Duplicate/conflict error (409)."""

    def __init__(self, message: str = "Resource conflict.", code: str = "conflict") -> None:
        super().__init__(message, status_code=status.HTTP_409_CONFLICT, code=code)


class RateLimitError(AppError):
    """Too many requests (429)."""

    def __init__(
        self,
        message: str = "Rate limit exceeded. Please try again later.",
        code: str = "rate_limit_exceeded",
    ) -> None:
        super().__init__(message, status_code=status.HTTP_429_TOO_MANY_REQUESTS, code=code)


def error_payload(code: str, message: str, details: Any | None = None) -> dict[str, Any]:
    """Build the standardized FileGuard JSON error envelope."""
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details,
        }
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Attach standardized JSON error handlers to the FastAPI app."""

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(exc.code, exc.message, exc.details),
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload("http_error", str(exc.detail)),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=error_payload(
                "validation_error",
                "Request validation failed.",
                exc.errors(),
            ),
        )

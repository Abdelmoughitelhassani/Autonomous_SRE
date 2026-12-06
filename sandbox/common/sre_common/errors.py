"""Application errors -> consistent JSON error bodies.

Every error response looks like::

    {"error": {"code": "ORDER_NOT_FOUND", "message": "...", "request_id": "..."}}
"""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    status_code: int = 500
    code: str = "INTERNAL_ERROR"

    def __init__(self, message: str, *, code: str | None = None, status_code: int | None = None,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        if status_code:
            self.status_code = status_code
        self.details = details or {}


class NotFound(AppError):
    status_code = 404
    code = "NOT_FOUND"


class Conflict(AppError):
    status_code = 409
    code = "CONFLICT"


class ValidationFailed(AppError):
    status_code = 422
    code = "VALIDATION_FAILED"


class DependencyUnavailable(AppError):
    """A downstream dependency (service, DB, broker) is unavailable or too slow."""
    status_code = 503
    code = "DEPENDENCY_UNAVAILABLE"


class PaymentDeclined(AppError):
    status_code = 402
    code = "PAYMENT_DECLINED"


class InsufficientStock(AppError):
    status_code = 409
    code = "INSUFFICIENT_STOCK"

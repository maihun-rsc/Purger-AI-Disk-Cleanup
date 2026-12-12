"""Typed domain exceptions serialized cleanly as RFC 7807 problem+json."""

from __future__ import annotations

from typing import Any


class PurgerError(Exception):
    """Base domain exception with explicit HTTP status and sanitized detail."""

    status_code: int = 500
    error_type: str = "https://purger.local/errors/internal-error"
    title: str = "Internal Server Error"

    def __init__(self, detail: str, *, error_code: str = "INTERNAL_ERROR") -> None:
        super().__init__(detail)
        self.detail = detail
        self.error_code = error_code

    def to_problem_details(self, *, instance: str, request_id: str) -> dict[str, Any]:
        return {
            "type": self.error_type,
            "title": self.title,
            "status": self.status_code,
            "detail": self.detail,
            "instance": instance,
            "request_id": request_id,
            "error_code": self.error_code,
        }


class AuthenticationError(PurgerError):
    status_code = 401
    error_type = "https://purger.local/errors/unauthorized"
    title = "Unauthorized"


class SecurityViolationError(PurgerError):
    status_code = 403
    error_type = "https://purger.local/errors/protected-path"
    title = "Protected Path Violation"


class ValidationDomainError(PurgerError):
    status_code = 422
    error_type = "https://purger.local/errors/validation-error"
    title = "Unprocessable Entity"


class NotFoundError(PurgerError):
    status_code = 404
    error_type = "https://purger.local/errors/not-found"
    title = "Not Found"


class StorageOperationError(PurgerError):
    status_code = 500
    error_type = "https://purger.local/errors/storage-error"
    title = "Storage Operation Failed"


class AIUnavailableError(PurgerError):
    status_code = 503
    error_type = "https://purger.local/errors/ai-unavailable"
    title = "AI Service Unavailable"

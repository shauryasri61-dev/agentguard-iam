"""Standardized OAuth 2.0 (RFC 6749) error models and gateway exceptions.

Why this exists (Zero-to-Hero):
    When an attacker tries a bad token or asks for admin permissions they don't
    have, our gateway must NEVER leak Python stack traces (that helps hackers!).
    Instead, it returns clean, standard OAuth 2.0 JSON errors like:
        {"error": "invalid_scope", "error_description": "Requested scope denied."}
"""

from pydantic import BaseModel, Field


class OAuthErrorResponse(BaseModel):
    """RFC 6749 Section 5.2 error payload format."""

    error: str = Field(
        ...,
        description="Machine-readable OAuth 2.0 error code (e.g., invalid_grant, invalid_scope).",
    )
    error_description: str = Field(
        ...,
        description="Safe, human-readable explanation without internal stack details.",
    )
    request_id: str | None = Field(
        default=None,
        description="Correlation ID matching the structured JSON audit log entry.",
    )


class AgentGuardError(Exception):
    """Base domain exception mapped to a standards-compliant OAuth 2.0 HTTP response."""

    def __init__(
        self,
        error: str,
        error_description: str,
        status_code: int = 400,
    ) -> None:
        super().__init__(error_description)
        self.error = error
        self.error_description = error_description
        self.status_code = status_code

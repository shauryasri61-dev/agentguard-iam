"""Pydantic v2 domain models and RFC 8693 OAuth 2.0 Token Exchange schemas.

Why this exists (Zero-to-Hero):
    These schemas are the **strict rulebook** for every message entering or
    leaving AgentGuard IAM. If a caller sends missing fields, weird types, or
    wrong grant names, Pydantic stops them at the front door automatically!
"""

from typing import Any

from pydantic import BaseModel, Field

# Official IETF RFC 8693 URN identifiers — interviewers LOVE seeing exact standards!
RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"  # nosec B105
TOKEN_TYPE_ID = "urn:ietf:params:oauth:token-type:id_token"  # nosec B105
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"  # nosec B105


class VerifiedIdentity(BaseModel):
    """Normalized identity produced by ANY IdP adapter (Keycloak, Okta, Entra ID)."""

    subject: str = Field(..., description="Unique human or workload ID (`sub` claim).")
    issuer: str = Field(..., description="Identity Provider issuer URI (`iss` claim).")
    audience: str | list[str] | None = Field(default=None, description="Original `aud` claim.")
    scopes: list[str] = Field(default_factory=list, description="Granted OAuth scopes.")
    roles: list[str] = Field(default_factory=list, description="Normalized role/group claims.")
    email: str | None = Field(default=None, description="Optional human email claim.")
    raw_claims: dict[str, Any] = Field(
        default_factory=dict, description="Original verified claims."
    )


class TokenExchangeRequest(BaseModel):
    """RFC 8693 Section 2.1 Token Exchange request payload."""

    grant_type: str = Field(..., description="Must equal RFC 8693 token-exchange URN.")
    subject_token: str = Field(..., min_length=10, description="Upstream user JWT being delegated.")
    subject_token_type: str = Field(..., description="URN describing `subject_token`.")
    actor_token: str | None = Field(
        default=None,
        description="Optional signed JWT proving the AI agent's identity.",
    )
    actor_token_type: str | None = Field(
        default=None,
        description="Required when `actor_token` is supplied.",
    )
    actor_id: str | None = Field(
        default=None,
        description=(
            "Dev/sandbox actor ID (e.g., 'agent:research-bot-01') when no actor_token is used."
        ),
    )
    scope: str | None = Field(
        default=None,
        description=(
            "Space-separated requested least-privilege scopes (must be subset of user scopes)."
        ),
    )
    resource: str | None = Field(
        default=None,
        description="Target downstream resource/tool URI.",
    )
    audience: str | None = Field(
        default=None,
        description="Intended downstream API audience (`aud` claim on minted token).",
    )


class TokenExchangeResponse(BaseModel):
    """RFC 8693 Section 2.2.1 successful token exchange response."""

    access_token: str = Field(..., description="Short-lived, downscoped AgentGuard JWT.")
    issued_token_type: str = Field(
        default=TOKEN_TYPE_ACCESS,
        description="RFC 8693 issued token type URN.",
    )
    token_type: str = Field(
        default="Bearer",
        description="'Bearer' or 'DPoP' when sender-constrained with a DPoP proof.",
    )
    expires_in: int = Field(..., description="Remaining lifetime in seconds.")
    scope: str = Field(..., description="Space-separated scopes actually granted.")
    jti: str = Field(..., description="Unique JWT ID used for audit trails & instant revocation.")


class TokenVerifyRequest(BaseModel):
    """Payload to inspect/verify an AgentGuard-issued JWT."""

    token: str = Field(..., min_length=10)
    expected_audience: str | None = Field(default=None)


class TokenVerifyResponse(BaseModel):
    """Decoded claims proving delegation chain (`sub` + `act`) and constraints."""

    active: bool = True
    iss: str
    sub: str
    act: dict[str, Any] | None = None
    aud: str | list[str] | None = None
    scope: str
    jti: str
    iat: int
    exp: int
    cnf: dict[str, str] | None = None


class DevSubjectTokenRequest(BaseModel):
    """Development-only helper to mint a fake human user JWT for testing."""

    subject: str = Field(default="user:alice", examples=["user:alice"])
    email: str = Field(default="alice@corp.local", examples=["alice@corp.local"])
    scopes: list[str] = Field(
        default=["docs:read", "docs:write", "tickets:read"],
        examples=[["docs:read", "docs:write", "tickets:read"]],
    )
    roles: list[str] = Field(default=["analyst"], examples=[["analyst"]])
    ttl_seconds: int = Field(default=900, ge=30, le=3600)


class JWKSResponse(BaseModel):
    """RFC 7517 JSON Web Key Set response exposing ONLY public keys."""

    keys: list[dict[str, Any]]

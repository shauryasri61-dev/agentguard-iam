"""Health and readiness probe endpoints.

Why this exists (Zero-to-Hero):
    Docker, Kubernetes, and cloud hosts constantly ask two questions:
    1. "Are you alive?" (`/health`)
    2. "Are your signing keys loaded and ready to mint tokens?" (`/ready`)
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app.core.config import Settings
from app.core.security import RSAKeyManager

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Liveness probe response."""

    status: str = Field(default="ok", examples=["ok"])
    service: str
    version: str
    environment: str
    timestamp: str


class ReadinessResponse(BaseModel):
    """Readiness probe reporting active adapter and public key metadata."""

    status: str = Field(default="ready", examples=["ready"])
    idp_provider: str
    policy_engine: str
    token_ttl_seconds: int
    signing_algorithm: str
    jwks_kid: str
    ephemeral_key: bool


@router.get("/health", response_model=HealthResponse, summary="Liveness probe")
def health_check(request: Request) -> HealthResponse:
    """Return 200 OK when the gateway process is running."""
    settings: Settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(UTC).isoformat(),
    )


@router.get("/ready", response_model=ReadinessResponse, summary="Readiness probe")
def readiness_check(request: Request) -> ReadinessResponse:
    """Return active non-secret subsystem configuration and signing key readiness."""
    settings: Settings = request.app.state.settings
    key_manager: RSAKeyManager = request.app.state.key_manager
    return ReadinessResponse(
        status="ready",
        idp_provider=settings.idp_provider,
        policy_engine=settings.policy_engine,
        token_ttl_seconds=settings.agent_token_ttl_seconds,
        signing_algorithm=settings.jwt_signing_algorithm,
        jwks_kid=key_manager.key_id,
        ephemeral_key=key_manager.ephemeral,
    )

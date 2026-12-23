"""Health and readiness probe endpoints.

Why this exists (Zero-to-Hero):
    Docker, Kubernetes, and cloud hosts like Google Cloud Run constantly ask
    your server: "Hey, are you alive?" (`/health`) and "Are you ready to handle
    traffic?" (`/ready`). Having these two separate endpoints is a real
    production best practice.
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Liveness probe response."""

    status: str = Field(default="ok", examples=["ok"])
    service: str
    version: str
    environment: str
    timestamp: str


class ReadinessResponse(BaseModel):
    """Readiness probe reporting active adapter configuration."""

    status: str = Field(default="ready", examples=["ready"])
    idp_provider: str
    policy_engine: str
    token_ttl_seconds: int
    signing_algorithm: str


@router.get("/health", response_model=HealthResponse, summary="Liveness probe")
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:  # noqa: B008
    """Return 200 OK when the gateway process is running."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(UTC).isoformat(),
    )


@router.get("/ready", response_model=ReadinessResponse, summary="Readiness probe")
def readiness_check(settings: Settings = Depends(get_settings)) -> ReadinessResponse:  # noqa: B008
    """Return active non-secret subsystem configuration.

    Phase 2/3 will extend this to actively verify database & JWKS reachability.
    """
    return ReadinessResponse(
        status="ready",
        idp_provider=settings.idp_provider,
        policy_engine=settings.policy_engine,
        token_ttl_seconds=settings.agent_token_ttl_seconds,
        signing_algorithm=settings.jwt_signing_algorithm,
    )

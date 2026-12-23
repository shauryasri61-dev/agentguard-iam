"""Environment-driven configuration using Pydantic v2 Settings.

Why this exists (Zero-to-Hero):
    Think of `config.py` as the "control panel" for AgentGuard IAM.
    Instead of writing passwords, URLs, or timeouts directly inside Python files
    (which leaks secrets when pushed to GitHub!), we read them from environment
    variables or a local `.env` file, and Pydantic validates their types before
    the server even starts.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed, validated application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application Core ---
    app_name: str = Field(default="AgentGuard IAM", description="Service display name.")
    app_version: str = Field(default="0.1.0", description="SemVer release version.")
    app_env: Literal["development", "staging", "production"] = Field(
        default="development",
        description="Runtime environment controlling strictness and logging.",
    )
    debug: bool = Field(default=False, description="Enable verbose debug info (never in prod).")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Minimum severity emitted by the structured JSON logger.",
    )
    api_v1_prefix: str = Field(default="/api/v1", description="Base path for v1 REST APIs.")

    # --- Security & CORS ---
    # Store raw CSV string so simple `.env` files work smoothly without JSON quoting.
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated allowed browser origins for the monitoring dashboard.",
    )

    # --- Identity Provider Adapter (Phase 2 & 6) ---
    idp_provider: Literal["mock", "keycloak", "okta", "auth0", "entra_id"] = Field(
        default="keycloak",
        description="Active IdP adapter validating upstream user (subject) tokens.",
    )
    idp_issuer_url: str = Field(
        default="http://localhost:8080/realms/agentguard",
        description="Expected `iss` claim of upstream Identity Provider.",
    )
    idp_jwks_url: str = Field(
        default="http://localhost:8080/realms/agentguard/protocol/openid-connect/certs",
        description="JWKS endpoint for fetching public signing keys.",
    )
    idp_audience: str = Field(
        default="agentguard-gateway",
        description="Expected `aud` claim proving the token was meant for this gateway.",
    )

    # --- Token Exchange Policy (Phase 2) ---
    agent_token_ttl_seconds: int = Field(
        default=300,
        ge=30,
        le=3600,
        description="Short-lived agent token TTL (30s to 1h; default 5 min).",
    )
    jwt_signing_algorithm: Literal["RS256", "ES256"] = Field(
        default="RS256",
        description="Asymmetric signing algorithm only (blocks HS256 confusion & alg=none).",
    )

    # --- Storage & Policy (Phase 2/3) ---
    database_url: str = Field(
        default="sqlite:///./agentguard.db",
        description="Database connection URL (SQLite for dev, PostgreSQL for prod).",
    )
    policy_engine: Literal["yaml", "opa"] = Field(
        default="yaml",
        description="Policy-as-Code engine backend.",
    )
    policy_file_path: str = Field(
        default="./policies/agent_policies.yaml",
        description="Path to declarative YAML RBAC+ABAC policy bundle.",
    )

    @field_validator("api_v1_prefix")
    @classmethod
    def _prefix_must_start_with_slash(cls, value: str) -> str:
        """Guarantee API prefix is always normalized (e.g. '/api/v1')."""
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        return cleaned

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
        if self.app_env == "production" and "*" in origins:
            raise ValueError("Wildcard CORS origin '*' is forbidden in production.")
        return origins


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance so env vars are parsed once per process."""
    return Settings()

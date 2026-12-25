"""Environment-driven configuration using Pydantic v2 Settings.

Why this exists (Zero-to-Hero):
    Think of `config.py` as the "control panel" for AgentGuard IAM.
    Instead of writing passwords, private keys, URLs, or timeouts directly inside
    Python files (which leaks secrets on GitHub!), we read them from environment
    variables or a local `.env` file, and Pydantic validates them BEFORE the
    server starts.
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
    app_version: str = Field(default="0.2.0", description="SemVer release version.")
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
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        description="Comma-separated allowed browser origins for the monitoring dashboard.",
    )

    # --- Gateway Identity & Cryptography (Phase 2) ---
    gateway_issuer_url: str = Field(
        default="http://localhost:8000",
        description="The `iss` claim stamped into tokens minted by AgentGuard IAM.",
    )
    jwt_signing_algorithm: Literal["RS256", "ES256"] = Field(
        default="RS256",
        description="Asymmetric signing algorithm only (blocks HS256 confusion & alg=none).",
    )
    jwt_key_id: str = Field(
        default="agentguard-key-1",
        description="Key ID (`kid`) published in JWKS and JWT headers for key rotation.",
    )
    jwt_private_key_pem: str | None = Field(
        default=None,
        description="Optional PEM private key from env/secret manager; REQUIRED in production.",
    )
    agent_token_ttl_seconds: int = Field(
        default=300,
        ge=30,
        le=3600,
        description="Short-lived agent token TTL (30s to 1h; default 5 min).",
    )
    require_dpop: bool = Field(
        default=False,
        description="When true, require RFC 9449 DPoP proof header on token exchange.",
    )

    # --- Identity Provider Adapter (Phase 2 & 6) ---
    idp_provider: Literal["local_dev", "keycloak", "okta", "auth0", "entra_id"] = Field(
        default="local_dev",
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

    # --- Storage & Policy (Phase 3/4) ---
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

    @property
    def normalized_private_key_pem(self) -> str | None:
        """Handle escaped '\\n' newlines commonly stored in cloud env vars."""
        if not self.jwt_private_key_pem:
            return None
        return self.jwt_private_key_pem.replace("\\n", "\n").strip()


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance so env vars are parsed once per process."""
    return Settings()

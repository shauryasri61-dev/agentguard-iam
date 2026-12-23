"""Shared pytest fixtures for AgentGuard IAM."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings() -> Settings:
    """Isolated settings for deterministic unit testing (no external .env leaks)."""
    return Settings(
        app_name="AgentGuard IAM",
        app_version="0.1.0",
        app_env="development",
        log_level="INFO",
        idp_provider="mock",
        policy_engine="yaml",
        agent_token_ttl_seconds=300,
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """FastAPI TestClient wired to isolated test settings."""
    app = create_app(settings=test_settings)
    return TestClient(app)

"""Shared pytest fixtures for AgentGuard IAM."""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture(scope="session")
def test_rsa_private_pem() -> str:
    """Generate a single RSA keypair per test session (fast & deterministic)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


@pytest.fixture()
def test_settings(test_rsa_private_pem: str) -> Settings:
    """Isolated settings for deterministic unit & security testing."""
    return Settings(
        app_name="AgentGuard IAM",
        app_version="0.2.0",
        app_env="development",
        log_level="INFO",
        idp_provider="local_dev",
        policy_engine="yaml",
        agent_token_ttl_seconds=300,
        jwt_private_key_pem=test_rsa_private_pem,
        gateway_issuer_url="http://testserver",
        idp_audience="agentguard-gateway",
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """FastAPI TestClient wired to isolated test settings."""
    app = create_app(settings=test_settings)
    return TestClient(app)


@pytest.fixture()
def alice_subject_token(client: TestClient) -> str:
    """Mint a realistic human user JWT for Alice via the dev helper endpoint."""
    resp = client.post(
        "/api/v1/dev/subject-token",
        json={
            "subject": "user:alice",
            "email": "alice@corp.local",
            "scopes": ["docs:read", "docs:write", "tickets:read"],
            "roles": ["analyst"],
            "ttl_seconds": 900,
        },
    )
    assert resp.status_code == 200
    return resp.json()["subject_token"]

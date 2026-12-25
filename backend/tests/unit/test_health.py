"""Unit tests for Phase 1 foundations: health probes, security headers, and config safety."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.exceptions import AgentGuardError
from app.main import create_app


def test_root_returns_metadata(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["service"] == "AgentGuard IAM"
    assert body["health"] == "/health"
    assert body["jwks"] == "/.well-known/jwks.json"
    assert body["token_endpoint"] == "/api/v1/oauth/token"


def test_health_endpoint_ok(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["version"] == "0.2.0"
    assert "timestamp" in body


def test_health_endpoint_v1_prefix(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_readiness_endpoint_exposes_safe_config(client: TestClient) -> None:
    resp = client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["signing_algorithm"] == "RS256"
    assert body["token_ttl_seconds"] == 300
    assert body["jwks_kid"] == "agentguard-key-1"
    assert body["ephemeral_key"] is False


def test_security_headers_and_request_id_present(client: TestClient) -> None:
    resp = client.get("/health", headers={"X-Request-ID": "trace-abc-123"})
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"] == "trace-abc-123"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Referrer-Policy"] == "no-referrer"


def test_production_blocks_wildcard_cors() -> None:
    cfg = Settings(app_env="production", cors_origins="*")
    with pytest.raises(ValueError, match="Wildcard CORS"):
        _ = cfg.cors_origin_list


def test_production_hides_swagger_docs(test_rsa_private_pem: str) -> None:
    cfg = Settings(
        app_env="production",
        cors_origins="https://dashboard.example.com",
        idp_provider="keycloak",
        jwt_private_key_pem=test_rsa_private_pem,
    )
    prod_client = TestClient(create_app(settings=cfg))
    assert prod_client.get("/docs").status_code == 404


def test_oauth_error_handler_returns_rfc6749_shape(test_settings: Settings) -> None:
    app = create_app(settings=test_settings)

    @app.get("/_test-error")
    def _boom() -> None:
        raise AgentGuardError(
            error="invalid_scope",
            error_description="Scope escalation attempt blocked.",
            status_code=403,
        )

    c = TestClient(app)
    resp = c.get("/_test-error", headers={"X-Request-ID": "sec-test-1"})
    assert resp.status_code == 403
    assert resp.json() == {
        "error": "invalid_scope",
        "error_description": "Scope escalation attempt blocked.",
        "request_id": "sec-test-1",
    }

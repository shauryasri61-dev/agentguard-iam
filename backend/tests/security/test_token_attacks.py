"""Security Attack Simulation Suite — Phase 2 (RFC 8693 & JWT Hardening).

Proves that real-world IAM attacks are REJECTED and logged safely:
  1. Scope escalation attack (user has `docs:read`, agent asks `admin:delete`)
  2. Unsigned `alg: none` JWT forgery attack
  3. Payload tampering attack (modifying scope claim without re-signing)
  4. Expired subject token replay
  5. Wrong audience (`aud`) token reuse across services
  6. Unsupported legacy grant (`grant_type=password`)
  7. Malformed / mismatched DPoP proof
  8. Raw JWT secret non-leakage in structured JSON audit logs
"""

import base64
import json
import logging
import time
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.domain.schemas import RFC8693_GRANT_TYPE, TOKEN_TYPE_ACCESS
from app.main import create_app


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_attack_scope_escalation_blocked(client: TestClient, alice_subject_token: str) -> None:
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:prompt-injected-bot",
            "scope": "docs:read admin:delete",
        },
    )
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == "invalid_scope"
    assert "admin:delete" in body["error_description"]


def test_attack_alg_none_forgery_rejected(client: TestClient) -> None:
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    now = int(time.time())
    payload = _b64url(
        json.dumps(
            {
                "iss": "http://testserver",
                "sub": "user:ceo",
                "aud": "agentguard-gateway",
                "scope": "admin:all",
                "iat": now,
                "exp": now + 300,
            }
        ).encode()
    )
    forged = f"{header}.{payload}."

    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": forged,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:evil",
        },
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_grant"


def test_attack_tampered_payload_signature_rejected(
    client: TestClient,
    alice_subject_token: str,
) -> None:
    """Attacker edits `scope` in the base64 payload while keeping the original signature."""
    header_b64, payload_b64, sig_b64 = alice_subject_token.split(".")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    claims["scope"] = "admin:root"
    tampered_payload = _b64url(json.dumps(claims).encode())
    tampered_token = f"{header_b64}.{tampered_payload}.{sig_b64}"

    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": tampered_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:tamper-bot",
            "scope": "admin:root",
        },
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_grant"


def test_attack_expired_subject_token_rejected(test_settings: Settings) -> None:
    app = create_app(settings=test_settings)
    c = TestClient(app)
    past = int(time.time()) - 600
    expired_token = app.state.key_manager.sign_jwt(
        {
            "iss": "http://testserver",
            "sub": "user:alice",
            "aud": "agentguard-gateway",
            "scope": "docs:read",
            "iat": past - 300,
            "exp": past,
        },
        typ="JWT",
    )
    resp = c.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": expired_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:stale-bot",
        },
    )
    assert resp.status_code == 401
    assert "expired" in resp.json()["error_description"].lower()


def test_attack_wrong_audience_token_rejected(test_settings: Settings) -> None:
    app = create_app(settings=test_settings)
    c = TestClient(app)
    now = int(time.time())
    other_app_token = app.state.key_manager.sign_jwt(
        {
            "iss": "http://testserver",
            "sub": "user:alice",
            "aud": "https://unrelated-app.example.com",
            "scope": "docs:read",
            "iat": now,
            "exp": now + 300,
        },
        typ="JWT",
    )
    resp = c.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": other_app_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:cross-service-bot",
        },
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_grant"


def test_attack_legacy_password_grant_rejected(
    client: TestClient,
    alice_subject_token: str,
) -> None:
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "password",
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "unsupported_grant_type"


def test_attack_wrong_dpop_htm_rejected(client: TestClient, alice_subject_token: str) -> None:
    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(client_key.public_key()))
    priv_pem = client_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    bad_proof = jwt.encode(
        payload={
            "jti": str(uuid4()),
            "htm": "GET",  # Wrong HTTP method (endpoint is POST)!
            "htu": "http://testserver/api/v1/oauth/token",
            "iat": int(time.time()),
        },
        key=priv_pem,
        algorithm="RS256",
        headers={"typ": "dpop+jwt", "jwk": pub_jwk},
    )
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:dpop-attacker",
        },
        headers={"DPoP": bad_proof},
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_dpop_proof"


def test_audit_logs_never_leak_raw_jwt(
    client: TestClient,
    alice_subject_token: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:log-check-bot",
            "scope": "docs:read",
        },
    )
    assert resp.status_code == 200
    issued = resp.json()["access_token"]
    combined = " ".join(record.getMessage() + str(record.__dict__) for record in caplog.records)
    assert alice_subject_token not in combined
    assert issued not in combined

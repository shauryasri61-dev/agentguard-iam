"""Unit tests for Phase 2: JWKS, RFC 8693 Token Exchange, `act` chaining & DPoP."""

import json
import time
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.security import RSAKeyManager, compute_jwk_thumbprint
from app.domain.schemas import RFC8693_GRANT_TYPE, TOKEN_TYPE_ACCESS
from app.main import create_app


def _make_dpop_proof(htm: str, htu: str) -> tuple[str, str]:
    """Generate a fresh client RSA keypair, RFC 9449 DPoP proof JWT, and expected `jkt`."""
    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(client_key.public_key()))
    jkt = compute_jwk_thumbprint(pub_jwk)
    priv_pem = client_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    proof = jwt.encode(
        payload={"jti": str(uuid4()), "htm": htm, "htu": htu, "iat": int(time.time())},
        key=priv_pem,
        algorithm="RS256",
        headers={"typ": "dpop+jwt", "jwk": pub_jwk},
    )
    return proof, jkt


def test_jwks_publishes_public_key_only(client: TestClient) -> None:
    resp = client.get("/.well-known/jwks.json")
    assert resp.status_code == 200
    keys = resp.json()["keys"]
    assert len(keys) == 1
    jwk = keys[0]
    assert jwk["kty"] == "RSA"
    assert jwk["use"] == "sig"
    assert jwk["alg"] == "RS256"
    assert "n" in jwk and "e" in jwk
    # CRITICAL: Private RSA parameters must NEVER appear in JWKS!
    for forbidden in ("d", "p", "q", "dp", "dq", "qi"):
        assert forbidden not in jwk


def test_rfc8693_token_exchange_downscopes_and_sets_act_claim(
    client: TestClient,
    alice_subject_token: str,
) -> None:
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:research-bot-01",
            "scope": "docs:read",
            "audience": "https://tools.internal/docs",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "Bearer"
    assert body["issued_token_type"] == TOKEN_TYPE_ACCESS
    assert body["scope"] == "docs:read"
    assert body["expires_in"] == 300
    assert body["jti"]

    # Explicit RFC 9068 access-token header (`typ: at+jwt`).
    header = jwt.get_unverified_header(body["access_token"])
    assert header["typ"] == "at+jwt"
    assert header["alg"] == "RS256"

    # Verify via the public introspection/verify endpoint.
    verify_resp = client.post(
        "/api/v1/oauth/token/verify",
        json={
            "token": body["access_token"],
            "expected_audience": "https://tools.internal/docs",
        },
    )
    assert verify_resp.status_code == 200
    claims = verify_resp.json()
    assert claims["active"] is True
    assert claims["sub"] == "user:alice"
    assert claims["act"] == {"sub": "agent:research-bot-01"}
    assert claims["scope"] == "docs:read"
    assert claims["exp"] - claims["iat"] == 300


def test_nested_multi_agent_act_chain_preserved(
    client: TestClient,
    alice_subject_token: str,
) -> None:
    """When Agent A delegates to Agent B, `act` nests Agent A inside Agent B."""
    hop1 = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:planner-01",
            "scope": "docs:read tickets:read",
        },
    )
    assert hop1.status_code == 200

    hop2 = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": hop1.json()["access_token"],
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:reader-02",
            "scope": "docs:read",
        },
    )
    assert hop2.status_code == 200

    verified = client.post(
        "/api/v1/oauth/token/verify", json={"token": hop2.json()["access_token"]}
    )
    assert verified.status_code == 200
    claims = verified.json()
    assert claims["sub"] == "user:alice"
    assert claims["act"] == {
        "sub": "agent:reader-02",
        "act": {"sub": "agent:planner-01"},
    }


def test_dpop_sender_constrained_binding(
    client: TestClient,
    alice_subject_token: str,
) -> None:
    proof, expected_jkt = _make_dpop_proof(
        htm="POST",
        htu="http://testserver/api/v1/oauth/token",
    )
    resp = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": alice_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_id": "agent:dpop-bot",
            "scope": "docs:read",
        },
        headers={"DPoP": proof},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "DPoP"

    claims = client.post("/api/v1/oauth/token/verify", json={"token": body["access_token"]}).json()
    assert claims["cnf"] == {"jkt": expected_jkt}


def test_production_requires_explicit_private_key() -> None:
    prod_settings = Settings(
        app_env="production", idp_provider="keycloak", jwt_private_key_pem=None
    )
    with pytest.raises(ValueError, match="JWT_PRIVATE_KEY_PEM is required"):
        RSAKeyManager(prod_settings)


def test_dev_subject_token_endpoint_disabled_in_production(test_rsa_private_pem: str) -> None:
    prod_settings = Settings(
        app_env="production",
        cors_origins="https://dashboard.example.com",
        idp_provider="keycloak",
        jwt_private_key_pem=test_rsa_private_pem,
    )
    prod_client = TestClient(create_app(settings=prod_settings))
    resp = prod_client.post("/api/v1/dev/subject-token", json={"subject": "user:hacker"})
    assert resp.status_code == 404

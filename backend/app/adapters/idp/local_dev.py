"""Local development sandbox IdP adapter (DISABLED in production).

Why this exists (Zero-to-Hero):
    So you can learn and test the FULL OAuth 2.0 Token Exchange (RFC 8693) flow
    right inside Swagger `/docs` in 10 seconds—WITHOUT waiting for Docker or
    Keycloak! Uses the gateway's own in-memory RSA keypair to sign & verify
    realistic subject tokens, and refuses to boot if `APP_ENV=production`.
"""

import time
from uuid import uuid4

from app.core.config import Settings
from app.core.security import RSAKeyManager
from app.domain.ports import IdPAdapter
from app.domain.schemas import VerifiedIdentity


class LocalDevIdPAdapter(IdPAdapter):
    """Sandbox IdP adapter strictly limited to development and staging."""

    def __init__(self, settings: Settings, key_manager: RSAKeyManager) -> None:
        if settings.app_env == "production":
            raise RuntimeError("LocalDevIdPAdapter MUST NOT be enabled in production.")
        self._settings = settings
        self._key_manager = key_manager

    @property
    def provider_name(self) -> str:
        return "local_dev"

    def issue_dev_subject_token(
        self,
        *,
        subject: str,
        email: str,
        scopes: list[str],
        roles: list[str],
        ttl_seconds: int = 900,
    ) -> str:
        """Mint a realistic upstream human user JWT for local testing & demos."""
        now = int(time.time())
        claims = {
            "iss": self._settings.gateway_issuer_url,
            "sub": subject,
            "aud": self._settings.idp_audience,
            "email": email,
            "scope": " ".join(scopes),
            "roles": roles,
            "jti": str(uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + ttl_seconds,
        }
        return self._key_manager.sign_jwt(claims, typ="JWT")

    def verify_subject_token(self, token: str) -> VerifiedIdentity:
        """Verify a sandbox subject token using the local RSA public key."""
        claims = self._key_manager.verify_jwt(
            token,
            expected_issuer=self._settings.gateway_issuer_url,
            expected_audience=self._settings.idp_audience,
            expected_typ=None,  # Accept standard 'JWT' or 'at+jwt' upstream tokens.
        )
        scope_str = claims.get("scope", "")
        scopes = [s for s in scope_str.split(" ") if s] if isinstance(scope_str, str) else []
        roles = claims.get("roles", [])
        return VerifiedIdentity(
            subject=claims["sub"],
            issuer=claims["iss"],
            audience=claims.get("aud"),
            scopes=scopes,
            roles=roles if isinstance(roles, list) else [],
            email=claims.get("email"),
            raw_claims=claims,
        )

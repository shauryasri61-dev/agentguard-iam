"""Keycloak OIDC / JWKS adapter for real external IdP token validation.

Why this exists (Zero-to-Hero):
    When you switch `IDP_PROVIDER=keycloak` in `.env`, AgentGuard stops using the
    sandbox and automatically downloads Keycloak's REAL public signing keys from
    `IDP_JWKS_URL` (cached safely in memory) to verify every user JWT!
"""

import jwt
from jwt import PyJWKClient

from app.core.config import Settings
from app.core.exceptions import AgentGuardError
from app.core.security import ALLOWED_SIGNING_ALGORITHMS
from app.domain.ports import IdPAdapter
from app.domain.schemas import VerifiedIdentity


class KeycloakIdPAdapter(IdPAdapter):
    """Validates upstream OIDC/OAuth tokens issued by a Keycloak realm."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # PyJWKClient fetches & caches public keys by `kid` automatically.
        self._jwks_client = PyJWKClient(
            uri=settings.idp_jwks_url,
            cache_keys=True,
            lifespan=300,
        )

    @property
    def provider_name(self) -> str:
        return "keycloak"

    def verify_subject_token(self, token: str) -> VerifiedIdentity:
        """Verify JWT signature via Keycloak JWKS, strict algorithm allowlist, iss, aud, exp."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Malformed upstream JWT header.",
                status_code=401,
            ) from exc

        if header.get("alg") not in ALLOWED_SIGNING_ALGORITHMS:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Disallowed JWT signing algorithm.",
                status_code=401,
            )

        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=list(ALLOWED_SIGNING_ALGORITHMS),
                issuer=self._settings.idp_issuer_url,
                audience=self._settings.idp_audience,
                options={"require": ["exp", "iat", "sub", "iss"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Upstream subject token has expired.",
                status_code=401,
            ) from exc
        except jwt.PyJWTError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Upstream IdP token verification failed.",
                status_code=401,
            ) from exc

        scope_str = claims.get("scope", "")
        scopes = [s for s in scope_str.split(" ") if s] if isinstance(scope_str, str) else []
        realm_roles = claims.get("realm_access", {}).get("roles", [])
        return VerifiedIdentity(
            subject=claims["sub"],
            issuer=claims["iss"],
            audience=claims.get("aud"),
            scopes=scopes,
            roles=realm_roles if isinstance(realm_roles, list) else [],
            email=claims.get("email"),
            raw_claims=claims,
        )

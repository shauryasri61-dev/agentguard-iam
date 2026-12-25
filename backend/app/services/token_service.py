"""OAuth 2.0 Token Exchange (RFC 8693) core engine.

Why this exists (Zero-to-Hero):
    This file is the **HEART of AgentGuard IAM**!
    When an AI agent walks up holding a user's badge (`subject_token`), our
    TokenExchangeService performs 6 strict Zero-Trust checks in order:
      1. Confirm it's a valid RFC 8693 request (`grant_type` & token types).
      2. Cryptographically verify the human user's token (blocks fakes/expired).
      3. Identify the AI agent (`actor_token` or dev `actor_id`) → builds `act` claim.
      4. Enforce **Scope Downscoping**: agent can NEVER ask for more permissions
         than the human already has (blocks privilege escalation!).
      5. Check optional/required **DPoP proof** (binds token to agent's key!).
      6. Mint a brand-new, **short-lived (5 min) RS256 `at+jwt`** with unique `jti`
         and write a clean JSON audit log (WITHOUT ever logging raw tokens!).
"""

import time
from typing import Any
from uuid import uuid4

from app.core.config import Settings
from app.core.exceptions import AgentGuardError
from app.core.logging import get_logger
from app.core.security import RSAKeyManager, extract_dpop_thumbprint
from app.domain.ports import IdPAdapter
from app.domain.schemas import (
    RFC8693_GRANT_TYPE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_ID,
    TOKEN_TYPE_JWT,
    TokenExchangeRequest,
    TokenExchangeResponse,
    TokenVerifyResponse,
)

logger = get_logger(__name__)

ALLOWED_SUBJECT_TOKEN_TYPES = frozenset({TOKEN_TYPE_ACCESS, TOKEN_TYPE_ID, TOKEN_TYPE_JWT})


def _parse_scopes(scope_str: str | None) -> list[str]:
    """Normalize space-separated OAuth scope string into a deduplicated ordered list."""
    if not scope_str:
        return []
    seen: dict[str, None] = {}
    for token in scope_str.strip().split():
        if token:
            seen[token] = None
    return list(seen.keys())


class TokenExchangeService:
    """Implements RFC 8693 delegation with least-privilege downscoping & audit logs."""

    def __init__(
        self,
        settings: Settings,
        key_manager: RSAKeyManager,
        idp_adapter: IdPAdapter,
    ) -> None:
        self._settings = settings
        self._key_manager = key_manager
        self._idp_adapter = idp_adapter

    def exchange(
        self,
        req: TokenExchangeRequest,
        *,
        dpop_header: str | None = None,
        http_method: str = "POST",
        http_uri: str = "http://localhost:8000/api/v1/oauth/token",
    ) -> TokenExchangeResponse:
        """Perform an RFC 8693 Token Exchange and emit a structured audit log."""
        # 1. Validate RFC 8693 grant_type & subject_token_type.
        if req.grant_type != RFC8693_GRANT_TYPE:
            self._log_denied(reason="unsupported_grant_type", sub=None, actor=None)
            raise AgentGuardError(
                error="unsupported_grant_type",
                error_description=f"Expected grant_type '{RFC8693_GRANT_TYPE}'.",
                status_code=400,
            )

        if req.subject_token_type not in ALLOWED_SUBJECT_TOKEN_TYPES:
            self._log_denied(reason="invalid_subject_token_type", sub=None, actor=None)
            raise AgentGuardError(
                error="invalid_request",
                error_description="Unsupported `subject_token_type` URN.",
                status_code=400,
            )

        # 2. Verify upstream human user (`subject_token`) cryptographically.
        try:
            subject_identity = self._idp_adapter.verify_subject_token(req.subject_token)
        except AgentGuardError as exc:
            self._log_denied(
                reason=f"subject_invalid:{exc.error_description}", sub=None, actor=None
            )
            raise

        # 3. Resolve & chain AI agent actor identity (`act` claim per RFC 8693 Section 4.1).
        act_claim = self._resolve_actor_claim(
            req, existing_act=subject_identity.raw_claims.get("act")
        )
        actor_sub = act_claim["sub"] if act_claim else "unknown-actor"

        # 4. Least-privilege scope downscoping (agent cannot exceed user's granted scopes!).
        subject_scope_set = set(subject_identity.scopes)
        requested_scopes = _parse_scopes(req.scope)

        if requested_scopes:
            escalated = [s for s in requested_scopes if s not in subject_scope_set]
            if escalated:
                self._log_denied(
                    reason="scope_escalation_attempt",
                    sub=subject_identity.subject,
                    actor=actor_sub,
                    requested_scope=" ".join(requested_scopes),
                    escalated_scopes=escalated,
                )
                raise AgentGuardError(
                    error="invalid_scope",
                    error_description=(
                        f"Requested scope(s) exceed subject privileges: {', '.join(escalated)}."
                    ),
                    status_code=403,
                )
            granted_scopes = requested_scopes
        else:
            # Default: inherit subject scopes (Phase 3 adds policy intersection).
            granted_scopes = list(subject_identity.scopes)

        # 5. Optional (or enforced) RFC 9449 DPoP proof-of-possession binding.
        cnf_claim: dict[str, str] | None = None
        token_type = "Bearer"  # nosec B105 - OAuth 2.0 public scheme name
        if dpop_header:
            jkt = extract_dpop_thumbprint(
                dpop_proof=dpop_header,
                expected_htm=http_method,
                expected_htu=http_uri,
            )
            cnf_claim = {"jkt": jkt}
            token_type = "DPoP"  # nosec B105 - RFC 9449 public scheme name
        elif self._settings.require_dpop:
            self._log_denied(
                reason="missing_required_dpop",
                sub=subject_identity.subject,
                actor=actor_sub,
            )
            raise AgentGuardError(
                error="invalid_dpop_proof",
                error_description="A valid DPoP proof header is required.",
                status_code=401,
            )

        # 6. Mint short-lived RS256 access token (`typ: at+jwt` per RFC 9068).
        now = int(time.time())
        ttl = self._settings.agent_token_ttl_seconds
        jti = str(uuid4())
        target_aud = req.audience or req.resource or self._settings.idp_audience
        granted_scope_str = " ".join(granted_scopes)

        claims: dict[str, Any] = {
            "iss": self._settings.gateway_issuer_url,
            "sub": subject_identity.subject,
            "aud": target_aud,
            "scope": granted_scope_str,
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
        }
        if act_claim:
            claims["act"] = act_claim
        if cnf_claim:
            claims["cnf"] = cnf_claim

        access_token = self._key_manager.sign_jwt(claims, typ="at+jwt")

        # Audit log records metadata ONLY — never raw JWT strings!
        logger.info(
            "token_exchange_minted",
            extra={
                "event_type": "token.exchange.minted",
                "outcome": "allow",
                "idp_provider": self._idp_adapter.provider_name,
                "sub": subject_identity.subject,
                "actor": actor_sub,
                "aud": target_aud,
                "requested_scope": req.scope or "",
                "granted_scope": granted_scope_str,
                "token_type": token_type,
                "jti": jti,
                "ttl_seconds": ttl,
                "dpop_bound": cnf_claim is not None,
            },
        )

        return TokenExchangeResponse(
            access_token=access_token,
            issued_token_type=TOKEN_TYPE_ACCESS,
            token_type=token_type,
            expires_in=ttl,
            scope=granted_scope_str,
            jti=jti,
        )

    def verify_issued_token(
        self,
        token: str,
        *,
        expected_audience: str | None = None,
    ) -> TokenVerifyResponse:
        """Verify an AgentGuard-minted `at+jwt` and return decoded claims."""
        claims = self._key_manager.verify_jwt(
            token,
            expected_issuer=self._settings.gateway_issuer_url,
            expected_audience=expected_audience,
            expected_typ="at+jwt",
        )
        return TokenVerifyResponse(
            active=True,
            iss=claims["iss"],
            sub=claims["sub"],
            act=claims.get("act"),
            aud=claims.get("aud"),
            scope=claims.get("scope", ""),
            jti=claims.get("jti", ""),
            iat=claims["iat"],
            exp=claims["exp"],
            cnf=claims.get("cnf"),
        )

    def _resolve_actor_claim(
        self,
        req: TokenExchangeRequest,
        *,
        existing_act: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Build RFC 8693 `act` claim preserving nested delegation chains."""
        if req.actor_token:
            if req.actor_token_type not in ALLOWED_SUBJECT_TOKEN_TYPES:
                raise AgentGuardError(
                    error="invalid_request",
                    error_description="Valid `actor_token_type` is required with `actor_token`.",
                    status_code=400,
                )
            actor_identity = self._idp_adapter.verify_actor_token(req.actor_token)
            actor_sub = actor_identity.subject
        elif req.actor_id:
            if self._settings.app_env == "production":
                raise AgentGuardError(
                    error="invalid_request",
                    error_description=(
                        "Signed `actor_token` is required in production (actor_id disallowed)."
                    ),
                    status_code=400,
                )
            actor_sub = req.actor_id.strip()
        else:
            return existing_act

        act_claim: dict[str, Any] = {"sub": actor_sub}
        if isinstance(existing_act, dict):
            # Nest prior actor so multi-agent chains remain 100% auditable!
            act_claim["act"] = existing_act
        return act_claim

    def _log_denied(
        self,
        *,
        reason: str,
        sub: str | None,
        actor: str | None,
        **extra_fields: Any,
    ) -> None:
        """Emit structured SIEM-ready denial event without logging raw tokens."""
        logger.warning(
            "token_exchange_denied",
            extra={
                "event_type": "token.exchange.denied",
                "outcome": "deny",
                "idp_provider": self._idp_adapter.provider_name,
                "reason": reason,
                "sub": sub,
                "actor": actor,
                **extra_fields,
            },
        )

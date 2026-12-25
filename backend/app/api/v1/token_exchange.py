"""RFC 8693 OAuth 2.0 Token Exchange, Token Verification & Dev Helper routes.

Why this exists (Zero-to-Hero):
    - `POST /api/v1/oauth/token` = The official RFC 8693 counter where an AI
      agent trades a human user's token for a short-lived, downscoped wristband.
    - `POST /api/v1/oauth/token/verify` = A magnifying glass so you (and
      downstream APIs) can verify a token and inspect its `sub`, `act`, `scope`,
      `jti`, and `cnf` DPoP thumbprint!
    - `POST /api/v1/dev/subject-token` = Dev-only practice badge printer (ONLY
      active in non-production `local_dev` mode).
"""

from typing import Annotated

from fastapi import APIRouter, Form, Header, Request

from app.adapters.idp.local_dev import LocalDevIdPAdapter
from app.core.exceptions import AgentGuardError
from app.domain.schemas import (
    RFC8693_GRANT_TYPE,
    TOKEN_TYPE_ACCESS,
    DevSubjectTokenRequest,
    TokenExchangeRequest,
    TokenExchangeResponse,
    TokenVerifyRequest,
    TokenVerifyResponse,
)
from app.services.token_service import TokenExchangeService

router = APIRouter(tags=["OAuth 2.0 Token Exchange"])


@router.post(
    "/oauth/token",
    response_model=TokenExchangeResponse,
    summary="OAuth 2.0 Token Exchange (RFC 8693)",
)
def exchange_token(
    request: Request,
    grant_type: Annotated[str, Form(description=f"Must be '{RFC8693_GRANT_TYPE}'")],
    subject_token: Annotated[str, Form(description="Upstream user JWT")],
    subject_token_type: Annotated[str, Form(description=f"e.g. '{TOKEN_TYPE_ACCESS}'")],
    actor_token: Annotated[str | None, Form()] = None,
    actor_token_type: Annotated[str | None, Form()] = None,
    actor_id: Annotated[
        str | None, Form(description="Dev-only actor ID (e.g., agent:bot-1)")
    ] = None,
    scope: Annotated[str | None, Form(description="Space-separated requested scopes")] = None,
    resource: Annotated[str | None, Form(description="Target tool/resource URI")] = None,
    audience: Annotated[str | None, Form(description="Target downstream audience")] = None,
    dpop: Annotated[str | None, Header(alias="DPoP")] = None,
) -> TokenExchangeResponse:
    """Exchange an upstream user token for a short-lived, downscoped Agent JWT."""
    service: TokenExchangeService = request.app.state.token_service
    payload = TokenExchangeRequest(
        grant_type=grant_type,
        subject_token=subject_token,
        subject_token_type=subject_token_type,
        actor_token=actor_token,
        actor_token_type=actor_token_type,
        actor_id=actor_id,
        scope=scope,
        resource=resource,
        audience=audience,
    )
    return service.exchange(
        payload,
        dpop_header=dpop,
        http_method=request.method,
        http_uri=str(request.url),
    )


@router.post(
    "/oauth/token/verify",
    response_model=TokenVerifyResponse,
    summary="Verify & inspect an AgentGuard-issued JWT",
)
def verify_token(request: Request, payload: TokenVerifyRequest) -> TokenVerifyResponse:
    """Verify signature, expiry, `typ: at+jwt`, issuer & optional audience."""
    service: TokenExchangeService = request.app.state.token_service
    return service.verify_issued_token(
        payload.token,
        expected_audience=payload.expected_audience,
    )


@router.post(
    "/dev/subject-token",
    summary="[DEV ONLY] Mint a sample human user JWT for testing",
)
def mint_dev_subject_token(
    request: Request, payload: DevSubjectTokenRequest
) -> dict[str, str | int]:
    """Convenience endpoint to test RFC 8693 in Swagger without running Keycloak.

    Automatically rejected with 404 in production or when using an external IdP.
    """
    settings = request.app.state.settings
    adapter = request.app.state.idp_adapter
    if settings.app_env == "production" or not isinstance(adapter, LocalDevIdPAdapter):
        raise AgentGuardError(
            error="invalid_request",
            error_description="Dev subject-token endpoint is disabled.",
            status_code=404,
        )

    token = adapter.issue_dev_subject_token(
        subject=payload.subject,
        email=payload.email,
        scopes=payload.scopes,
        roles=payload.roles,
        ttl_seconds=payload.ttl_seconds,
    )
    return {
        "subject_token": token,
        "subject_token_type": TOKEN_TYPE_ACCESS,
        "expires_in": payload.ttl_seconds,
        "scope": " ".join(payload.scopes),
    }

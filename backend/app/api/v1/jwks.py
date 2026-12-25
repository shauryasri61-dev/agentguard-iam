"""JWKS public key discovery endpoint (RFC 7517 / RFC 8414).

Why this exists (Zero-to-Hero):
    Downstream APIs call `GET /.well-known/jwks.json` to fetch AgentGuard's
    **public key** so they can verify tokens locally in < 1 millisecond—without
    asking our server on every API call and WITHOUT ever touching our private key!
"""

from fastapi import APIRouter, Request

from app.core.security import RSAKeyManager
from app.domain.schemas import JWKSResponse

router = APIRouter(tags=["Discovery"])


@router.get(
    "/.well-known/jwks.json",
    response_model=JWKSResponse,
    summary="Public JSON Web Key Set (JWKS)",
)
def get_jwks(request: Request) -> JWKSResponse:
    """Publish ONLY public RSA signing keys for token verification."""
    key_manager: RSAKeyManager = request.app.state.key_manager
    return JWKSResponse(**key_manager.jwks())

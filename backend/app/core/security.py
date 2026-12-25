"""Asymmetric cryptography (RSA/RS256), JWKS export, and DPoP proof helpers.

Why this exists (Zero-to-Hero):
    Think of `RSAKeyManager` like a **wax seal stamp** owned ONLY by AgentGuard:
    - **Private Key** = the heavy stamp locked in AgentGuard's safe. Only we can
      sign (mint) genuine wristbands (JWTs).
    - **Public Key (JWKS)** = a photo of the stamp posted on the wall at
      `/.well-known/jwks.json`. ANY downstream API can check if a wristband is
      real—WITHOUT ever holding the stamp!

    Why NOT symmetric `HS256`?
    With `HS256`, every API needs the SAME secret password—if one tiny tool is
    hacked, the attacker can forge tokens for the ENTIRE company!
"""

import base64
import hashlib
import json
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import Settings
from app.core.exceptions import AgentGuardError
from app.core.logging import get_logger

logger = get_logger(__name__)

# Allowed asymmetric algorithms only — NEVER allow "none" or "HS256"!
ALLOWED_SIGNING_ALGORITHMS = ("RS256", "ES256")


def _b64url_uint(value: int) -> str:
    """Encode a positive integer using RFC 7518 base64url unsigned format."""
    byte_length = (value.bit_length() + 7) // 8
    raw = value.to_bytes(byte_length, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def compute_jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Compute an RFC 7638 SHA-256 JWK Thumbprint (`jkt`) for DPoP binding.

    Supports RSA and EC public keys. Raises AgentGuardError on unsupported keys.
    """
    kty = jwk.get("kty")
    if kty == "RSA" and "n" in jwk and "e" in jwk:
        canonical = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    elif kty == "EC" and "crv" in jwk and "x" in jwk and "y" in jwk:
        canonical = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    else:
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="Unsupported or incomplete JWK in DPoP header.",
            status_code=401,
        )

    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(serialized).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def extract_dpop_thumbprint(dpop_proof: str, expected_htm: str, expected_htu: str) -> str:
    """Validate an RFC 9449 DPoP proof JWT and return its public-key thumbprint (`jkt`).

    In plain English:
        DPoP is like making the AI agent **sign a fresh sticky note with its own
        personal pen** when asking for a token. Even if a thief steals the token
        later, they don't have the agent's pen!
    """
    try:
        header = jwt.get_unverified_header(dpop_proof)
    except jwt.PyJWTError as exc:
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="Malformed DPoP proof header.",
            status_code=401,
        ) from exc

    if header.get("typ") != "dpop+jwt":
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof header `typ` must be 'dpop+jwt'.",
            status_code=401,
        )

    alg = header.get("alg")
    if alg not in ALLOWED_SIGNING_ALGORITHMS:
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof must use an asymmetric signing algorithm (RS256/ES256).",
            status_code=401,
        )

    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or any(priv in jwk for priv in ("d", "p", "q")):
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof must embed a public-only JWK.",
            status_code=401,
        )

    try:
        # Load public key directly from the embedded JWK to verify self-signature.
        if jwk.get("kty") == "RSA":
            pub_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
        else:
            pub_key = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))

        claims = jwt.decode(
            dpop_proof,
            key=pub_key,
            algorithms=[alg],
            options={"require": ["jti", "htm", "htu", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof signature or required claims are invalid.",
            status_code=401,
        ) from exc

    if claims.get("htm", "").upper() != expected_htm.upper():
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof HTTP method (`htm`) mismatch.",
            status_code=401,
        )

    # Compare URL without trailing slash to avoid harmless proxy formatting differences.
    if claims.get("htu", "").rstrip("/") != expected_htu.rstrip("/"):
        raise AgentGuardError(
            error="invalid_dpop_proof",
            error_description="DPoP proof target URI (`htu`) mismatch.",
            status_code=401,
        )

    return compute_jwk_thumbprint(jwk)


class RSAKeyManager:
    """Manages AgentGuard IAM's asymmetric signing keypair and public JWKS export."""

    def __init__(self, settings: Settings) -> None:
        self.key_id = settings.jwt_key_id
        self.algorithm = settings.jwt_signing_algorithm
        self.ephemeral = False

        pem = settings.normalized_private_key_pem
        if pem:
            loaded = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
            if not isinstance(loaded, rsa.RSAPrivateKey):
                raise ValueError("JWT_PRIVATE_KEY_PEM must contain an RSA private key.")
            self._private_key = loaded
        elif settings.app_env == "production":
            raise ValueError(
                "JWT_PRIVATE_KEY_PEM is required in production. "
                "Refusing to boot with an ephemeral signing key."
            )
        else:
            # Safe zero-config dev experience: generate fresh keypair in memory only.
            self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            self.ephemeral = True
            logger.warning(
                "ephemeral_signing_key_generated",
                extra={
                    "event_type": "crypto.ephemeral_key",
                    "kid": self.key_id,
                    "detail": (
                        "Dev-only key generated in memory; configure JWT_PRIVATE_KEY_PEM in prod."
                    ),
                },
            )

        self._public_key = self._private_key.public_key()

    @property
    def private_key_pem(self) -> bytes:
        """Return PKCS#8 PEM bytes strictly for signing inside this gateway process."""
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @property
    def public_key_pem(self) -> bytes:
        """Return public key PEM bytes for signature verification."""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_jwk(self) -> dict[str, Any]:
        """Export ONLY public RSA parameters (`n`, `e`) in RFC 7517 JWK format."""
        numbers = self._public_key.public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": self.algorithm,
            "kid": self.key_id,
            "n": _b64url_uint(numbers.n),
            "e": _b64url_uint(numbers.e),
        }

    def jwks(self) -> dict[str, list[dict[str, Any]]]:
        """Return RFC 7517 JSON Web Key Set containing ONLY public keys."""
        return {"keys": [self.public_jwk()]}

    def sign_jwt(self, claims: dict[str, Any], typ: str = "at+jwt") -> str:
        """Sign a JWT with our private key and RFC 9068 explicit `typ` header."""
        headers = {"kid": self.key_id, "typ": typ}
        return jwt.encode(
            claims, key=self.private_key_pem, algorithm=self.algorithm, headers=headers
        )

    def verify_jwt(
        self,
        token: str,
        *,
        expected_issuer: str,
        expected_audience: str | None = None,
        expected_typ: str | None = "at+jwt",
    ) -> dict[str, Any]:
        """Verify signature, algorithm allowlist, `typ`, issuer, audience, and timestamps."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Malformed JWT header.",
                status_code=401,
            ) from exc

        alg = header.get("alg")
        if alg not in ALLOWED_SIGNING_ALGORITHMS:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Disallowed JWT signing algorithm.",
                status_code=401,
            )

        if expected_typ and header.get("typ") != expected_typ:
            raise AgentGuardError(
                error="invalid_grant",
                error_description=f"Invalid JWT `typ` header; expected '{expected_typ}'.",
                status_code=401,
            )

        options: dict[str, Any] = {
            "require": ["exp", "iat", "sub", "iss"],
            "verify_aud": expected_audience is not None,
        }
        try:
            return jwt.decode(
                token,
                key=self.public_key_pem,
                algorithms=list(ALLOWED_SIGNING_ALGORITHMS),
                issuer=expected_issuer,
                audience=expected_audience,
                options=options,
            )
        except jwt.ExpiredSignatureError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Token has expired.",
                status_code=401,
            ) from exc
        except jwt.PyJWTError as exc:
            raise AgentGuardError(
                error="invalid_grant",
                error_description="Token signature or claims verification failed.",
                status_code=401,
            ) from exc

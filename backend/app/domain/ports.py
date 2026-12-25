"""Hexagonal Architecture Ports (abstract interfaces).

Why this exists (Zero-to-Hero):
    Think of a **phone charger socket**. Your phone doesn't care if electricity
    comes from solar, hydro, or a power bank—as long as it fits the socket!
    `IdPAdapter` is our socket. Tomorrow we plug in Keycloak, Okta, Auth0, or
    Microsoft Entra ID without changing a single line of our Token Exchange core!
"""

from abc import ABC, abstractmethod

from app.domain.schemas import VerifiedIdentity


class IdPAdapter(ABC):
    """Abstract contract for validating upstream OIDC / OAuth 2.0 JWTs."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable adapter identifier (e.g., 'local_dev', 'keycloak', 'okta')."""

    @abstractmethod
    def verify_subject_token(self, token: str) -> VerifiedIdentity:
        """Cryptographically verify an upstream user token and normalize its claims.

        Must raise `AgentGuardError(status_code=401)` on ANY verification failure.
        """

    def verify_actor_token(self, token: str) -> VerifiedIdentity:
        """Verify an optional AI agent actor token (defaults to same trust anchor)."""
        return self.verify_subject_token(token)

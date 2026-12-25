"""Factory constructing the configured IdPAdapter (Hexagonal wiring)."""

from app.adapters.idp.keycloak import KeycloakIdPAdapter
from app.adapters.idp.local_dev import LocalDevIdPAdapter
from app.core.config import Settings
from app.core.security import RSAKeyManager
from app.domain.ports import IdPAdapter


def build_idp_adapter(settings: Settings, key_manager: RSAKeyManager) -> IdPAdapter:
    """Instantiate the active Identity Provider adapter from `settings.idp_provider`."""
    if settings.idp_provider == "local_dev":
        return LocalDevIdPAdapter(settings=settings, key_manager=key_manager)
    if settings.idp_provider == "keycloak":
        return KeycloakIdPAdapter(settings=settings)
    raise NotImplementedError(
        f"IdP adapter '{settings.idp_provider}' is scheduled for Phase 6 (Enterprise Plug-ins)."
    )

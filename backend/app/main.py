"""AgentGuard IAM — FastAPI Application Entrypoint.

Why this exists (Zero-to-Hero):
    `main.py` is the "front desk" of our gateway. It:
    1. Loads validated settings from environment variables.
    2. Boots the RSA signing key manager, IdP adapter, and RFC 8693 engine.
    3. Stamps every request with `X-Request-ID` and emits structured JSON logs.
    4. Adds hardened HTTP security headers (`Cache-Control: no-store`, etc.).
    5. Exposes `/.well-known/jwks.json`, `/health`, `/ready`, and `/api/v1/*`.
"""

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.adapters.idp.factory import build_idp_adapter
from app.api.v1.health import router as health_router
from app.api.v1.jwks import router as jwks_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import AgentGuardError, OAuthErrorResponse
from app.core.logging import configure_logging, get_logger, request_id_ctx
from app.core.security import RSAKeyManager
from app.services.token_service import TokenExchangeService

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Run startup and shutdown tasks cleanly."""
    cfg: Settings = app.state.settings
    logger.info(
        "agentguard_starting",
        extra={
            "event_type": "lifecycle.startup",
            "version": cfg.app_version,
            "idp_provider": cfg.idp_provider,
            "policy_engine": cfg.policy_engine,
            "jwks_kid": app.state.key_manager.key_id,
            "ephemeral_key": app.state.key_manager.ephemeral,
        },
    )
    yield
    logger.info("agentguard_stopping", extra={"event_type": "lifecycle.shutdown"})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory enabling clean isolated testing with custom Settings."""
    cfg = settings or get_settings()
    configure_logging(
        service_name=cfg.app_name,
        environment=cfg.app_env,
        level=cfg.log_level,
    )

    # Wire Hexagonal dependencies cleanly into app.state (zero global mutable state).
    key_manager = RSAKeyManager(cfg)
    idp_adapter = build_idp_adapter(cfg, key_manager)
    token_service = TokenExchangeService(
        settings=cfg,
        key_manager=key_manager,
        idp_adapter=idp_adapter,
    )

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Zero-Trust Non-Human Identity (NHI) & OAuth 2.0 Token Exchange (RFC 8693) "
            "Governance Gateway for AI Agents."
        ),
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url="/redoc" if cfg.app_env != "production" else None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.key_manager = key_manager
    app.state.idp_adapter = idp_adapter
    app.state.token_service = token_service

    # Strict CORS allowlist for the Phase 5 React Security Dashboard.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "DPoP", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_and_tracing_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Attach correlation ID, emit access log, and set defensive HTTP headers."""
        req_id = request.headers.get("X-Request-ID") or str(uuid4())
        token = request_id_ctx.set(req_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.info(
                "http_request",
                extra={
                    "event_type": "http.request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "latency_ms": latency_ms,
                },
            )
        finally:
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.exception_handler(AgentGuardError)
    async def handle_agentguard_error(_request: Request, exc: AgentGuardError) -> JSONResponse:
        """Return safe RFC 6749 OAuth error JSON for known gateway rejections."""
        payload = OAuthErrorResponse(
            error=exc.error,
            error_description=exc.error_description,
            request_id=request_id_ctx.get(),
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        """Log full error internally while returning a safe message externally."""
        logger.exception("unhandled_exception", extra={"event_type": "system.error"})
        payload = OAuthErrorResponse(
            error="server_error",
            error_description="An unexpected internal error occurred.",
            request_id=request_id_ctx.get(),
        )
        return JSONResponse(status_code=500, content=payload.model_dump())

    # Standard root-level discovery & health endpoints + versioned /api/v1 routes.
    app.include_router(health_router)
    app.include_router(jwks_router)
    app.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    @app.get("/", tags=["Root"], summary="Gateway service metadata")
    def root() -> dict[str, str]:
        return {
            "service": cfg.app_name,
            "version": cfg.app_version,
            "docs": "/docs" if cfg.app_env != "production" else "disabled",
            "health": "/health",
            "jwks": "/.well-known/jwks.json",
            "token_endpoint": f"{cfg.api_v1_prefix}/oauth/token",
        }

    return app


app = create_app()

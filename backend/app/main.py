"""AgentGuard IAM — FastAPI Application Entrypoint.

Why this exists (Zero-to-Hero):
    `main.py` is the "front desk" of our gateway. It:
    1. Loads safe settings from environment variables.
    2. Turns on structured JSON logging so every event is SIEM-ready.
    3. Stamps every request with a unique tracking ID (`X-Request-ID`).
    4. Adds strict security headers (like `Cache-Control: no-store` so browsers
       never accidentally save sensitive access tokens!).
    5. Catches errors cleanly without leaking internal code or stack traces.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.health import router as health_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import AgentGuardError, OAuthErrorResponse
from app.core.logging import configure_logging, get_logger, request_id_ctx

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Run startup and shutdown tasks cleanly."""
    settings = get_settings()
    logger.info(
        "agentguard_starting",
        extra={
            "event_type": "lifecycle.startup",
            "version": settings.app_version,
            "idp_provider": settings.idp_provider,
            "policy_engine": settings.policy_engine,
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
        """Attach correlation ID and hardened HTTP security headers to every response."""
        req_id = request.headers.get("X-Request-ID") or str(uuid4())
        token = request_id_ctx.set(req_id)
        try:
            response = await call_next(request)
        finally:
            request_id_ctx.reset(token)

        # Correlation & OWASP / RFC 6749 defensive headers.
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        # Tokens & IAM responses must never be cached by browsers or proxies.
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
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        """Log full error internally while returning a safe message externally."""
        logger.exception("unhandled_exception", extra={"event_type": "system.error"})
        payload = OAuthErrorResponse(
            error="server_error",
            error_description="An unexpected internal error occurred.",
            request_id=request_id_ctx.get(),
        )
        return JSONResponse(status_code=500, content=payload.model_dump())

    # Expose probes at both root (/health) for container orchestrators and /api/v1/health.
    app.include_router(health_router)
    app.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    @app.get("/", tags=["Root"], summary="Gateway service metadata")
    def root() -> dict[str, str]:
        return {
            "service": cfg.app_name,
            "version": cfg.app_version,
            "docs": "/docs" if cfg.app_env != "production" else "disabled",
            "health": "/health",
        }

    return app


app = create_app()

"""Aggregates all v1 API routers for AgentGuard IAM."""

from fastapi import APIRouter

from app.api.v1.health import router as health_router
from app.api.v1.token_exchange import router as token_exchange_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(token_exchange_router)

# Future phases plug in cleanly right here:
# Phase 3: policies_router (/policies)
# Phase 4: sessions_router (/sessions), audit_router (/audit)

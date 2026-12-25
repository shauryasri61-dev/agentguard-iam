# Changelog

All notable changes to **AgentGuard IAM** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-25
### Added
- Asymmetric RSA (`RS256`) signing & verification manager (`app/core/security.py`) with public-only JWKS export (`GET /.well-known/jwks.json`) and strict production key enforcement (`JWT_PRIVATE_KEY_PEM`).
- RFC 9449 DPoP proof-of-possession validation and RFC 7638 JWK Thumbprint binding (`cnf.jkt`).
- OAuth 2.0 Token Exchange (RFC 8693) core engine (`app/services/token_service.py`) supporting:
  - `POST /api/v1/oauth/token` (form-encoded per RFC 8693)
  - `sub` + nested `act` delegation chains for multi-agent attribution
  - Least-privilege scope downscoping (`requested ⊆ subject_scopes`)
  - Explicit RFC 9068 `typ: at+jwt` header and unique `jti`
  - Structured JSON allow/deny audit logging without ever logging raw tokens
- Token inspection/verification endpoint (`POST /api/v1/oauth/token/verify`).
- Pluggable `IdPAdapter` port with `LocalDevIdPAdapter` (dev-only `/api/v1/dev/subject-token`, hard-blocked in production) and `KeycloakIdPAdapter` (`PyJWKClient` remote JWKS).
- Starter Keycloak realm template (`infra/keycloak/realm-export.json`).
- Security attack simulation test suite (`backend/tests/security/test_token_attacks.py`) proving rejection of scope escalation, `alg: none`, payload tampering, expiry, wrong audience, legacy password grant, bad DPoP, and raw-token log leaks (22 total tests passing).

### Changed
- Middleware now emits structured `http.request` access logs with `request_id` and `latency_ms`.
- `/ready` now reports `jwks_kid` and `ephemeral_key` status.

### Known Limitations & Planned Upgrades
- Scope check currently enforces `requested ⊆ subject_scopes`; Phase 3 (`v0.3.0`) adds declarative Policy-as-Code rules (`user ∩ agent_max ∩ policy`, deny-by-default).
- `jti` is minted and logged, but revocation/replay blacklisting lands in Phase 4 (`v0.4.0`).
- `actor_id` form parameter is convenience-only for dev/staging and rejected in production (where signed `actor_token` is required).

## [0.1.0] - 2026-12-23
### Added
- Hexagonal (Ports & Adapters) repository structure separating API, domain, services, adapters, policies, infra, docs, and benchmarks.
- FastAPI application factory (`create_app`) with lifespan lifecycle hooks, strict CORS allowlist validation, correlation ID middleware (`X-Request-ID`), and hardened HTTP security headers (`Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).
- Pydantic v2 environment configuration (`app/core/config.py`) rejecting wildcard CORS in production and enforcing asymmetric signing algorithms (`RS256`/`ES256`).
- Structured JSON logging (`app/core/logging.py`) ready for SIEM / Microsoft Sentinel ingestion.
- RFC 6749-compliant OAuth 2.0 error schema and global exception handler preventing stack-trace leakage.
- Liveness (`/health`, `/api/v1/health`) and readiness (`/ready`) probe endpoints.
- Hardened multi-stage, non-root `backend/Dockerfile` and read-only `docker-compose.yml`.
- GitHub Actions CI pipeline running `ruff`, `pytest`, `Bandit` SAST, and `Trivy` filesystem scans.
- Documentation foundation: `README.md`, `docs/DECISIONS.md` (ADR-001 to ADR-004), `docs/INTERVIEW_QA.md`, and `docs/THREAT_MODEL.md`.

### Known Limitations & Planned Upgrades
- Phase 1 exposes health probes only; token minting/verification lands in Phase 2 (`v0.2.0`).
- `/ready` currently reports config metadata; Phase 2/3 will add live DB and JWKS connectivity checks.
- Local SQLite default is intended for dev/testing; production deployments should use PostgreSQL (e.g., Neon).

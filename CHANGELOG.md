# Changelog

All notable changes to **AgentGuard IAM** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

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

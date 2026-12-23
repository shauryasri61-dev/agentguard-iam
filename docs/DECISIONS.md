# Architecture Decision Records (ADRs)

> Maintaining ADRs documents *why* each engineering decision was made—essential for BITS Pilani M.Tech thesis defense and senior IAM Architect reviews.

---

## ADR-001: Hexagonal (Ports & Adapters) Repository Architecture
- **Date:** 2026-12-23
- **Status:** Accepted
- **Context:** `AgentGuard IAM` must support local zero-cost testing today (Keycloak + SQLite + YAML policies) and enterprise/SaaS integrations later (Microsoft Entra ID, Okta/Auth0, PostgreSQL, OPA) without rewriting core security logic.
- **Decision:** Separate code into `api/` (HTTP transport), `domain/` (entities & abstract ports), `services/` (RFC 8693 & Zero-Trust business logic), and `adapters/` (pluggable IdP, policy, and storage drivers).
- **Consequences:**
  - *Pros:* Easy unit testing with mock adapters, vendor-neutral core, clean thesis ablation benchmarks (comparing engines side-by-side).
  - *Cons:* Slightly more initial folder boilerplate than a single-file script.

---

## ADR-002: Python 3.12 + FastAPI + Pydantic v2 for the Gateway
- **Date:** 2026-12-23
- **Status:** Accepted
- **Context:** Token exchange gateways sit on the critical path of every AI agent request and must combine strict schema validation, low latency, and rapid iteration.
- **Decision:** Use FastAPI + Pydantic v2 (Rust-backed validation core) on Python 3.12.
- **Alternatives Considered:**
  - *Flask:* Less native async/OpenAPI/typed-validation ergonomics.
  - *Go/Rust:* Lower tail latency at extreme scale, but slower prototyping for policy experimentation and AI SDK interoperability.
- **Consequences:** Sub-millisecond validation overhead, automatic OpenAPI contract (disabled in production), easy integration with Python AI agent frameworks.

---

## ADR-003: Keycloak as Primary Local IdP + Pluggable Okta/Auth0 & Entra ID Adapters
- **Date:** 2026-12-23
- **Status:** Accepted
- **Context:** Cloud IdPs impose developer tier limits (e.g., Okta Integrator Free Plan requires a business email and caps at 10 active users; Auth0 free caps M2M tokens at 1,000/month). Relying solely on a cloud IdP breaks offline CI and repeatable dissertation benchmarks.
- **Decision:** Standardize core development and CI on self-hosted **Keycloak** (Docker), while implementing pluggable adapters for **Okta/Auth0** and **Microsoft Entra ID**.
- **Consequences:** Zero vendor lock-in, reproducible experiments, and multi-IdP credibility for enterprise interviews.

---

## ADR-004: Structured Single-Line JSON Logging & Hardened HTTP Defaults from Day 1
- **Date:** 2026-12-23
- **Status:** Accepted
- **Context:** Security gateways must produce forensic-grade audit logs and defend against browser/proxy token caching and error leakage.
- **Decision:** Emit UTC ISO-8601 single-line JSON logs carrying a `request_id` correlation ID (`ContextVar`), enforce `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and disable Swagger docs + wildcard CORS when `APP_ENV=production`.
- **Consequences:** Logs drop straight into Microsoft Sentinel, Splunk, or Cloud Logging with zero regex parsing.

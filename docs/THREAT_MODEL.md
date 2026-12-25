# STRIDE Threat Model — AgentGuard IAM (Living Document)

> Initial baseline established in Phase 1. Mitigations are verified with automated attack tests as each phase ships.

| STRIDE Category | Threat in AI Agent IAM | Planned / Implemented Mitigation | Phase |
| :--- | :--- | :--- | :--- |
| **S**poofing | Attacker steals or forges a user JWT (`alg: none` or HS256 key confusion) | Asymmetric signing only (`RS256`/`ES256`), `typ: at+jwt`, strict `iss`/`aud`/`exp`/JWKS verification, optional DPoP (`cnf.jkt`) | **P2 (Done)** |
| **T**ampering | Prompt-injected agent alters token scopes or claims | Cryptographic RS256 signature verification + server-side scope downscoping (`requested ⊆ subject_scopes`) | **P2 (Done)** / P3 |
| **R**epudiation | Agent deletes data and denies who triggered it | RFC 8693 `sub` + nested `act` delegation claims + structured JSON logs with `request_id` & `jti` (no raw JWTs) | **P2 (Done)** / P3 |
| **I**nformation Disclosure | Secrets leaked in Git, error traces, or browser/proxy caches | `.gitignore`, `.env.example`, RFC 6749 safe errors, `Cache-Control: no-store`, public-only JWKS, hidden `/docs` in prod | **P1–P2 (Done)** |
| **D**enial of Service | Runaway/looping AI agent floods token endpoint | Rate-spike anomaly detection & session throttling + container resource hardening | P4 |
| **E**levation of Privilege | Confused-deputy attack: low-privilege agent uses admin user's full token | Scope subset check (P2) + deny-by-default Policy-as-Code (`user ∩ agent ∩ policy`) + instant kill switch | P2 (Partial) / P3–P4 |

## Container & CI Supply-Chain Controls (Phase 1)
- **Non-root container (`appuser`)**: Limits blast radius if a runtime vulnerability is exploited.
- **Read-only root filesystem & `no-new-privileges:true`** in `docker-compose.yml`.
- **Automated CI gates**: `ruff` (code quality), `pytest` (behavior & regression), `Bandit` (Python SAST), `Trivy` (CVE dependency & misconfiguration scan).

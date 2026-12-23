# STRIDE Threat Model — AgentGuard IAM (Living Document)

> Initial baseline established in Phase 1. Mitigations are verified with automated attack tests as each phase ships.

| STRIDE Category | Threat in AI Agent IAM | Planned / Implemented Mitigation | Phase |
| :--- | :--- | :--- | :--- |
| **S**poofing | Attacker steals or forges a user JWT (`alg: none` or HS256 key confusion) | Asymmetric signing only (`RS256`/`ES256`) enforced in config; strict `iss`, `aud`, `exp`, JWKS verification | P1 (config) / P2 |
| **T**ampering | Prompt-injected agent alters token scopes or claims | Cryptographic signature + server-side scope intersection (`user ∩ agent ∩ policy`) | P2 / P3 |
| **R**epudiation | Agent deletes data and denies who triggered it | RFC 8693 `sub` + `act` delegation claims + structured JSON logs with `request_id` & `jti` | P1 (logging) / P2–P3 |
| **I**nformation Disclosure | Secrets leaked in Git, error traces, or browser/proxy caches | `.gitignore`, `.env.example`, RFC 6749 safe errors, `Cache-Control: no-store`, hidden `/docs` in prod | **P1 (Done)** |
| **D**enial of Service | Runaway/looping AI agent floods token endpoint | Rate-spike anomaly detection & session throttling + container resource hardening | P4 |
| **E**levation of Privilege | Confused-deputy attack: low-privilege agent uses admin user's full token | Deny-by-default Policy-as-Code + strict least-privilege scope downscoping + instant revocation kill switch | P3 / P4 |

## Container & CI Supply-Chain Controls (Phase 1)
- **Non-root container (`appuser`)**: Limits blast radius if a runtime vulnerability is exploited.
- **Read-only root filesystem & `no-new-privileges:true`** in `docker-compose.yml`.
- **Automated CI gates**: `ruff` (code quality), `pytest` (behavior & regression), `Bandit` (Python SAST), `Trivy` (CVE dependency & misconfiguration scan).

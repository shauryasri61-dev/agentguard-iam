# Senior IAM Architect Interview Q&A Bank

> Updated after every phase with realistic Architect-level questions and crisp, confident answers.

---

### Phase 1: Foundations, Security Hardening & Observability

#### Q1: Why shouldn't an OAuth gateway allow wildcard CORS (`*`) or return default Python stack traces on error?
**Answer:**
Wildcard CORS paired with credentialed requests expands cross-origin exposure, allowing untrusted websites to probe or interact with gateway endpoints from a user's browser—we enforce explicit origin allowlists and fail fast in production if `*` is configured. Similarly, raw stack traces leak library versions, file paths, and internal logic (information disclosure / CWE-209); returning RFC 6749-formatted JSON errors (`error`, `error_description`, `request_id`) gives legitimate callers actionable feedback while keeping internals hidden and traceable via server-side correlation logs.

#### Q2: Why do we attach `Cache-Control: no-store` and `Pragma: no-cache` on IAM gateway responses?
**Answer:**
Token endpoints return sensitive bearer credentials. Without `Cache-Control: no-store` (mandated by OAuth 2.0 RFC 6749 Section 5.1), browsers, CDNs, or corporate forward proxies may cache a token response on disk or in shared memory—creating a token-leakage vulnerability across sessions or users.

#### Q3: What is the difference between a `/health` (liveness) probe and a `/ready` (readiness) probe, and why separate them in an IAM gateway?
**Answer:**
`/health` answers *"is the process alive?"*—if it fails, the orchestrator (Docker/Kubernetes/Cloud Run) restarts the container. `/ready` answers *"can this instance safely mint/validate tokens right now?"* (e.g., database and IdP JWKS keys are reachable). Separating them prevents cascading restart loops during a temporary IdP network blip while still stopping the load balancer from sending live traffic to a degraded node.

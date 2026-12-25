# AgentGuard IAM

> **Zero-Trust Non-Human Identity (NHI) & Governance Gateway for AI Agents**
> Replace hardcoded, over-privileged API keys with short-lived, downscoped, auditable tokens using **OAuth 2.0 Token Exchange (RFC 8693)**.

![Version](https://img.shields.io/badge/version-v0.2.0-blue)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Security](https://img.shields.io/badge/CI-ruff%20%7C%20pytest%20%7C%20Bandit%20%7C%20Trivy-orange)

---

## Why This Project Exists (In Plain English)

Imagine handing a robot helper the **master key to your entire school**, forever, with no name tag. If someone tricks the robot (*prompt injection*), they can unlock every room—and nobody knows who did it.

**`AgentGuard IAM`** is a **strict security guard standing between AI Agents and your APIs**. Instead of static API keys, the guard checks *who* the human user is, *which* AI agent is acting, and *what* the rules allow—then issues a **temporary paper wristband (short-lived JWT)**:
- Expires in **5 minutes** (`exp`)
- Remembers **who sent the robot** (`sub`) and **which robot carried it** (`act`)
- Grants **ONLY the minimum permission needed** (least-privilege scope intersection)
- Can be **ripped up instantly** if the robot behaves strangely (anomaly detection + kill switch)

---

## Architecture

```mermaid
flowchart TB
    subgraph Identity["Identity Providers (Pluggable)"]
        KC["Local Keycloak IdP (OIDC / JWKS)"]
        OKTA["Okta / Auth0 Adapter (Phase 6)"]
        ENTRA["Microsoft Entra ID Adapter (Phase 6)"]
    end

    subgraph Actors["Callers & Workloads"]
        USER["Human User"]
        AGENT["AI Agent Runtime"]
    end

    subgraph Gateway["AgentGuard IAM Gateway (FastAPI)"]
        API["API Layer (/health, /oauth/token, /jwks, /sessions)"]
        AUTHN["Token Validator (JWKS + Audience + Expiry)"]
        POLICY["Policy-as-Code Engine (Deny-by-Default)"]
        MINT["RFC 8693 Token Minter (sub + act + jti + cnf)"]
        ANOMALY["Anomaly & Revocation Engine (Phase 4)"]
    end

    subgraph Data["Persistence & Audit"]
        DB[("SQLite (Dev) / PostgreSQL (Prod)")]
        LOG["Structured JSON Logs (SIEM / Sentinel-Ready)"]
    end

    subgraph Targets["Protected Ecosystem"]
        API_DOWN["Downstream API / MCP Tool Server"]
        UI["Monitoring Dashboard (React - Phase 5)"]
    end

    USER -->|"1. Authenticates"| KC
    USER -.->|"Enterprise Mode"| ENTRA
    USER -.->|"Enterprise Mode"| OKTA
    KC -->|"2. Subject JWT"| USER
    USER -->|"3. Task + Subject JWT"| AGENT
    AGENT -->|"4. Token Exchange (RFC 8693)"| API
    API --> AUTHN --> POLICY --> MINT
    MINT -->|"Audit Event"| LOG
    MINT -->|"5. Short-Lived Downscoped JWT"| AGENT
    AGENT -->|"6. Calls Tool"| API_DOWN
    LOG --> ANOMALY --> DB
    UI -->|"Monitor & Kill Switch"| API
```

---

## Quickstart (Local Dev — Zero Cost)

### Option 1: Run with Python 3.12
```bash
git clone https://github.com/shauryasri61-dev/agentguard-iam.git
cd agentguard-iam
cp .env.example .env

cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

uvicorn app.main:app --reload --port 8000
```

### Option 2: Run with Docker Compose
```bash
cp .env.example .env
docker compose up --build
```

Verify the gateway is alive:
```bash
curl -i http://localhost:8000/health
curl -s http://localhost:8000/ready | jq
```

Interactive OpenAPI docs (development mode only): `http://localhost:8000/docs`

### Run Quality & Security Checks
```bash
make lint       # ruff lint + formatting
make test       # pytest automated suite
make security   # Bandit SAST scan
```

---

## Screenshots & Demo GIF
> *Placeholder — Live React Security Dashboard screenshots and 2-minute demo GIF will be added in Phase 5.*

---

## Roadmap

- [x] **Phase 1 (`v0.1.0`):** Repo architecture, hardened FastAPI skeleton, `/health` & `/ready`, structured JSON logs, non-root Docker, GitHub Actions CI (`ruff` + `pytest` + `Bandit` + `Trivy`), ADRs, Threat Model
- [x] **Phase 2 (`v0.2.0`):** RS256 JWKS endpoint (`/.well-known/jwks.json`), OAuth 2.0 Token Exchange (RFC 8693) with nested `act` chains, `typ: at+jwt`, DPoP sender-constraint binding (`cnf.jkt`), `LocalDev` & `Keycloak` IdP adapters, and 8 automated attack-simulation tests
- [ ] **Phase 3 (`v0.3.0`):** Policy-as-Code RBAC+ABAC engine (deny-by-default scope intersection) + immutable JSON audit trail
- [ ] **Phase 4 (`v0.4.0`):** Anomaly detection (rate spikes, replay, out-of-scope attempts) + instant revocation kill switch
- [ ] **Phase 5 (`v0.5.0`):** React + Vite + Tailwind monitoring dashboard + live free LLM agent demo (Groq)
- [ ] **Phase 6 (`v1.0.0`):** Okta/Auth0 & Microsoft Entra ID adapters, Terraform module, M.Tech evaluation benchmarks, live deployment

---

## Documentation
- [Architecture Decision Records (ADRs)](docs/DECISIONS.md)
- [Senior IAM Architect Interview Q&A](docs/INTERVIEW_QA.md)
- [STRIDE Threat Model](docs/THREAT_MODEL.md)
- [Changelog](CHANGELOG.md)

## License
MIT License — free to learn from, fork, and deploy.

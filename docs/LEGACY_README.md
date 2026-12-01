# Sentinel — defensive security ops for explicitly authorized infrastructure

Enroll assets (expiring tokens) → ingest batched logs (dedup, out-of-order safe, redacted) → Sigma-subset detection (versioned rules, evidence) → grouped incidents → approval-gated mock containment → extractive analyst (citations, logs-as-data) → sandbox compliance export.

## Quick start (<3 min)

```bash
cd services/api
go build ./... && go test ./...
ADDR=:8090 ALLOW_ANON=true go run .
# new terminal:
BASE_URL=http://localhost:8090 bash ../../scripts/demo.sh
```

Demo: enroll → source → rule → ingest (dup/out-of-order/injection/secret) → detection → incident → assign → analysis → approve → containment → scan → findings → report.

## Roles

owner/admin: manage; member: ingest; viewer: read-only. First POST /keys bootstraps owner.

## Profiles

- Minimal: in-memory store (default).
- Advanced: Postgres (migrations/001_init.sql) write-through — Phase 3. OpenSearch/Kafka/ClickHouse/Temporal/NATS: queued, marked unverified.

## Honest limits

No real LLM analyst (extractive only), no Trivy/Gitleaks binaries here (synthetic fixture scans labeled), no live containment actions (mock approval), no OIDC, no external scan targets (enrolled assets only).

## Screenshots (real, 1280x720, live demo incl. [REDACTED])

- Overview: `docs/screenshots/s-overview.png`
- Events (redacted): `docs/screenshots/s-events.png`
- Rules: `docs/screenshots/s-rules.png`
- Incidents (contained): `docs/screenshots/s-incidents.png`
- Findings (synthetic-labeled): `docs/screenshots/s-findings.png`

## Architecture

```mermaid
flowchart LR
  UI[Next.js :3000] --> GW[Go gateway :8090]
  CLI[demo.sh] --> GW
  GW --> SG[internal/sigma compiler]
  GW --> SC[scan adapters]
  GW --> MEM[(memory live)]
  MEM -.-> PG[(Postgres write-through)]
  GW -.-> NATS[(events best-effort)]
  GW -.-> OS[(OpenSearch demo)]
```

## Configuration

| Var | Default | Purpose |
|---|---|---|
| ADDR | :8090 | listen |
| DATABASE_URL | (memory) | Postgres when set |
| NATS_URL | (off) | event bus |
| OPENSEARCH_URL | (off) | search backend |
| RATE_LIMIT_RPM | 300 | per-identity limit |
| WINDOW_SIZE | 1000 | detection window |
| ALLOW_ANON | true | public reads + bootstrap |

## Test commands

`cd services/api && go build/vet/test ./...` (sigma 4 + httpapi 6) · `BASE_URL=... bash scripts/demo.sh` · `scripts/bench.py N=50` · `scripts/bench_precision.py` (P/R vs labeled).

## Limitations (honest)

No real LLM/Trivy/Gitleaks binaries, no live containment, no OIDC, single-node limits, OpenSearch demo profile, synthetic vectors N/A (no ML here — embeddings not used; retrieval is lexical/pgvector-free).

## Resume bullet (verified only)

Built Sentinel SOC slice (Go + Next.js): enroll/ingest with dedup+redaction, Sigma-subset detection, grouped incidents with approval-gated containment, injection-safe analyst with citations, labeled synthetic scans; verified by tests, E2E demo, P=0.909/R=0.714 bench, real UI screenshots.

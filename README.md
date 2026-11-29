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

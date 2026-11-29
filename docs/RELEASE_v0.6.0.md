# Release v0.6.0 — Sentinel (2026-11-29)

Defensive SOC slice: inventory → ingestion (dedup/redact) → Sigma-subset detection → grouped incidents + approval-gated mock containment → extractive analyst (citations) → enrolled-only scans → evidence-mapped reports.

## Verify

- `cd services/api && go build/vet/test ./...` green (sigma 4 + httpapi 6 incl. roles, guardrails, E2E).
- `BASE_URL=... bash scripts/demo.sh` → DEMO_OK (accepted 2/dup 1/dead 2, contained-mock, synthetic findings).
- Precision/recall vs fixtures/labeled.jsonl (N=21): P=0.909 R=0.714 F1=0.800 — case-sensitivity misses + substring FP documented, not tuned.
- Bench N=50 ingest: p50 0.46ms p95 0.65ms (docs/evidence/bench-sentinel.json).
- Web: tsc clean, build ok (/, /events, /rules, /incidents, /findings); 5 real screenshots docs/screenshots/s-*.png (live demo incl. [REDACTED]).
- PG: 001 18 CREATEs → 15 tables; write-through + restart durable; server-image pg_dump 16KB/33 entries.

## Deploy

Minimal: single Go binary. Advanced: `docker-compose -f infra/docker-compose.yml up -d` + DATABASE_URL; NATS_URL; OPENSEARCH_URL (single-node demo, security disabled).

## Honest limits

No real LLM analyst, no Trivy/Gitleaks binaries, no live containment, no OIDC, no Rust agent/Kafka/ClickHouse, OpenSearch demo profile only, single-node rate limit, video = 90s script not a file.

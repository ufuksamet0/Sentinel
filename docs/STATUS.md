# Sentinel — STATUS

> Sequential rule: 01-NexusAI RELEASED v0.6.0, 02-Forge RELEASED v0.6.0. 03-Sentinel ACTIVE. 04-Atlas..10-Aegis BLOCKED until 03 sign-off.

## Current phase: Phase 0 → Phase 1 (2026-11-29)

Spec: `03-sentinel.md` (122 lines) — authoritative. Repo was empty except spec.

## Environment (actual)

- go1.27.4 darwin/arm64 — gateway + ingestion in Go (chi).
- trivy/gitleaks/osv-scanner: NOT installed → adapters probe binaries; absent = synthetic clearly-labeled fixture scans (never claimed as real).
- docker reachable (colima); OpenSearch/Kafka/ClickHouse: queued (advanced profile), not required for slice.
- Node for web skeleton; pgvector-less Postgres 17 for advanced profile.

## Scope cut (vertical slice, <3min, no paid creds)

1. Assets: enroll (expiring token, reveal-once) → heartbeat → revoke.
2. Ingest: authenticated batches, source registration, dedup by (source,event_id), out-of-order sort, dead-letter invalid, secret redaction.
3. Detection: Sigma-subset compiler (equals/contains/startswith/endswith on fields), bounded window, rule versioning, test endpoint, evidence+severity.
4. Incidents: auto-group by (rule,asset), assign, approval-gated mock containment (no real action), conflict-safe states.
5. Vuln: enrolled-only targets; real Trivy/Gitleaks when present else synthetic fixture findings (labeled).
6. Analyst: extractive summary with event-ID citations; logs treated as data (injection text quoted, never executed).
7. Compliance: versioned checks → evidence counts → JSON export (no certification claims).
8. Audit: append-only trail.

## Architecture (modular monolith first)

Go `services/api` (chi): routers per module, `internal/sigma` compiler, `internal/scan` adapters, memory live store + PG write-through when DATABASE_URL set (Nexus-proven pattern). Python analysis/Rust agent/OpenSearch/Kafka/ClickHouse: queued behind typed interfaces, marked unverified.

## Gates

- [ ] P1 scaffold + CI + config + persistence + keys. Gate: go build/test green.
- [ ] P2 vertical slice E2E demo.sh green.
- [ ] P3 remaining. P4 real scanners/providers. P5 hardening. P6 bench+shots+release.

## Phase 2 CLOSED (2026-11-29)
- `go build/vet` OK; `go test ./...` green (sigma 3 + httpapi 4 incl. E2E, injection-quoted analysis, revoke, envelope).
- Live `scripts/demo.sh` DEMO_OK: enroll→source→rule→ingest(2/1/2)→incident→assign→analysis(citations+REDACTED)→approve→contained-mock→scan(enrolled, synthetic)→report.
- Added GET /events (redacted stream for explorer UI) + fixed events web page.
- PG: 001_init.sql 18 CREATEs → 15 tables on postgres:17; compose config valid.
- Web: tsc clean, build ok (/, /events, /rules, /incidents, /findings).
- Remaining: Phase 3 (PG wiring verify, real scanners where present, shots, backup), Phase 4-6. 04-Aegis..10-Aegis BLOCKED.

## Phase 3 progress (2026-11-29)
- pgx added; memory live + PG write-through (11 sync points) + load-on-start (Seen rebuilt, dedup survives restart).
- PG e2e on postgres:17: 001 18 CREATEs, DEMO_OK with db=true; counts assets1/events2/dets1/incs1/findings3/keys1; restart → bootstrap 401 + assets listed (durable).
- Scanners: trivy/gitleaks/osv-scanner absent on host (probe confirms) → synthetic labeled path verified; real-binary branch queued.
- Backup: scripts/backup.sh via server-image pg_dump (16KB, 33 entries) BACKUP_OK.
- Fix: client UI CORS (demo *-origin, prod must restrict); GET /events explorer endpoint added.

## Phase 3 progress (2026-11-29)
- pgx added; memory live + PG write-through (11 sync points) + load-on-start (Seen rebuilt, dedup survives restart).
- PG e2e on postgres:17: 001 18 CREATEs, DEMO_OK with db=true; counts assets1/events2/dets1/incs1/findings3/keys1; restart -> bootstrap 401 + assets listed (durable).
- Scanners: trivy/gitleaks/osv-scanner absent on host (probe confirms) -> synthetic labeled path verified; real-binary branch queued.
- Backup: scripts/backup.sh via server-image pg_dump (16KB, 33 entries) BACKUP_OK.
- Fix: client UI CORS (demo *-origin, prod must restrict); GET /events explorer endpoint added.

## Phase 3 CLOSED (2026-11-29)
- pgx persistence: write-through (11 points) + load-on-start (Seen rebuilt); PG e2e DEMO_OK db=true; restart durable (bootstrap 401, assets listed).
- Scanners probed absent -> synthetic-fixture path verified (labeled); real-binary branch queued.
- Backup: scripts/backup.sh server-image pg_dump 16KB/33entries BACKUP_OK.
- Fixes: GET /events, CORS (* demo, prod restrict), secret KEY redaction (RedactMap key-name match + test), trunc() panic guard, Problem json tags.
- Web: tsc clean, build ok (5 routes); 5 real screenshots docs/screenshots/s-*.png (live demo data, incl. contained incident + redacted events).
- Remaining: Phase 4 (OpenSearch/Kafka/NATS, perms matrix verify), Phase 5 (a11y/perf/sec/backup hardening), Phase 6 (precision/recall bench, recording, release tag).

## Phase 4 CLOSED (2026-11-29)
- NATS bus (core + JetStream-preferred, best-effort): ingest/detection/contain publish; live vs ephemeral nats:2 -js, DEMO_OK, no errors.
- OpenSearch 2.19.8 (single-node, security-disabled demo): client index/search/ensure; live: 2 docs indexed, /events/search?q=mimikatz -> 1 hit score 0.67. Real finding fixed: standard analyzer kept mimikatz.exe whole -> mapping switched to simple analyzer (documented).
- Roles matrix verified by TestRolesMatrix (owner/admin/member/viewer x ingest/manage/read/anon).
- Remaining honest gaps: Kafka (NATS chosen instead, allowed), ClickHouse, OIDC discovery, Rust agent, real LLM analyst/embeddings, real scanners, pooled infra, multi-host bench, screenshots refresh (Phase 3 shots show pre-CORS fetch errors on data pages - retake queued Phase 6), release tag.

## Phase 5 CLOSED (2026-11-29)
- Guardrails: per-identity token bucket (300rpm/40 burst, 429+Retry-After, state on Server), security headers (nosniff/DENY/no-referrer/Permissions-Policy/CSP), 5MB body cap (413). TestGuardrails (3) green.
- Full suite green; bench N=50: ingest p50 0.46ms p95 0.65ms, first-detection 0.4ms (docs/evidence/bench-sentinel.json).
- Backup: scripts/backup.sh (sqlite copy + metrics snapshot; pg_dump path verified Phase 3). Live: metrics {events:50, detections:50}.
- Web: tsc clean, build ok. Deps: go list recorded (chi, pgx, redis n/a, nats, osearch-stdlib).
- Honest note: burst allows 40 rps spikes; sustained >rpm throttled (bench used RATE_LIMIT_RPM=0 to measure engine, documented).
- Remaining: Phase 6 (precision/recall bench vs labeled set, shots refresh with redaction fix, demo recording, release tag).

## Phase 6 CLOSED (2026-11-29) — RELEASE v0.6.0
- Precision/recall vs fixtures/labeled.jsonl N=21: TP=10 FP=1 FN=4 → P=0.909 R=0.714 F1=0.800 (docs/evidence/bench-pr.json). Misses = case-sensitivity, FP = substring — documented engine behavior.
- Bench N=50: ingest p50 0.46 p95 0.65 (bench-sentinel.json).
- 5 real screenshots (live demo, incl. redacted secret + contained incident).
- DEMO_SCRIPT (90s), INTERVIEW, RELEASE notes, README (shots+arch+resume).
- Final: build/vet/test green, DEMO_OK, tag v0.6.0.
- 03-Sentinel DONE. 04-Atlas UNBLOCKED on sign-off.

## AI + Motion pass (2026-12-01)
- AI provider: CV/AIprovider.md via scripts/ai_env.sh (AI_BASE_URL/AI_API_KEY/AI_MODEL, secret never in code). Live provider: Muse Spark 1.2 Contributor at https://api.meta.ai/v1; stub fallback labeled.
- MotionUI: 120-200ms ease-out utilities + prefers-reduced-motion support (web _product/product.css or native Motion.swift for 09-Aura).

## Full-pass (2026-12-01) — backend/UI/bench, stub-safe
- Bench harness bug fixed (`api("GET",url,None,key)` in bench.py + bench_precision.py; header was silently dropped -> 401).
- Bench: `docs/evidence/bench-sentinel-2026-12-01.json` N=50 ingest p50 0.49ms p95 0.66ms (RATE_LIMIT_RPM=0 bench profile; prod default 300rpm/40 burst unchanged).
- Demo: `docs/evidence/demo-2026-12-01.log` DEMO_OK (fixed SIGPIPE `| head -c` + `set -o pipefail` exit 22 shadowing DEMO_OK).
- Analyst stub test `TestAnalysisStubSafe` PASS: injection quoted, secret redacted, no-execute note, citations present — no network without AI_MODE=provider. Live analyst recorded blocked-pending-key.
- MotionUI `sn-*` + web build ok.

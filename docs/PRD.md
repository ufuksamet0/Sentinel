# PRD — Sentinel
Mission: defensive SOC for explicitly authorized infra. Users: technical evaluators, early adopters.
Demo (<3min, no paid creds): enroll → ingest (dup/ooo/injection/secret) → detect → incident → analysis (citations) → approval-gated containment → scan → sandbox report.
Functional now: inventory+tokens, ingestion dedup/dead-letter/redaction, Sigma-subset + versioning + test, auto-grouped incidents + approvals, enrolled-only scans (synthetic labeled), extractive analyst, evidence-mapped assessments.
Deferred: real Trivy/Gitleaks binaries (adapter probes), LLM judge, OpenSearch/Kafka/ClickHouse/NATS, Rust agent, OIDC. Licenses: Go BSD-3, chi MIT, Next.js MIT, Postgres Licence.

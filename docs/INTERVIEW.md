# Interview Q bank — Sentinel

1. How do you deduplicate without losing alerts? ((source,event_id) Seen set; dup counted not reprocessed; detection only on new.)
2. Out-of-order events? (store ts; detection window sorted by ts; bounded WindowSize.)
3. Sigma subset vs full engine? (compile equals/contains/starts/ends/list-OR; unsupported ops rejected 422 — never silently emulated; versioned on change.)
4. Why is log text quoted in analysis? (Untrusted input threat model: injection strings cited as data, redacted, never executed; no tool calls from logs.)
5. Secret handling? (Tokens hashed, reveal-once, TTL; RedactMap on ingest + key-name redaction; verified by live screenshot.)
6. Containment safety? (Approval gate: 202 pending → explicit approve → mock-contained; conflict states pause runs.)
7. Scans without Trivy/Gitleaks binaries? (Adapter probes PATH; absent → synthetic-fixture labeled findings; enrolled-targets-only enforced.)
8. OpenSearch role? (Best-effort index + /events/search; analyzer fixed after finding standard tokenizes mimikatz.exe whole; PG remains source of truth.)

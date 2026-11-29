# DATA_MODEL — Sentinel. DDL migrations/001_init.sql mirrors store/memory.go.
assets 1—N enrollments/sources; events unique (source,event); rules 1—N versions; detections → incidents (rule,asset); scans 1—N findings (synthetic flag); approvals; api_keys (hash unique); audit append-only. UUID-ish TEXT ids, UTC timestamps, indexes on (source,event),(rule,asset,time).

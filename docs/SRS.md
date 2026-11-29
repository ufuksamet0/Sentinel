# SRS — Sentinel (traceable)
- REQ-IN-01 unknown source rejected 404; revoked asset 403; bad creds 401.
- REQ-IN-02 dedup by (source,event_id); invalid → dead-letter; out-of-order sorted in bounded window.
- REQ-DE-01 Sigma subset compile; unsupported op → 422 (never emulated); test endpoint hit counts.
- REQ-IR-01 group (rule,asset) open/assigned; approval required before containment (202 pending → 200 contained-mock).
- REQ-VU-01 scans only enrolled asset ids; uninstalled scanners → synthetic labeled findings.
- REQ-AN-01 extractive summary with event-ID citations; logs quoted+redacted as data.
- REQ-CO-01 evidence mapping; no certification claims.
- REQ-AU-01 append-only audit; keys hashed, reveal-once, revoke enforced.

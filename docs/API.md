# API — Sentinel (:8090, problem-details + X-Request-ID)
| Method/Path | Auth | Codes |
|---|---|---|
| GET /healthz /readyz /metrics | none | 200 |
| POST /keys (bootstrap→owner), GET/DELETE | manage after bootstrap | 201/200/204/401/403 |
| POST /assets/enroll (token reveal-once, TTL), GET /assets | enroll=manage | 201/200 |
| POST /assets/{id}/heartbeat (enroll token|key), POST revoke | token/key | 200/401/403/404 |
| POST /sources | manage | 201/422 |
| POST /ingest/events (dedup/dead/redact) | enroll-token scoped or key | 202/401/403/404 |
| CRUD /rules, POST /rules/test | mutating=manage | 200/201/204/400/404/422 |
| GET/POST /incidents, assign, actions (approval), analysis | actions=manage | 200/201/202/409 |
| POST /scans (enrolled only), GET scans/findings | scan=manage | 201/200/404/422 |
| POST /assessments, GET /reports, GET /audit | assess=manage | 201/200 |

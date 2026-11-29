# Permissions matrix — Sentinel (enforced server-side, tested)

| Endpoint | owner | admin | member | viewer | anon (AllowAnon) |
|---|---|---|---|---|---|
| GET /healthz /readyz /metrics, GET /reports | y | y | y | y | y |
| POST /keys (bootstrap→owner), GET/DELETE | manage (bootstrap 1st) | manage | 403 | 403 | 401 |
| POST /assets/enroll, /sources, DELETE /keys | manage | manage | 403 | 403 | 401 |
| POST /assets/{id}/heartbeat | manage/key | manage/key | enroll-token/key | key | 401 |
| POST /assets/{id}/revoke | manage | manage | 403 | 403 | 401 |
| POST /ingest/events | manage/key | manage/key | key or enroll-token | key | 401 |
| GET /rules /incidents /findings /events /audit | key | key | key | key | 401 |
| POST /rules, DELETE /rules | manage | manage | 403 | 403 | 401 |
| POST /rules/test | any key | any key | any key | any key | 401 |
| POST /incidents/{id}/assign|actions|analysis | manage | manage | 403 | 403 | 401 |
| POST /scans | manage | manage | 403 | 403 | 401 |
| POST /assessments | manage | manage | 403 | 403 | 401 |

Auth: X-API-Key (hash, reveal-once, revoke) or enroll token (asset-scoped, TTL) or ADMIN_TOKEN bypass.

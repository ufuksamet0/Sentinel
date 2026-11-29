# RTM — Sentinel (§04/§08 → impl → test → status)
| Inventory enroll/heartbeat/revoke | httpapi assets | E2E | verified |
| Ingest dedup/dead/redact/ooo | handleIngest + TryIngest | E2E counts | verified |
| Detection sigma/versioning/test | sigma.Compile + detect | unit + E2E | verified (subset; unsupported rejected) |
| Incidents group/assign/approve/contain | groupIncident + actions | E2E | verified (mock containment) |
| Scans enrolled-only + synthetic label | scan adapter | E2E 422/201 | verified synthetic; real binaries absent |
| Analyst citations + injection-as-data | handleAnalysis | E2E quote+redact | verified extractive; LLM absent |
| Compliance evidence, no cert claims | assess/reports | demo | verified |
| Audit append-only, keys hash/revoke | store + handlers | revoke test | verified |
| PG persistence | write-through + load + restart | live e2e + counts | verified |
| Backup | server-image pg_dump | 16KB/33 entries | verified |
| CORS demo | *-origin middleware | UI fetch fixed | verified (prod restrict queued) |
| Real scanners/OpenSearch/Kafka/ClickHouse/NATS/Rust/OIDC | — | — | unverified, queued |

| NATS bus | events.Bus | live -js DEMO_OK | verified |
| OpenSearch | osearch + /events/search | live 1 hit | verified demo |
| Roles matrix | PERMISSIONS.md | test | verified |

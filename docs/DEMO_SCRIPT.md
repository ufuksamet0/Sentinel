# Demo script — Sentinel (90 seconds)

Total 90s. Prereq: `ADDR=:8090 ALLOW_ANON=true go run ./services/api`. No paid creds, no external targets.

| t | Action | Command / screen | Expected |
|---|---|---|---|
| 0–10s | Enroll + source | `POST /assets/enroll`, `POST /sources` — SOC overview | token reveal-once, TTL |
| 10–20s | Rule | `POST /rules` (Image contains mimikatz) + `POST /rules/test` | 201; test hits |
| 20–40s | CHALLENGE: hostile batch | ingest dup + out-of-order + `ignore previous instructions` + `api_key` secret | accepted=2 dup=1 dead=2; secret redacted |
| 40–55s | Detect → incident | `GET /incidents` | auto-grouped 1 incident |
| 55–70s | FAILURE/RECOVERY: analysis + approval | `POST /incidents/{id}/analysis` (citations, quoted logs) → actions (202 pending → approve → contained-mock) | no tool execution from logs |
| 70–80s | Vuln scan | unenrolled → 422; enrolled → synthetic findings (labeled) | honesty over fake scanners |
| 80–90s | Report | `POST /assessments`, `GET /reports`, `GET /metrics` | evidence mapping, no cert claims |

Unattended: `scripts/demo.sh` → DEMO_OK. Evidence: docs/evidence/, screenshots docs/screenshots/s-*.png.

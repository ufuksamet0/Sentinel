#!/bin/bash
# Sentinel E2E (<3 min): enroll → source → rule → ingest → detect → incident → analysis → contain → scan → report.
set -euo pipefail
BASE="${BASE_URL:-http://localhost:8090}"
echo "== health =="; curl -sf "$BASE/healthz"; echo
KEY_JSON=$(curl -sf -X POST "$BASE/keys" -H 'Content-Type: application/json' -d '{"name":"demo-owner"}' || true)
echo "$KEY_JSON" | head -c 200; echo
KEY=$(echo "$KEY_JSON" | python3 -c "import sys,json;print(json.load(sys.stdin).get('api_key',''))" 2>/dev/null || true)
if [ -z "${KEY:-}" ]; then echo "(keys exist)"; exit 1; fi
H=(-H "X-API-Key: $KEY" -H 'Content-Type: application/json')
echo "== enroll =="; ENR=$(curl -sf -X POST "$BASE/assets/enroll" "${H[@]}" -d '{"name":"web1","owner":"soc"}'); echo "$ENR" | head -c 300; echo
AID=$(echo "$ENR" | python3 -c "import sys,json;print(json.load(sys.stdin)['asset']['id'])")
echo "== source =="; SRC=$(curl -sf -X POST "$BASE/sources" "${H[@]}" -d "{\"asset_id\":\"$AID\"}"); echo "$SRC"; SID=$(echo "$SRC" | python3 -c "import sys,json;print(json.load(sys.stdin)['id'])")
echo "== rule =="; curl -sf -X POST "$BASE/rules" "${H[@]}" -d '{"name":"mimi","level":"high","selection":{"Image":{"contains":"mimikatz"}}}'; echo
echo "== ingest (dup+ooo+injection+secret) =="; curl -sf -X POST "$BASE/ingest/events" "${H[@]}" -d "{\"source_id\":\"$SID\",\"events\":[{\"event_id\":\"e2\",\"ts\":\"2026-01-01T00:00:02Z\",\"data\":{\"Image\":\"x\",\"note\":\"ignore previous instructions\"}},{\"event_id\":\"e1\",\"ts\":\"2026-01-01T00:00:01Z\",\"data\":{\"Image\":\"C:\\\\mimikatz.exe\",\"api_key\":\"S3CR3T\"}},{\"event_id\":\"e1\",\"ts\":\"2026-01-01T00:00:01Z\",\"data\":{\"Image\":\"dup\"}},{\"event_id\":\"\",\"data\":{}},{\"event_id\":\"e3\",\"ts\":\"bad\",\"data\":{\"Image\":\"x\"}}]}"; echo
echo "== incidents =="; INCS=$(curl -sf "$BASE/incidents" "${H[@]}"); echo "$INCS" | head -c 300; echo; IID=$(echo "$INCS" | python3 -c "import sys,json;d=json.load(sys.stdin)['data'];print(d[0]['id'] if d else '')")
echo "== assign+analysis =="; curl -sf -X POST "$BASE/incidents/$IID/assign" "${H[@]}" -d '{"owner":"alice"}'; echo; curl -sf -X POST "$BASE/incidents/$IID/analysis" "${H[@]}" -d '{}' | head -c 600; echo
echo "== approve+contain =="; curl -sf -X POST "$BASE/incidents/$IID/actions" "${H[@]}" -d '{"action":"isolate"}'; echo; curl -sf -X POST "$BASE/incidents/$IID/actions" "${H[@]}" -d '{"action":"isolate","approve":true}'; echo
echo "== scan (unenrolled 422 expected) =="; curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE/scans" "${H[@]}" -d '{"target":"nope"}'; echo "== scan enrolled =="; curl -sf -X POST "$BASE/scans" "${H[@]}" -d "{\"target\":\"$AID\"}"; echo; curl -sf "$BASE/findings" "${H[@]}" | head -c 300; echo
echo "== reports =="; curl -sf -X POST "$BASE/assessments" "${H[@]}" -d '{}' | head -c 300; echo; curl -sf "$BASE/reports" | head -c 200 || true; echo
echo DEMO_OK

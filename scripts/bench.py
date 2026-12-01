#!/usr/bin/env python3
"""Reproducible bench: ingest throughput + detection latency + search latency."""
import json, os, sys, tempfile, time, urllib.request, subprocess

BASE = os.environ.get("BASE_URL", "http://localhost:8090")
N = int(os.environ.get("N", "50"))
OUT = os.environ.get("OUT", "docs/evidence/bench-sentinel.json")

def api(method, path, body=None, key=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    if key:
        h["X-API-Key"] = key
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

urllib.request.urlopen(BASE + "/healthz", timeout=10).read()
key = api("POST", "/keys", {"name": "bench"})["api_key"]
H = key
repo = tempfile.mkdtemp()
api("POST", "/assets/enroll", {"name": "bench", "owner": "b"}, H)
proj_assets = api("GET", "/assets", None, H)["data"]
aid = proj_assets[0]["id"]
src = api("POST", "/sources", {"asset_id": aid}, H)["id"]
api("POST", "/rules", {"name": "bench", "level": "high", "selection": {"Image": {"contains": "bench"}}}, H)

def pct(ts, p):
    import math
    ts = sorted(ts)
    k = max(0, min(len(ts) - 1, math.ceil(p / 100 * len(ts)) - 1))
    return round(ts[k], 2)

ing, det = [], []
for i in range(N):
    ev = f"be{i}"
    t0 = time.perf_counter()
    r = api("POST", "/ingest/events", {"source_id": src, "events": [{"event_id": ev, "ts": "2026-01-01T00:00:01Z", "data": {"Image": "bench.exe"}}]}, H)
    ing.append((time.perf_counter() - t0) * 1000)
    assert r["accepted"] == 1, r
t1 = time.perf_counter()
hits = None
for _ in range(60):
    d = api("GET", "/incidents", None, H)["data"]
    if d:
        break
    time.sleep(0.5)
det_ms = (time.perf_counter() - t1) * 1000
out = {"n": N, "ingest_p50_ms": pct(ing, 50), "ingest_p95_ms": pct(ing, 95),
       "detect_first_ms": round(det_ms, 1), "incidents": len(d)}
os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
json.dump(out, open(OUT, "w"), indent=2)
print(json.dumps(out))
print("bench:", OUT)
sys.exit(0 if out["incidents"] >= 1 else 1)

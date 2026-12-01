#!/usr/bin/env python3
"""Precision/recall vs labeled synthetic fixture (fixtures/labeled.jsonl).
Rules: {Image contains mimikatz} + {EventID == 4688}. Honest synthetic eval."""
import json, os, sys, urllib.request

BASE = os.environ.get("BASE_URL", "http://localhost:8090")
OUT = os.environ.get("OUT", "docs/evidence/bench-pr.json")
FIX = os.environ.get("FIX", "fixtures/labeled.jsonl")

def api(method, path, body=None, key=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    if key:
        h["X-API-Key"] = key
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

urllib.request.urlopen(BASE + "/healthz", timeout=10).read()
key = api("POST", "/keys", {"name": "bench-pr"})["api_key"]
enr = api("POST", "/assets/enroll", {"name": "pr1", "owner": "b"}, key)
aid = enr["asset"]["id"]
src = api("POST", "/sources", {"asset_id": aid}, key)["id"]
api("POST", "/rules", {"name": "mimi", "level": "high", "selection": {"Image": {"contains": "mimikatz"}}}, key)
api("POST", "/rules", {"name": "e4688", "level": "medium", "selection": {"EventID": "4688"}}, key)

cases = [json.loads(l) for l in open(FIX) if l.strip()]
evs = [{"event_id": c["event_id"], "ts": "2026-01-01T00:00:01Z", "data": c["data"]} for c in cases]
api("POST", "/ingest/events", {"source_id": src, "events": evs}, key)
dets = set()
import time
for _ in range(30):
    inc = api("GET", "/incidents", None, key)["data"]
    if inc:
        break
    time.sleep(0.5)
# detections carry event ids via analysis of the incident
iid = inc[0]["id"]
cited = set()
for i in inc:
    an = api("POST", f"/incidents/{i['id']}/analysis", {}, key)
    cited.update(an["citations"])
# map citations (detection event ids are internal ev_* ids, not source event_ids) -> resolve via events list
evmap = {}
for e in api("GET", "/events?limit=100", None, key)["data"]:
    evmap[e["id"]] = e["event_id"]
flagged = {evmap.get(c, "?") for c in cited}
tp = fp = fn = 0
for c in cases:
    lbl, eid = c["label"], c["event_id"]
    if lbl == 1 and eid in flagged:
        tp += 1
    elif lbl == 1:
        fn += 1
    elif eid in flagged:
        fp += 1
prec = tp / (tp + fp) if tp + fp else 0.0
rec = tp / (tp + fn) if tp + fn else 0.0
f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
out = {"n": len(cases), "tp": tp, "fp": fp, "fn": fn,
       "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
       "note": "synthetic fixture; case-sensitive contains misses (MIMIKATZ variants), substring FP (notmimikatz-tool) — real engine behavior, not tuned away"}
os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
json.dump(out, open(OUT, "w"), indent=2)
print(json.dumps(out))
print("pr:", OUT)

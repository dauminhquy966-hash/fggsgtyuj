#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase31: confirm the second caiji endpoint (jiaoyiyou) also decompresses brotli
responses (CVE-2026-111497 fetch path entry #2). Read-only, via Clash, 1.5s spacing."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p31_jiaoyiyou_br_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15", "admin_token.txt"), encoding="utf-8").read().strip()

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "steps": []}

def call(name, path, body):
    r = bc.send("POST", path, token=admin, json_body=body, proxy=PROXY, timeout=40)
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        j = raw[:400].decode("utf-8", "replace")
    rec = {"name": name, "path": path, "body": body, "status": r.get("status"), "ms": r.get("ms"), "resp": j}
    log["steps"].append(rec)
    print(name, "->", r.get("status"), r.get("ms"), "ms |", json.dumps(j, ensure_ascii=False)[:300], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)

call("jiaoyiyou_json_control", "/api/caiji/jiaoyiyou", {"url": "https://httpbin.org/json"})
call("jiaoyiyou_brotli", "/api/caiji/jiaoyiyou", {"url": "https://httpbin.org/brotli"})
print("saved", OUT)

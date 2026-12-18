#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase24: verify the 3 non-bundle GET hits (pangxie/list, panzhi/list, user/info) across anon/low/admin."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
OUT = os.path.join(EV, "p24_verify_hits_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
def tok(p): return open(os.path.join(ROOT, p), encoding="utf-8").read().strip()
admin, low = tok("phase15/admin_token.txt"), tok("phase19/token_xk5520_p19.txt")

def summarize(path, r):
    raw = r.get("body") or b""
    out = {"status": r.get("status"), "len": len(raw), "ms": r.get("ms"), "error": r.get("error")}
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        out["text"] = raw[:200].decode("utf-8", "replace"); return out
    out["code"] = j.get("code"); out["msg"] = j.get("msg")
    d = j.get("data")
    if isinstance(d, list):
        out["data_type"] = "list"; out["n"] = len(d)
        out["ids"] = [x.get("id") for x in d[:12] if isinstance(x, dict)]
        if d and isinstance(d[0], dict): out["keys"] = sorted(d[0].keys())
    elif isinstance(d, dict):
        out["data_type"] = "dict"; out["keys"] = sorted(d.keys())[:25]
        if "list" in d and isinstance(d["list"], list):
            out["n"] = len(d["list"])
        out["account"] = d.get("account") or d.get("username") or d.get("agentAccount")
        out["role"] = d.get("role")
    else:
        out["data"] = d
    return out

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "probes": []}
def probe(name, path, token=None):
    r = bc.send("GET", path, token=token, proxy=PROXY, timeout=25)
    s = summarize(path, r)
    log["probes"].append({"name": name, "path": path, "as": "admin" if token == admin else ("low" if token == low else "anon"), **s})
    print(name, json.dumps(s, ensure_ascii=False)[:600], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)

for route in ["/api/pangxie/list", "/api/panzhi/list", "/api/user/info"]:
    probe("anon " + route, route, None)
    probe("low " + route, route, low)
    probe("admin " + route, route, admin)

# user/info IDOR-style probes with low token (own account is @xk5520)
for q in ["?id=7", "?account=kftzc", "?username=kftzc", "?uid=95c9bae6-c5c6-9efc-e2df-3d2d69b81282"]:
    probe("low /api/user/info" + q, "/api/user/info" + q, low)

print("saved", OUT)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase24 baseline: read-only GETs through Clash proxy to confirm state of the bbr line."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)

def tok(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read().strip()

def brief(r, limit=400):
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        j = None
    return {"status": r.get("status"), "len": len(raw), "ms": r.get("ms"),
            "error": r.get("error"), "json": j if j is not None else raw[:limit].decode("utf-8", "replace")}

admin = tok("phase15/admin_token.txt")
low = tok("phase19/token_xk5520_p19.txt")
checks = [
    ("root", "GET", "/", None, None),
    ("me_admin", "GET", "/api/auth/me", admin, None),
    ("me_low", "GET", "/api/auth/me", low, None),
    ("vapid_key", "GET", "/api/push/vapid-key", None, None),
    ("settings_admin", "GET", "/api/settings", admin, None),
]
out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "results": {}}
for name, method, path, token, body in checks:
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=30)
    b = brief(r)
    if name == "settings_admin" and isinstance(b.get("json"), dict):
        d = b["json"].get("data")
        if isinstance(d, dict):
            b["json"] = {"keys": sorted(d.keys()), "has_vapid_private_key": "vapid_private_key" in d}
    out["results"][name] = b
    print(name, json.dumps(b, ensure_ascii=False)[:500], flush=True)
    time.sleep(1.2)
p = os.path.join(EV, "p24_baseline_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
json.dump(out, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved", p)

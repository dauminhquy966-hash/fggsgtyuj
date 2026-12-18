#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25 probe 1: read renew/packages + renew/user-info, then probe hidden POST /api/user/renew with low token (balance=0)."""
import json, os, sys, time
ROOT = os.path.abspath('.')
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
def tok(p): return open(os.path.join(ROOT, p), encoding="utf-8").read().strip()
low = tok("phase19/token_xk5520_p19.txt")
EV = os.path.join(ROOT, "phase25", "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_renew_probe_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "steps": []}
def call(name, method, path, token=low, body=None):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=25)
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:400].decode("utf-8", "replace")
    rec = {"name": name, "method": method, "path": path, "body": body, "status": r.get("status"), "resp": j}
    log["steps"].append(rec)
    print(name, "->", r.get("status"), json.dumps(j, ensure_ascii=False)[:600], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)
    return j

pk = call("renew_packages", "GET", "/api/renew/packages")
call("renew_user_info", "GET", "/api/renew/user-info")
# extract package ids if any
ids = []
if isinstance(pk, dict):
    d = pk.get("data")
    if isinstance(d, list):
        for x in d[:5]:
            if isinstance(x, dict) and x.get("id") is not None: ids.append(x.get("id"))
    elif isinstance(d, dict):
        for k in ("list", "packages", "items"):
            if isinstance(d.get(k), list):
                for x in d[k][:5]:
                    if isinstance(x, dict) and x.get("id") is not None: ids.append(x.get("id"))
print("package ids:", ids, flush=True)
for pid in ids[:3]:
    call("user_renew_pkg_%s" % pid, "POST", "/api/user/renew", body={"packageId": pid})
    call("user_renew_pkg_%s_planId" % pid, "POST", "/api/user/renew", body={"id": pid})
print("saved", OUT)

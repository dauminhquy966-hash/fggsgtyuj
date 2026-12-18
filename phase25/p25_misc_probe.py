#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25 misc: low-priv settings read; upload-remote-image svg content-type acceptance."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_misc_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "steps": []}
def call(name, method, path, token, body=None, show=400):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=30)
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:show].decode("utf-8", "replace")
    who = "admin" if token == admin else ("low" if token == low else "anon")
    log["steps"].append({"name": name, "as": who, "method": method, "path": path, "body": body, "status": r.get("status"), "resp": j})
    print("[%s] %s %s -> %s %s" % (who, method, path, r.get("status"), json.dumps(j, ensure_ascii=False)[:show]), flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)
    return j, r

call("low_settings", "GET", "/api/settings", low)
call("low_my_permissions", "GET", "/api/admin/users/my-permissions", low)
# upload-remote-image with Content-Type image/svg+xml
j, r = call("upload_remote_svg_ct", "POST", "/api/order/upload-remote-image", admin,
            {"url": "https://httpbin.org/response-headers?Content-Type=image/svg%2Bxml"})
print("saved", OUT)

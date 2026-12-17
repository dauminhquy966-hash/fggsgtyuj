#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase14a: meeting-app config/generate surface with a self-created meeting (low-priv token)."""
import json, os, sys, time, base64
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody, BASE
P = "http://127.0.0.1:7897"
T = open(os.path.join(HERE, "token_p14.txt"), encoding="utf-8").read().strip()
out = []
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")

def call(tag, method, path, token=None, body=None, form=None, files=None, gap=1.3, timeout=40, limit=1500):
    r = send(method, path, token=token, json_body=body, form=form, files=files, proxy=P, timeout=timeout)
    j = jbody(r, limit)
    rec = {"tag": tag, "method": method, "path": path, "auth": bool(token), "status": r.get("status"),
           "ms": r.get("ms"), "body": j, "headers": {k: v for k, v in (r.get("headers") or {}).items()
           if k.lower() in ("content-type", "content-disposition", "server", "location")}}
    out.append(rec)
    print(tag, r.get("status"), "ms=%s" % r.get("ms"), json.dumps(j, ensure_ascii=False)[:420], flush=True)
    if gap:
        time.sleep(gap)
    return r, j

# 1) create own meeting
_, j = call("meeting_create", "POST", "/api/meeting/create", token=T, body={"password": "4826"})
d = (j or {}).get("data") or {}
mid = d.get("meetingId") or d.get("roomId") or d.get("id")
print("meetingId:", mid, "keys:", list(d.keys()), flush=True)
out.append({"meetingId": mid})

if mid:
    call("status_before", "GET", "/api/meeting-app/status/" + str(mid), token=T)
    call("config_get", "GET", "/api/meeting-app/config", token=T)
    # 2) benign config: random appName
    rname = "p14" + "".join(chr(97 + (ord(c) % 26)) for c in os.urandom(4).hex())
    print("benign appName:", rname, flush=True)
    call("config_post_benign", "POST", "/api/meeting-app/config", token=T,
         form={"meetingId": str(mid), "appName": rname, "version": "1.0", "origin": BASE},
         files=[("icon", "p14icon.png", "image/png", PNG)])
    call("status_after_config", "GET", "/api/meeting-app/status/" + str(mid), token=T)
    # 3) trigger build (async), then poll
    r, j = call("generate_benign", "POST", "/api/meeting-app/generate", token=T, body={"meetingId": str(mid)}, timeout=60)
    for i in range(6):
        time.sleep(5)
        r2, j2 = call("status_poll_%d" % (i + 1), "GET", "/api/meeting-app/status/" + str(mid), token=T, gap=0.5)
        dd = (j2 or {}).get("data") or {}
        st = dd.get("status")
        if st in ("success", "failed", "error"):
            print("build finished:", st, "log:", str(dd.get("buildLog"))[:1500], flush=True)
            break

json.dump(out, open(os.path.join(HERE, "evidence", "p14_meeting_app.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved")

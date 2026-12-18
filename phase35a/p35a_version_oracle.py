#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase35a: live black-box confirmation of the Node version window (20.19.5 - 20.20.2).

3 read-only requests via Clash 7897, 1.6s spacing:
  1) POST /api/auth/login  raw '{bad'      -> expect: Expected property name or '}' in JSON at position 1   (NO line/column suffix => Node 20)
  2) POST /api/auth/login  raw '{"a":1'    -> expect: Expected ',' or '}' after property value in JSON at position 6
  3) POST /api/caiji/xianyu {url: rbndr :22} (admin) -> expect: ... reason: Parse Error: Expected HTTP/, RTSP/ or ICE/  (=> Node 20 >= 20.19.5 / llhttp 9.3.x)
No writes, no Brotli payloads.
"""
import json, os, sys, time, urllib.request, urllib.error, ssl

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
BASE = bc.BASE
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p35a_oracle_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15", "admin_token.txt"), encoding="utf-8").read().strip()

def raw_post(path, raw, token=None, timeout=40):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"https": PROXY, "http": PROXY}),
                                     urllib.request.HTTPSHandler(context=ctx))
    h = {"User-Agent": bc.UA, "Content-Type": "application/json", "Accept": "application/json, text/plain, */*", "Origin": BASE}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=raw.encode("utf-8"), headers=h, method="POST")
    t0 = time.time()
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), int((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), int((time.time() - t0) * 1000)
    except Exception as e:
        return -1, "%s: %s" % (type(e).__name__, e), int((time.time() - t0) * 1000)

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "steps": []}

def step(name, path, raw, token=None):
    st, body, ms = raw_post(path, raw, token)
    try:
        j = json.loads(body)
    except Exception:
        j = body[:400]
    rec = {"name": name, "path": path, "raw": raw, "status": st, "ms": ms, "resp": j}
    log["steps"].append(rec)
    print(name, "->", st, ms, "ms |", json.dumps(j, ensure_ascii=False)[:300], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.6)
    return rec

r1 = step("json_bad_token", "/api/auth/login", "{bad")
r2 = step("json_unterminated", "/api/auth/login", '{"a":1')
r3 = step("llhttp_rebind_22", "/api/caiji/xianyu", json.dumps({"url": "http://68f89c4b.7f000001.rbndr.us:22/"}), token=admin)

def msg(rec):
    j = rec.get("resp")
    return j.get("msg", "") if isinstance(j, dict) else str(j)

v1 = ("Expected property name or '}' in JSON at position 1" == msg(r1))
v2 = ("Expected ',' or '}' after property value in JSON at position 6" == msg(r2))
v3 = ("Parse Error: Expected HTTP/, RTSP/ or ICE/" in msg(r3))
verdict = {
    "json_no_line_column_suffix": v1 and v2,
    "llhttp_long_message": v3,
    "node_20_x_confirmed": v1 and v2,
    "window_20_19_5_to_20_20_2_confirmed": v1 and v2 and v3,
    "expected": {"r1": "Expected property name or '}' in JSON at position 1",
                 "r2": "Expected ',' or '}' after property value in JSON at position 6",
                 "r3": "request to http://68f89c4b.7f000001.rbndr.us:22/ failed, reason: Parse Error: Expected HTTP/, RTSP/ or ICE/"},
    "observed": {"r1": msg(r1), "r2": msg(r2), "r3": msg(r3)}
}
log["verdict"] = verdict
json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps(verdict, ensure_ascii=False, indent=1))
print("saved", OUT)

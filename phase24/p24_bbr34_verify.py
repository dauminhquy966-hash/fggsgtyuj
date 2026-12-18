#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase24: close BBR-34 open items on bbr line (low-priv access + files/upload whitelist surface).

All requests go through Clash proxy, single-threaded, >=1.2s apart.
Read-only except: 2 tiny records (pangxie/panzhi create) + accepted test uploads (logged to cleanup).
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p24_bbr34_%s.json" % time.strftime("%Y%m%d_%H%M%S"))

def tok(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read().strip()

admin = tok("phase15/admin_token.txt")
low = tok("phase19/token_xk5520_p19.txt")

def brief(r, limit=700):
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        j = None
    return {"status": r.get("status"), "len": len(raw), "ms": r.get("ms"),
            "error": r.get("error"), "body": j if j is not None else raw[:limit].decode("utf-8", "replace")}

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "steps": [], "uploaded": []}
def call(name, method, path, token=None, json_body=None, files=None, headers=None, save=True):
    r = bc.send(method, path, token=token, json_body=json_body, files=files, headers=headers, proxy=PROXY, timeout=30)
    b = brief(r)
    rec = {"name": name, "method": method, "path": path, "as": "low" if token == low else ("admin" if token == admin else "anon"), "resp": b}
    log["steps"].append(rec)
    print(name, json.dumps(b, ensure_ascii=False)[:420], flush=True)
    if save:
        json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.4)
    return r, b

# 1) low-priv reachability of hidden routes (no side-effect bodies)
call("low_user_renew_empty", "POST", "/api/user/renew", low, {})
call("low_files_upload_nofile", "POST", "/api/files/upload", low, {})
call("low_pangxie_create_empty", "POST", "/api/pangxie/create", low, {})
call("low_panzi_create_empty", "POST", "/api/panzhi/create", low, {})
call("anon_push_subscribe_empty", "POST", "/api/push/subscribe", None, {})
call("low_push_subscribe_empty", "POST", "/api/push/subscribe", low, {})

# 2) files/upload extension whitelist probing (low-priv)
exts = ["svg", "js", "json", "xml", "pdf", "htm", "shtml", "css", "csv", "webp"]
for ext in exts:
    fname = "p24probe.%s" % ext
    content = b"p24probe\n"
    r, b = call("upload_%s" % ext, "POST", "/api/files/upload", low,
                files=[("file", fname, "application/octet-stream", content)], save=False)
    if isinstance(b.get("body"), dict) and b["body"].get("code") == 0:
        d = b["body"].get("data") or {}
        url = d.get("url") or d.get("path")
        log["uploaded"].append({"ext": ext, "data": d})
        if url:
            rr = bc.send("GET", url if url.startswith("/") else "/" + url, proxy=PROXY, timeout=30)
            h = rr.get("headers") or {}
            ct = h.get("Content-Type") or h.get("content-type")
            rec = {"name": "get_uploaded_%s" % ext, "url": url, "status": rr.get("status"),
                   "len": len(rr.get("body") or b""), "content_type": ct,
                   "xcto": h.get("X-Content-Type-Options") or h.get("x-content-type-options"),
                   "csp": h.get("Content-Security-Policy") or h.get("content-security-policy"),
                   "disp": h.get("Content-Disposition") or h.get("content-disposition")}
            log["steps"].append(rec)
            print("get_%s" % ext, json.dumps(rec, ensure_ascii=False), flush=True)
            time.sleep(1.4)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

print("saved", OUT)

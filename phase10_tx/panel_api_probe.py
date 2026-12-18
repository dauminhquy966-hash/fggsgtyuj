#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PH10-PANEL-02: txzxkf.com admin gateway (/api/rcs/*) unauthenticated access-control matrix.
Read-only: GET only, no credentials, no login endpoints, single thread, >=1.0s interval.
Run ONLY from VPS 104.248.156.75 (single egress). Output JSON to stdout.
"""
import json
import ssl
import sys
import time
import urllib.request
import urllib.error

HOST = "txzxkf.com"
BASE = "https://%s" % HOST
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
INTERVAL = 1.0

PATHS = [
    ("health", "/api/health"),
    ("epoch", "/api/rcs/data/epoch"),
    ("me", "/api/rcs/me"),
    ("session", "/api/rcs/session"),
    ("lock-state", "/api/rcs/lock-state"),
    ("admins", "/api/rcs/admins"),
    ("agents", "/api/rcs/agents"),
    ("agents-notify-status", "/api/rcs/agents/notify-status"),
    ("assign-options", "/api/rcs/assign/options"),
    ("notify-policy", "/api/rcs/notify/policy"),
    ("links-overview", "/api/rcs/links/overview"),
    ("links-mine", "/api/rcs/links/mine"),
    ("links-requests", "/api/rcs/links/requests"),
    ("links-verify", "/api/rcs/links/verify?code=zzzzzzzz"),
    ("logs", "/api/rcs/logs"),
    ("app-webex", "/api/rcs/app/webex"),
    ("app-stats", "/api/rcs/app/stats"),
    ("stats", "/api/rcs/stats"),
    ("reads", "/api/rcs/reads?limit=1"),
    ("presence", "/api/rcs/presence"),
    ("device-reads", "/api/rcs/device/reads"),
    ("data-counts", "/api/rcs/data/counts"),
    ("netinfo", "/api/rcs/netinfo"),
    ("block-check", "/api/rcs/block-check"),
    ("blocks", "/api/rcs/blocks"),
    ("ref-check", "/api/rcs/ref/check?code=zzzzzzzz"),
    ("privacy-key-get", "/api/rcs/privacy/key"),
]


def fetch(path, headers=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    h = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Referer": BASE + "/mgr-k7v3q9x2tn8w",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }
    if headers:
        h.update(headers)
    req = urllib.request.Request(BASE + path, headers=h, method="GET")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
            body = r.read(4096)
            return r.status, dict(r.headers), body, time.time() - t0
    except urllib.error.HTTPError as e:
        body = e.read(4096)
        return e.code, dict(e.headers), body, time.time() - t0
    except Exception as e:  # noqa
        return -1, {}, ("ERR:%s" % e).encode(), time.time() - t0


def main():
    out = {"host": HOST, "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": []}
    for name, path in PATHS:
        code, hdrs, body, dt = fetch(path)
        text = body.decode("utf-8", "replace")
        rec = {
            "name": name,
            "path": path,
            "status": code,
            "len": len(body),
            "ctype": hdrs.get("Content-Type", ""),
            "elapsed": round(dt, 2),
            "head": text[:200],
        }
        out["results"].append(rec)
        print("%-22s %-42s %s len=%s %.2fs %s" % (name, path, code, len(body), dt, text[:90].replace("\n", " ")), flush=True)
        time.sleep(INTERVAL)
    print("JSON_BEGIN")
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()

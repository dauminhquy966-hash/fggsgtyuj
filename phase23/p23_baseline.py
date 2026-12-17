#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase23 baseline check (read-only, via Clash, low frequency).
Checks: target availability baseline + admin/lowpriv token validity.
No tokens printed. Evidence -> phase23/evidence/baseline_*.json
"""
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "phase4"))
import bbr_client as bc  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, ".."))
PROXY = "http://127.0.0.1:7897"


def tok(p):
    return open(os.path.join(ROOT, p), "r", encoding="utf-8").read().strip()


def brief(res, limit=300):
    raw = res.get("body") or b""
    return {
        "status": res["status"],
        "len": len(raw),
        "md5": hashlib.md5(raw).hexdigest() if raw else None,
        "ms": res.get("ms"),
        "error": res.get("error"),
        "head": raw[:limit].decode("utf-8", "replace"),
    }


def main():
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "checks": {}}
    plan = [
        ("root", "GET", "/", None, None),
        ("health", "GET", "/api/health", None, None),
        ("license_external", "GET", "/api/license/info", None, None),
        ("me_admin", "GET", "/api/auth/me", "phase15/admin_token.txt", None),
        ("me_lowpriv", "GET", "/api/auth/me", "phase19/token_xk5520_p19.txt", None),
        ("settings_admin", "GET", "/api/settings", "phase15/admin_token.txt", None),
    ]
    for name, method, path, tokenfile, body in plan:
        t = tok(tokenfile) if tokenfile else None
        res = bc.send(method, path, token=t, json_body=body, proxy=PROXY, timeout=25)
        b = brief(res)
        b["auth"] = tokenfile or "none"
        out["checks"][name] = b
        print("%-18s status=%s len=%s ms=%s %s" % (name, b["status"], b["len"], b["ms"], (b["error"] or "")[:80]))
        time.sleep(1.2)
    ev = os.path.join(HERE, "evidence", "baseline_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
    with open(ev, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("saved", ev)


if __name__ == "__main__":
    main()

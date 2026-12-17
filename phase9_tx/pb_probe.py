#!/usr/bin/env python3
"""Read-only PocketBase unauthenticated probe corpus.

Usage: pb_probe.py <base_url> <out.json>
Sends only GET/HEAD/OPTIONS plus validation-failing POST bodies (no credentials).
"""
import json
import ssl
import sys
import urllib.request
import urllib.error

BASE = sys.argv[1].rstrip("/")
OUT = sys.argv[2]

PROBES = [
    ("GET", "/api/health", None, {}),
    ("HEAD", "/api/health", None, {}),
    ("OPTIONS", "/api/health", None, {}),
    ("GET", "/api/", None, {}),
    ("GET", "/api/does-not-exist-xyz", None, {}),
    ("GET", "/api/collections", None, {}),
    ("GET", "/api/collections/rcs_users/auth-methods", None, {}),
    ("GET", "/api/collections/nonexistent/auth-methods", None, {}),
    ("GET", "/api/collections/rcs_users/records?perPage=1", None, {}),
    ("GET", "/api/collections/rcs_users/records?perPage=abc", None, {}),
    ("GET", "/api/collections/rcs_users/records?page=0", None, {}),
    ("GET", "/api/collections/rcs_users/records?perPage=9999", None, {}),
    ("GET", "/api/collections/rcs_users/records?perPage=-1", None, {}),
    ("GET", "/api/collections/rcs_users/records?sort=zzz_nofield", None, {}),
    ("GET", "/api/collections/rcs_users/records?filter=%28", None, {}),
    ("GET", "/api/collections/rcs_users/records?filter=zzz_nofield%3D1", None, {}),
    ("GET", "/api/collections/rcs_users/records?filter=%7B%7D", None, {}),
    ("GET", "/api/collections/rcs_users/records/zzzzzzzzzzzzzzz", None, {}),
    ("GET", "/api/collections/nonexistent/records", None, {}),
    ("GET", "/api/collections/nonexistent/records?perPage=1", None, {}),
    ("GET", "/api/realtime", None, {}),
    ("GET", "/api/settings", None, {}),
    ("GET", "/api/logs", None, {}),
    ("POST", "/api/collections/rcs_users/auth-with-password", "{}", {"Content-Type": "application/json"}),
    ("POST", "/api/collections/rcs_users/auth-with-password", "not-json", {"Content-Type": "application/json"}),
    ("POST", "/api/collections/rcs_users/records", "{}", {"Content-Type": "application/json"}),
    ("POST", "/api/collections/rcs_users/records", "not-json", {"Content-Type": "application/json"}),
    ("PATCH", "/api/collections/rcs_users/records/zzzzzzzzzzzzzzz", "{}", {"Content-Type": "application/json"}),
]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

results = []
for method, path, body, headers in PROBES:
    req = urllib.request.Request(BASE + path, data=(body.encode() if body is not None else None), method=method, headers=headers)
    rec = {"method": method, "path": path, "req_body": body}
    try:
        with urllib.request.urlopen(req, timeout=12, context=ctx) as r:
            raw = r.read()
            rec["status"] = r.status
            rec["content_type"] = r.headers.get("Content-Type")
            rec["allow"] = r.headers.get("Allow")
            rec["body"] = raw.decode("utf-8", "replace")[:700]
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["content_type"] = e.headers.get("Content-Type")
        rec["allow"] = e.headers.get("Allow")
        rec["body"] = raw.decode("utf-8", "replace")[:700]
    except Exception as e:
        rec["error"] = repr(e)
    results.append(rec)

with open(OUT, "w", encoding="utf-8") as f:
    json.dump({"base": BASE, "results": results}, f, ensure_ascii=False, indent=1)

for rec in results:
    b = rec.get("body", rec.get("error", ""))
    try:
        parsed = json.loads(b)
        if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
            parsed["data"] = {k: ("<...>" if isinstance(v, dict) else v) for k, v in parsed["data"].items()}
        b = json.dumps(parsed, ensure_ascii=False)
    except Exception:
        b = " ".join(b.split())[:160]
    print(f"{rec['method']} {rec['path']} -> {rec.get('status')} | {b[:260]}")

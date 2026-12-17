#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase11b: anonymous read-only enumeration - order ids 31-60, pangxie/panzhi detail ids 1-10."""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody  # noqa: E402

OUT = os.path.join(HERE, "evidence", "p11_enum2.json")
GAP = 1.2
rows = []
for oid in list(range(31, 61)):
    rows.append(("order", oid, "/api/order/%d" % oid))
for oid in list(range(1, 11)):
    rows.append(("pangxie", oid, "/api/pangxie/detail/%d" % oid))
for oid in list(range(1, 11)):
    rows.append(("panzhi", oid, "/api/panzhi/detail/%d" % oid))

res = []
for kind, oid, path in rows:
    r = send("GET", path, proxy="http://127.0.0.1:7897", timeout=30)
    h = r.get("headers") or {}
    res.append({"kind": kind, "id": oid, "path": path, "status": r.get("status"),
                "len": len(r.get("body") or b""), "ms": r.get("ms"),
                "body": jbody(r, 1500)})
    print(kind, oid, r.get("status"), len(r.get("body") or b""), flush=True)
    time.sleep(GAP)

with open(OUT, "w", encoding="utf-8") as f:
    json.dump(res, f, ensure_ascii=False, indent=1)
print("saved", OUT, flush=True)

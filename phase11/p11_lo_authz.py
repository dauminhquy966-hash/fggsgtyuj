#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase11c: loan-officer update/delete authorization test on SELF-created record only.
Create -> anonymous update -> verify -> anonymous delete -> cleanup. All requests via Clash proxy."""
import json
import os
import random
import string
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody  # noqa: E402

PROXY = "http://127.0.0.1:7897"
T = open(os.path.join(HERE, "token_p11.txt"), encoding="utf-8").read().strip()
R = lambda n=7: "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))
out = []
rec_name = R(7)
new_name = R(8)


def step(tag, method, path, token=None, body=None, gap=1.35):
    r = send(method, path, token=token, json_body=body, proxy=PROXY, timeout=30)
    j = jbody(r, 1200)
    rec = {"tag": tag, "method": method, "path": path, "auth": bool(token), "status": r.get("status"),
           "code": (j or {}).get("code") if isinstance(j, dict) else None,
           "msg": (j or {}).get("msg") if isinstance(j, dict) else None}
    out.append({"tag": tag, "status": r.get("status"), "body": j})
    print(tag, "->", rec["status"], rec["code"], rec["msg"], flush=True)
    time.sleep(gap)
    return r, j


# 1) create own record (try own order productId 5 first, fallback 34)
rec = None
for pid in (5, 34):
    r, j = step("create_pid_%d" % pid, "POST", "/api/loan-officer/create", token=T,
                body={"productId": pid, "officerName": rec_name, "officerAvatar": "", "expiresAt": "2027-03-01T00:00:00"})
    d = (j or {}).get("data") or {}
    if (j or {}).get("code") == 0 and d.get("id"):
        rec = d
        break
if not rec:
    json.dump(out, open(os.path.join(HERE, "evidence", "p11_lo_authz.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("create failed, abort", flush=True)
    sys.exit(1)

oid = rec["id"]
print("created id", oid, "agent", rec.get("agentAccount"), "productId", rec.get("productId"), flush=True)

# 2) anonymous update on the record id
r, j = step("anon_update", "POST", "/api/loan-officer/update",
            body={"id": oid, "officerName": new_name, "officerAvatar": "", "expiresAt": None})
anon_upd = j
# 3) verify with token
r, j = step("auth_get_after_anon_update", "GET", "/api/loan-officer?id=%d" % oid, token=T)
after_name = ((j or {}).get("data") or {}).get("officerName") if isinstance(j, dict) else None
print("officerName after anon update:", after_name, "(wanted", new_name + ")", flush=True)

# 4) anonymous delete attempt
r, j = step("anon_delete", "DELETE", "/api/loan-officer?id=%d" % oid)
# 5) check existence with token
r, j = step("auth_get_after_anon_delete", "GET", "/api/loan-officer?id=%d" % oid, token=T)
exists_after = isinstance(j, dict) and (j or {}).get("code") == 0

# 6) cleanup with token if still exists
if exists_after:
    step("auth_delete_cleanup", "DELETE", "/api/loan-officer?id=%d" % oid, token=T)
    step("auth_get_final", "GET", "/api/loan-officer?id=%d" % oid, token=T)

summary = {"id": oid, "record_name": rec_name, "new_name": new_name,
           "anon_update_effective": after_name == new_name, "still_exists_after_anon_delete": exists_after}
out.append({"summary": summary})
json.dump(out, open(os.path.join(HERE, "evidence", "p11_lo_authz.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps(summary, ensure_ascii=False), flush=True)

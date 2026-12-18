#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: param-route discovery with PUT/DELETE/PATCH on depth-2 subtrees using non-existent id 999999.

Any non-404 (or 404 that is not Express 'Cannot <METHOD>') = route exists with :id param.
Safe: id 999999 does not exist -> business error only, no real data touched.
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_method_enum_%s.jsonl" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()

PREFIXES = [
    "/api/announcement", "/api/caiji", "/api/cardkey", "/api/channel", "/api/chat-page-config",
    "/api/chat-room-product", "/api/chat", "/api/custom-anti-red", "/api/domain", "/api/files",
    "/api/kakou-card", "/api/landing", "/api/license", "/api/loan-officer", "/api/meeting",
    "/api/order", "/api/pangxie", "/api/panzhi", "/api/payment", "/api/phrases", "/api/push",
    "/api/recharge", "/api/redirect", "/api/registerkey", "/api/renew", "/api/settings",
    "/api/user", "/api/zagent", "/api/admin", "/api/auth", "/api/meeting-app", "/api/upload",
]
METHODS = ["PUT", "DELETE", "PATCH"]
hits = 0
with open(OUT, "w", encoding="utf-8") as fd:
    for pre in PREFIXES:
        for m in METHODS:
            path = "%s/999999" % pre
            try:
                r = bc.send(m, path, token=admin, json_body={} if m in ("PUT", "PATCH") else None, proxy=PROXY, timeout=15)
                raw = r.get("body") or b""
                txt = raw[:300].decode("utf-8", "replace")
                st = r.get("status")
                miss = (st == 404 and ("Cannot %s" % m in txt or len(raw) < 200)) or (st == 404 and len(raw) == 548)
                rec = {"path": path, "method": m, "status": st, "len": len(raw), "hit": not miss, "head": txt[:200]}
                fd.write(json.dumps(rec, ensure_ascii=False) + "\n"); fd.flush()
                if not miss:
                    hits += 1
                    print("[HIT]", m, path, st, len(raw), txt[:160].replace("\n", " "), flush=True)
            except Exception as e:
                fd.write(json.dumps({"path": path, "method": m, "err": str(e)[:120]}) + "\n"); fd.flush()
            time.sleep(0.9)
print("done hits=%d -> %s" % (hits, OUT), flush=True)

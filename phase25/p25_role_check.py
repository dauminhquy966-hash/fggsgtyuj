#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: low-priv role-check on mutation routes (param id 999999, non-existent -> no side effect)."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_role_check_%s.jsonl" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()

TARGETS = [
    ("PUT", "/api/announcement/999999"),
    ("DELETE", "/api/announcement/999999"),
    ("DELETE", "/api/cardkey/999999"),
    ("PUT", "/api/chat-room-product/999999"),
    ("DELETE", "/api/chat-room-product/999999"),
    ("PUT", "/api/custom-anti-red/999999"),
    ("DELETE", "/api/custom-anti-red/999999"),
    ("DELETE", "/api/domain/999999"),
    ("DELETE", "/api/registerkey/999999"),
    ("PUT", "/api/admin/users/999999"),
    ("DELETE", "/api/admin/users/999999"),
    ("PUT", "/api/admin/domains/999999"),
    ("DELETE", "/api/admin/domains/999999"),
    ("DELETE", "/api/admin/api-links/999999"),
    ("PUT", "/api/admin/api-links/999999"),
    ("DELETE", "/api/channel/delete/999999"),
    ("DELETE", "/api/custom-anti-red/admin/delete/999999"),
    ("DELETE", "/api/payment/delete/999999"),
    ("PUT", "/api/payment/update/999999"),
    ("DELETE", "/api/chat/session/999999"),
    ("DELETE", "/api/chat/cards/999999"),
    ("PUT", "/api/phrases/999999"),
    ("DELETE", "/api/phrases/999999"),
    ("POST", "/api/kakou-card/reset/999999"),
    ("POST", "/api/recharge/admin/cancel/999999"),
    ("POST", "/api/recharge/admin/confirm/999999"),
    ("POST", "/api/admin/api-links/batch-delete"),
    ("POST", "/api/admin/api-links/batch-refund"),
    ("POST", "/api/cardkey/batch-delete"),
    ("POST", "/api/registerkey/batch-delete"),
]
with open(OUT, "w", encoding="utf-8") as fd:
    for m, path in TARGETS:
        try:
            r = bc.send(m, path, token=low, json_body={} if m in ("PUT", "POST", "PATCH") else None, proxy=PROXY, timeout=15)
            raw = r.get("body") or b""
            txt = raw[:260].decode("utf-8", "replace")
            rec = {"method": m, "path": path, "status": r.get("status"), "len": len(raw), "head": txt[:200]}
            fd.write(json.dumps(rec, ensure_ascii=False) + "\n"); fd.flush()
            flag = "  <<< NON-403" if r.get("status") not in (401, 403) else ""
            print(m, path, "->", r.get("status"), len(raw), txt[:120].replace("\n", " "), flag, flush=True)
        except Exception as e:
            print(m, path, "ERR", str(e)[:100], flush=True)
        time.sleep(1.2)
print("saved", OUT)

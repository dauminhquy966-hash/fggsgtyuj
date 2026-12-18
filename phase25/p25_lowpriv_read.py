#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: low-priv read checks on payment/list, custom-anti-red/list, domain/list, chat/sessions."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_lowpriv_read_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "probes": []}
def probe(name, path, token, limit=1500):
    r = bc.send("GET", path, token=token, proxy=PROXY, timeout=25)
    raw = r.get("body") or b""
    txt = raw[:limit].decode("utf-8", "replace")
    log["probes"].append({"name": name, "path": path, "status": r.get("status"), "len": len(raw), "head": txt[:600]})
    print(name, "->", r.get("status"), len(raw), txt[:500].replace("\n", " "), flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)

probe("low_payment_list", "/api/payment/list", low)
probe("admin_payment_list", "/api/payment/list", admin)
probe("low_custom_anti_red_list", "/api/custom-anti-red/list", low)
probe("low_domain_list", "/api/domain/list", low)
probe("low_chat_cards", "/api/chat/cards", low)
probe("low_phrases", "/api/chat/phrases", low)
print("saved", OUT)

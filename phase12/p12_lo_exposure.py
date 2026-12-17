#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase12c (anonymous, read-only):
1) verify-agent role check for agents observed via BBR-19
2) BBR-16 exposure size: active loan-officer tokens -> sessions count + message count (no content stored)
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody
P = "http://127.0.0.1:7897"
out = {"roles": [], "officers": []}

agents = ["@xk5520", "@SoulmateYolo", "@kftcb", "sb250", "tt11", "mi", "hz", "xm2", "xtbb989", "yu", "Luz", "yuu", "kftzc", "@kftcb", "kftcb", "bbnb886", "keke1", "nsyw"]
for a in agents:
    r = send("GET", "/api/chat/verify-agent?agentAccount=" + a, proxy=P, timeout=30)
    j = jbody(r, 600) or {}
    d = j.get("data") or {}
    rec = {"q": a, "status": r.get("status"), "exists": d.get("exists"), "account": d.get("account"),
           "role": d.get("role"), "isOnline": d.get("isOnline"), "canUseChat": d.get("canUseChat"),
           "isExpired": d.get("isExpired")}
    out["roles"].append(rec)
    print("role", a, "->", d.get("exists"), d.get("account"), d.get("role"), "online", d.get("isOnline"), flush=True)
    time.sleep(1.1)

for pid in (114, 79, 94, 54):
    r = send("GET", "/api/loan-officer/public/by-product?productId=%d" % pid, proxy=P, timeout=30)
    j = jbody(r, 4000) or {}
    d = j.get("data") or {}
    tok = d.get("token")
    rec = {"productId": pid, "status": r.get("status"), "code": j.get("code"), "officerId": d.get("id"),
           "agentAccount": d.get("agentAccount"), "officerName": d.get("officerName"),
           "expiresAt": d.get("expiresAt"), "token_len": len(tok) if tok else 0}
    if tok:
        r2 = send("GET", "/api/loan-officer/sessions?token=" + tok, proxy=P, timeout=30)
        j2 = jbody(r2, 4000) or {}
        sess = j2.get("data") or []
        rec["sessions_code"] = j2.get("code"); rec["sessions_count"] = len(sess) if isinstance(sess, list) else None
        rec["session_keys_sample"] = [s.get("sessionKey") or s.get("sessionId") for s in sess[:3]] if isinstance(sess, list) else None
        msg_counts = []
        if isinstance(sess, list):
            for s in sess[:5]:
                sid = s.get("sessionKey") or s.get("sessionId")
                r3 = send("GET", "/api/loan-officer/messages?token=%s&sessionId=%s&limit=5" % (tok, sid), proxy=P, timeout=30)
                j3 = jbody(r3, 4000) or {}
                md = j3.get("data")
                if isinstance(md, dict):
                    arr = md.get("messages") or md.get("list") or []
                elif isinstance(md, list):
                    arr = md
                else:
                    arr = []
                msg_counts.append({"sid": sid, "code": j3.get("code"), "returned": len(arr)})
                time.sleep(1.1)
        rec["messages_probe"] = msg_counts
    out["officers"].append(rec)
    print("officer", pid, rec.get("officerId"), rec.get("agentAccount"), "sessions", rec.get("sessions_count"),
          "msgs", json.dumps(rec.get("messages_probe"), ensure_ascii=False), flush=True)
    time.sleep(1.2)

json.dump(out, open(os.path.join(HERE, "evidence", "p12_lo_exposure.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: low-priv cross-agent write tests on our synthetic kftzc session pz2026_2ump9uj_kftzc (id 3127)."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_chat_cross2_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
KEY = "pz2026_2ump9uj_kftzc"
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "sessionKey": KEY, "steps": []}
def call(name, method, path, token, body=None):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=25)
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:300].decode("utf-8", "replace")
    who = "admin" if token == admin else ("low" if token == low else "anon")
    log["steps"].append({"name": name, "as": who, "method": method, "path": path, "body": body, "status": r.get("status"), "resp": j})
    print("[%s] %s %s %s -> %s %s" % (who, method, path, json.dumps(body, ensure_ascii=False)[:80] if body else "", r.get("status"), json.dumps(j, ensure_ascii=False)[:220]), flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)

call("low_block_session", "POST", "/api/chat/block-session", low, {"sessionKey": KEY})
call("low_unblock_session", "POST", "/api/chat/unblock-session", low, {"sessionKey": KEY})
call("low_batch_note", "POST", "/api/chat/sessions/batch-note", low, {"sessionKeys": [KEY], "note": "p25test"})
call("low_session_note", "POST", "/api/chat/session/note", low, {"sessionKey": KEY, "note": "p25test"})
call("low_pinned", "POST", "/api/chat/pinned", low, {"agentAccount": "kftzc", "sessionKey": KEY})
call("low_mark_read", "POST", "/api/chat/mark-read", low, {"sessionKey": KEY})
call("low_batch_delete", "POST", "/api/chat/sessions/batch-delete", low, {"sessionKeys": [KEY]})
call("admin_session_check", "GET", "/api/chat/sessions?agentAccount=kftzc", admin)
print("saved", OUT)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: cross-account DELETE test on chat session + chat card using synthetic objects we create."""
import json, os, sys, time, random, string
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_chat_cross_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
tag = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(7))
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "tag": tag, "steps": []}
def call(name, method, path, token=None, body=None, show=400):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=25)
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:show].decode("utf-8", "replace")
    who = "admin" if token == admin else ("low" if token == low else "anon")
    log["steps"].append({"name": name, "as": who, "method": method, "path": path, "body": body, "status": r.get("status"), "resp": j})
    print("[%s] %s %s -> %s %s" % (who, method, path, r.get("status"), json.dumps(j, ensure_ascii=False)[:show]), flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.5)
    return j

# --- chat session: create synthetic session under kftzc via anonymous chat/send ---
cust = "pz2026_" + tag
session = cust + "_kftzc"
call("anon_chat_send", "POST", "/api/chat/send", None,
     {"sessionId": session, "agentAccount": "kftzc", "speakerType": 1, "content": tag, "customerName": cust}, show=300)
js = call("admin_list_sessions", "GET", "/api/chat/sessions?agentAccount=kftzc", admin, show=120)
sid = None
if isinstance(js, dict) and isinstance(js.get("data"), list):
    for s in js["data"]:
        if isinstance(s, dict) and s.get("sessionKey") == session:
            sid = s.get("id"); print("FOUND session id", sid, "keys", sorted(s.keys())[:20], flush=True); break
print("session id:", sid, flush=True)
if sid is not None:
    call("low_delete_session", "DELETE", "/api/chat/session/%s" % sid, low, show=300)
    js2 = call("admin_list_sessions_after", "GET", "/api/chat/sessions?agentAccount=kftzc", admin, show=100)
    still = False
    if isinstance(js2, dict) and isinstance(js2.get("data"), list):
        still = any(isinstance(s, dict) and s.get("sessionKey") == session for s in js2["data"])
    print("session still exists after low delete:", still, flush=True)
    log["session_still_exists"] = still

# --- chat card: admin creates card for kftzc, low tries delete ---
jc = call("admin_card_create", "POST", "/api/chat/cards", admin, {"agentAccount": "kftzc", "title": tag, "link": "https://example.invalid/" + tag, "btnText": "p25"}, show=300)
cid = None
if isinstance(jc, dict):
    d = jc.get("data")
    if isinstance(d, dict): cid = d.get("id")
print("card id:", cid, flush=True)
if cid is not None:
    call("low_delete_card", "DELETE", "/api/chat/cards/%s" % cid, low, show=300)
    call("admin_cards_list", "GET", "/api/chat/cards?agentAccount=kftzc", admin, show=500)
    call("admin_delete_card_cleanup", "DELETE", "/api/chat/cards/%s" % cid, admin, show=300)
print("saved", OUT)

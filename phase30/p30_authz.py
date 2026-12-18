#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase30: remaining untested bundle endpoints authz sweep (low token; non-existent ids; random .invalid domain)."""
import json, os, sys, time, random, string
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p30_authz_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
tag = "p30" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(6))
domain = tag + ".invalid"

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "tag": tag, "steps": []}

def brief(r, limit=300):
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"status": r.get("status"), "len": len(raw), "text": raw[:limit].decode("utf-8", "replace")}
    return {"status": r.get("status"), "len": len(raw), "json": j}

def call(name, method, path, token=None, body=None, show=340):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=25)
    b = brief(r)
    who = "admin" if token == admin else ("low" if token == low else "anon")
    log["steps"].append({"name": name, "as": who, "method": method, "path": path, "body": body, "resp": b})
    print(name, "->", r.get("status"), json.dumps(b, ensure_ascii=False)[:show], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.3)
    return b

# read endpoints (low / anon)
call("low_api_links_purchased", "GET", "/api/user/api-links/purchased", low)
call("low_api_links_paid_price", "GET", "/api/user/api-links/paid-price", low)
call("anon_chat_page_config_public", "GET", "/api/chat-page-config/public", None)
call("low_blocked_sessions_own", "GET", "/api/chat/blocked-sessions?agentAccount=%40xk5520", low)
call("low_blocked_sessions_kftzc", "GET", "/api/chat/blocked-sessions?agentAccount=kftzc", low)
call("low_customer_override_list", "GET", "/api/chat-page-config/customer-override/list?pageType=1", low)

# mutation endpoints with non-existent ids (authz only)
call("low_antired_apply_999999", "POST", "/api/custom-anti-red/apply/999999", low, {})
call("low_antired_cancel_999999", "POST", "/api/custom-anti-red/cancel/999999", low, {})
call("low_api_links_cancel_999999", "POST", "/api/user/api-links/cancel/999999", low, {})
call("low_channel_toggle_999999", "POST", "/api/channel/toggle/999999", low, {})
call("low_domain_block_invalid", "POST", "/api/admin/domains/%s/block" % domain, low, {})

# cleanup check if block unexpectedly succeeded
if any(s["name"] == "low_domain_block_invalid" and isinstance(s["resp"].get("json"), dict)
       and s["resp"]["json"].get("code") == 0 for s in log["steps"]):
    call("admin_domain_unblock_cleanup", "POST", "/api/admin/domains/%s/unblock" % domain, admin, {})

print("saved", OUT)

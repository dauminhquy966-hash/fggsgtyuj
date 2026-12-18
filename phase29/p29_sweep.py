#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase29: untested bundle endpoints sweep.
1) /api/settings/public/:key arbitrary-key read (anon) - record only length, never value
2) auth mutation endpoints authz check (anon + low, empty body)
3) /api/renew/purchase tamper (low, balance=0)
"""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p29_sweep_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()

log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "proxy": PROXY, "steps": []}

def brief(r, mask=False):
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"status": r.get("status"), "len": len(raw), "text": raw[:160].decode("utf-8", "replace")}
    if isinstance(j, dict) and "data" in j and mask:
        d = j.get("data")
        if isinstance(d, str):
            j = {**j, "data_len": len(d), "data_nonempty": len(d) > 0}
            j.pop("data", None)
        elif d is None:
            j = {**j, "data": None}
    return {"status": r.get("status"), "len": len(raw), "json": j}

def call(name, method, path, token=None, body=None, mask=False, show=260):
    r = bc.send(method, path, token=token, json_body=body, proxy=PROXY, timeout=25)
    b = brief(r, mask=mask)
    who = "admin" if token == admin else ("low" if token == low else "anon")
    log["steps"].append({"name": name, "as": who, "method": method, "path": path,
                         "body": body, "resp": b})
    print(name, "->", r.get("status"), json.dumps(b, ensure_ascii=False)[:show], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.3)
    return b

# 0) snapshot settings keys (admin) to compare after
r = bc.send("GET", "/api/settings", token=admin, proxy=PROXY, timeout=25)
try:
    sd = (json.loads((r.get("body") or b"{}").decode("utf-8", "replace")).get("data") or {})
except Exception:
    sd = {}
log["settings_keys_before"] = sorted(sd.keys())
print("settings keys before:", len(sd), flush=True)

# 1) public settings arbitrary key read (anon)
for key in ["vapid_private_key", "vapid_public_key", "huobi_secret_key", "ai_api_key",
            "telegram_bot_token", "custom_admin_path", "storage_type",
            "guest_permissions:@xk5520", "enable_guest", "site_name", "oss_secret_key"]:
    call("public_" + key, "GET", "/api/settings/public/" + key, None, None, mask=True)

# 2) auth mutation endpoints: anon then low, empty body
for path in ["/api/auth/set-second-password", "/api/auth/change-password",
             "/api/auth/set-guest-password", "/api/auth/guest-permissions",
             "/api/auth/check-second-password"]:
    short = path.rsplit("/", 1)[-1]
    call("anon_" + short, "POST", path, None, {})
    call("low_" + short, "POST", path, low, {})

# 3) renew/purchase tamper (low, balance 0)
call("low_renew_purchase_half_month", "POST", "/api/renew/purchase", low, {"packageId": "half_month"})
call("low_renew_purchase_price0", "POST", "/api/renew/purchase", low, {"packageId": "half_month", "price": 0, "amount": 0, "days": 9999})
call("low_renew_purchase_negative", "POST", "/api/renew/purchase", low, {"packageId": "one_year", "price": -888})
call("low_renew_purchase_obj", "POST", "/api/renew/purchase", low, {"packageId": {"id": "half_month", "price": 0}})

# 4) settings after (admin) - compare
r = bc.send("GET", "/api/settings", token=admin, proxy=PROXY, timeout=25)
try:
    sa = (json.loads((r.get("body") or b"{}").decode("utf-8", "replace")).get("data") or {})
except Exception:
    sa = {}
log["settings_keys_after"] = sorted(sa.keys())
changed = [k for k in set(list(sd.keys()) + list(sa.keys())) if sd.get(k) != sa.get(k)]
log["settings_changed"] = changed
print("settings changed keys:", changed, flush=True)
json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved", OUT)

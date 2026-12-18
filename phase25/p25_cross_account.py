#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase25: cross-account write test with own test objects (admin-created, low-priv tries to modify/delete, then cleanup)."""
import json, os, sys, time, random, string
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence"); os.makedirs(EV, exist_ok=True)
OUT = os.path.join(EV, "p25_cross_account_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
tag = "p25" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(5))
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "tag": tag, "steps": []}
def call(name, method, path, token, body=None, show=400):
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

# ---------- payment ----------
order = tag + "pay"
j = call("admin_payment_create", "POST", "/api/payment/create", admin,
         {"orderNumber": order, "amount": 1, "apiLink": "https://example.invalid/" + tag,
          "paymentMethod": "p25test", "expireTime": "2026-12-31 23:59:59", "status": "pending"})
call("low_payment_list_after_create", "GET", "/api/payment/list", low, show=300)
call("low_payment_update", "PUT", "/api/payment/update/" + order, low,
     {"orderNumber": order, "amount": 1, "status": "paid", "apiLink": "https://example.invalid/x", "paymentMethod": "p25test", "expireTime": "2026-12-31 23:59:59"})
call("low_payment_delete", "DELETE", "/api/payment/delete/" + order, low)
call("admin_payment_list_check", "GET", "/api/payment/list?search=" + order, admin, show=500)
call("admin_payment_delete_cleanup", "DELETE", "/api/payment/delete/" + order, admin)
call("admin_payment_list_final", "GET", "/api/payment/list?search=" + order, admin, show=400)

# ---------- custom-anti-red ----------
j = call("admin_antired_add", "POST", "/api/custom-anti-red/add", admin,
         {"name": tag, "apiUrl": "https://example.invalid/" + tag}, show=500)
arid = None
if isinstance(j, dict):
    d = j.get("data")
    if isinstance(d, dict): arid = d.get("id")
    elif isinstance(d, int): arid = d
print("antired id:", arid, flush=True)
if arid:
    call("low_antired_update", "PUT", "/api/custom-anti-red/update/%s" % arid, low,
         {"name": tag + "hacked", "apiUrl": "https://example.invalid/hacked"})
    call("low_antired_delete", "DELETE", "/api/custom-anti-red/delete/%s" % arid, low)
    call("admin_antired_list_check", "GET", "/api/custom-anti-red/list", admin, show=600)
    call("admin_antired_delete_cleanup", "DELETE", "/api/custom-anti-red/delete/%s" % arid, admin)
print("saved", OUT)

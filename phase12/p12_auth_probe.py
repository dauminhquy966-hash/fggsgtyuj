#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase12: authenticated low-priv probes:
- auth/devices & history (scope check)
- payment create -> anonymous read/update/delete on OWN record -> cleanup
- misc read-only: renew/user-info, meeting/my-active, user/api-links/purchased, chat/sessions own
All via Clash proxy."""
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

P = "http://127.0.0.1:7897"
T = open(os.path.join(HERE, "token_p12.txt"), encoding="utf-8").read().strip()
R = lambda n=6: "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))
ordno = "p12" + R(6)
out = []


def step(tag, method, path, token=None, body=None, gap=1.35, limit=1400):
    r = send(method, path, token=token, json_body=body, proxy=P, timeout=30)
    j = jbody(r, limit)
    out.append({"tag": tag, "method": method, "path": path, "auth": bool(token),
                "status": r.get("status"), "body": j})
    print(tag, "->", r.get("status"), json.dumps(j, ensure_ascii=False)[:500], flush=True)
    time.sleep(gap)
    return r, j


step("me", "GET", "/api/auth/me", token=T)
step("devices", "GET", "/api/auth/devices", token=T)
step("devices_history", "GET", "/api/auth/devices/history", token=T)
step("payment_list_before", "GET", "/api/payment/list", token=T)
step("payment_create", "POST", "/api/payment/create", token=T,
     body={"orderNumber": ordno, "amount": "0.01", "apiLink": "https://example.com/p12", "paymentMethod": "usdt", "expireTime": None})
step("payment_list_mid", "GET", "/api/payment/list", token=T)
step("anon_payment_order", "GET", "/api/payment/order/" + ordno)
step("anon_payment_update", "PUT", "/api/payment/update/" + ordno,
     body={"orderNumber": ordno, "amount": "0.02", "apiLink": "https://example.com/chg", "paymentMethod": "usdt"})
step("anon_payment_delete", "DELETE", "/api/payment/delete/" + ordno)
step("payment_list_after_anon", "GET", "/api/payment/list", token=T)
step("cleanup_payment_delete", "DELETE", "/api/payment/delete/" + ordno, token=T)
step("payment_list_final", "GET", "/api/payment/list", token=T)
step("renew_user_info", "GET", "/api/renew/user-info", token=T)
step("meeting_my_active", "GET", "/api/meeting/my-active", token=T)
step("api_links_purchased", "GET", "/api/user/api-links/purchased", token=T)
step("order_list_own", "GET", "/api/order/list", token=T, limit=400)

json.dump(out, open(os.path.join(HERE, "evidence", "p12_auth_probe.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved", len(out), flush=True)

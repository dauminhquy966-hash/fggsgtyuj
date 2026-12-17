#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase11: anonymous read-only sweep - order id enumeration + untested read endpoints.
All requests go through Clash proxy 127.0.0.1:7897. No writes, no auth."""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody  # noqa: E402

OUT = os.path.join(HERE, "evidence", "p11_anon_ro.json")
GAP = 1.2

# Order id enumeration (read-only). 713 is our own prior test record, skip.
order_ids = list(range(1, 31))

# Untested or lightly tested anonymous read endpoints.
probes = [
    ("loan_by_product_auth_variant", "GET", "/api/loan-officer/by-product?productId=114"),
    ("payment_order_1", "GET", "/api/payment/order/1"),
    ("payment_list_anon", "GET", "/api/payment/list"),
    ("meeting_verify_noarg", "GET", "/api/meeting/verify"),
    ("meeting_verify_fake", "GET", "/api/meeting/verify?meetingId=abcdef123456"),
    ("meeting_my_active", "GET", "/api/meeting/my-active"),
    ("meeting_app_config", "GET", "/api/meeting-app/config"),
    ("meeting_app_status_1", "GET", "/api/meeting-app/status/1"),
    ("domain_resolve_example", "GET", "/api/domain/resolve?domain=example.com"),
    ("domain_list_anon", "GET", "/api/domain/list"),
    ("landing_check", "GET", "/api/landing/check?domain=example.com"),
    ("channel_list_anon", "GET", "/api/channel/list"),
    ("antired_list_anon", "GET", "/api/custom-anti-red/list"),
    ("agent_status_kftzc", "GET", "/api/chat/agent-status?agentAccount=kftzc"),
    ("chat_pinned_kftzc", "GET", "/api/chat/pinned?agentAccount=kftzc"),
    ("image_stats_kftzc", "GET", "/api/chat/image-stats?agentAccount=kftzc"),
    ("image_stats_default", "GET", "/api/chat/image-stats"),
    ("renew_packages", "GET", "/api/renew/packages"),
    ("recharge_config", "GET", "/api/recharge/config"),
    ("license_info", "GET", "/api/license/info"),
    ("pangxie_detail_1", "GET", "/api/pangxie/detail/1"),
    ("panzhi_detail_1", "GET", "/api/panzhi/detail/1"),
    ("chat_session_anon_kftzc", "GET", "/api/chat/session/pz2026_wbxskft_kftzc"),
    ("chat_session_anon_col", "GET", "/api/chat/session/pz2026_wbxscol_%40xk5520"),
    ("kakou_check_guess", "GET", "/api/kakou-card/check/kakou_pz2026_wbxskft_kftzc"),
    ("kakou_latest_guess", "GET", "/api/kakou-card/latest/kakou_pz2026_wbxskft_kftzc"),
    ("push_vapid", "GET", "/api/push/vapid-key"),
    ("settings_payment_method", "GET", "/api/settings/public/payment_method"),
    ("settings_register_enabled", "GET", "/api/settings/public/register_enabled"),
    ("settings_site_title", "GET", "/api/settings/public/site_main_title"),
    ("settings_tg", "GET", "/api/settings/public/tg_username"),
    ("chat_room_product_public", "GET", "/api/chat-room-product/public"),
    ("chat_page_config_public", "GET", "/api/chat-page-config/public"),
    ("chat_override_public", "GET", "/api/chat-page-config/customer-override/public"),
    ("api_links_available_anon", "GET", "/api/user/api-links/available"),
    ("renew_user_info_anon", "GET", "/api/renew/user-info"),
]


def brief(res):
    h = res.get("headers") or {}
    return {
        "status": res.get("status"),
        "ct": h.get("Content-Type") or h.get("content-type"),
        "ms": res.get("ms"),
        "len": len(res.get("body") or b""),
        "body": jbody(res, 900),
    }


def main():
    out = {"meta": {"target": "https://yjkftzczczc.yjkft.bbroot.com", "proxy": "http://127.0.0.1:7897",
                    "auth": "none", "mode": "read-only"}, "orders": [], "probes": []}
    for oid in order_ids:
        r = send("GET", "/api/order/%d" % oid, proxy="http://127.0.0.1:7897", timeout=30)
        rec = {"id": oid}
        rec.update(brief(r))
        out["orders"].append(rec)
        print("order", oid, rec["status"], rec["len"], flush=True)
        time.sleep(GAP)
    for name, method, path in probes:
        r = send(method, path, proxy="http://127.0.0.1:7897", timeout=30)
        rec = {"name": name, "method": method, "path": path}
        rec.update(brief(r))
        out["probes"].append(rec)
        print("probe", name, rec["status"], rec["len"], flush=True)
        time.sleep(GAP)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("saved", OUT, flush=True)


if __name__ == "__main__":
    main()

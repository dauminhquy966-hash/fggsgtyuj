#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase26b: with storage_type=oss + webhook endpoint, try other upload routes (chat/order image, avatar)."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
WH = json.load(open(os.path.join(EV, "wh_token.json"), encoding="utf-8"))["uuid"]
OUT = os.path.join(EV, "p26_oss2_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
low = open(os.path.join(ROOT, "phase19/token_xk5520_p19.txt"), encoding="utf-8").read().strip()
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "wh": WH, "steps": []}
PNG = b"\x89PNG\r\n\x1a\n" + b"p26"
def rec(name, r, body=None):
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:300].decode("utf-8", "replace")
    log["steps"].append({"name": name, "req": body, "status": r.get("status"), "ms": r.get("ms"), "resp": j})
    print(name, "->", r.get("status"), json.dumps(j, ensure_ascii=False)[:300], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.3)
    return j
def setkey(k, v):
    r = bc.send("POST", "/api/settings", token=admin, json_body={"key": k, "value": v}, proxy=PROXY, timeout=25)
    return rec("set_%s" % k, r)
def wh_list():
    rr = bc.send("GET", "https://webhook.site/token/%s/requests?sorting=newest" % WH, proxy=PROXY, timeout=25, base="")
    raw = rr.get("body") or b""
    print("wh_list ->", rr.get("status"), raw[:300].decode("utf-8", "replace"), flush=True)
    return raw

r = bc.send("GET", "/api/settings", token=admin, proxy=PROXY, timeout=25)
d = json.loads((r.get("body") or b"{}").decode("utf-8", "replace")).get("data") or {}
orig = {k: d.get(k, "") for k in ["storage_type", "oss_endpoint", "oss_access_key", "oss_secret_key", "oss_bucket_name", "oss_region"]}
try:
    setkey("storage_type", "oss")
    setkey("oss_endpoint", "https://webhook.site/%s" % WH)
    setkey("oss_access_key", "p26testkey")
    setkey("oss_secret_key", "p26testsecret")
    setkey("oss_bucket_name", "p26bucket")
    setkey("oss_region", "auto")
    r = bc.send("POST", "/api/chat/upload-image", token=low, files=[("file", "p26.png", "image/png", PNG)], proxy=PROXY, timeout=30)
    rec("low_chat_upload_image", r)
    r = bc.send("POST", "/api/order/upload-image", files=[("file", "p26.png", "image/png", PNG)], proxy=PROXY, timeout=30)
    rec("anon_order_upload_image", r)
    r = bc.send("POST", "/api/auth/avatar/upload", token=low, files=[("file", "p26.png", "image/png", PNG)], proxy=PROXY, timeout=30)
    rec("low_avatar_upload", r)
    wh_list()
    log["wh_requests"] = json.loads((wh_list() or b"{}").decode("utf-8", "replace"))
finally:
    for k in ["oss_endpoint", "oss_access_key", "oss_secret_key", "oss_bucket_name", "oss_region", "storage_type"]:
        setkey(k, orig[k])
    print("restored", flush=True)
print("saved", OUT)

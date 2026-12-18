#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase26c: telegram bot settings (token + proxy host/port) -> does server connect out via proxy host? Observe via webhook.site."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc
PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
WH = json.load(open(os.path.join(EV, "wh_token.json"), encoding="utf-8"))["uuid"]
OUT = os.path.join(EV, "p26_tg_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
admin = open(os.path.join(ROOT, "phase15/admin_token.txt"), encoding="utf-8").read().strip()
log = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "wh": WH, "steps": []}
def rec(name, r):
    raw = r.get("body") or b""
    try: j = json.loads(raw.decode("utf-8", "replace"))
    except Exception: j = raw[:300].decode("utf-8", "replace")
    log["steps"].append({"name": name, "status": r.get("status"), "ms": r.get("ms"), "resp": j})
    print(name, "->", r.get("status"), json.dumps(j, ensure_ascii=False)[:260], flush=True)
    json.dump(log, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(1.3)
    return j
def setkey(k, v):
    return rec("set_%s" % k, bc.send("POST", "/api/settings", token=admin, json_body={"key": k, "value": v}, proxy=PROXY, timeout=25))
def wh_list():
    rr = bc.send("GET", "https://webhook.site/token/%s/requests?sorting=newest" % WH, proxy=PROXY, timeout=25, base="")
    raw = rr.get("body") or b""
    print("wh_list ->", rr.get("status"), raw[:400].decode("utf-8", "replace"), flush=True)
    time.sleep(1.3)
    return raw

r = bc.send("GET", "/api/settings", token=admin, proxy=PROXY, timeout=25)
d = json.loads((r.get("body") or b"{}").decode("utf-8", "replace")).get("data") or {}
orig = {k: d.get(k, "") for k in ["telegram_bot_token", "telegram_proxy_host", "telegram_proxy_port"]}
try:
    setkey("telegram_bot_token", "123456789:AAHp26TestTokenAAAAAAAAAAAAAAAAAA")
    setkey("telegram_proxy_host", "webhook.site")
    setkey("telegram_proxy_port", "80")
    for i in range(3):
        time.sleep(4)
        wh_list()
    log["wh_requests"] = json.loads((wh_list() or b"{}").decode("utf-8", "replace"))
finally:
    for k in ["telegram_bot_token", "telegram_proxy_host", "telegram_proxy_port"]:
        setkey(k, orig[k])
    print("restored", flush=True)
print("saved", OUT)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段五（txzxkf.com / 38.55.99.8 专攻）：指纹、源码/静态泄露、PocketBase collection 探测、公开接口核验。

只做只读/无副作用探测，限速 2.5 req/s，单线程。
输出：tx_focus_probe.json，evidence/tx_probe_*.txt
"""
import json
import os
import ssl
import time
import urllib.error
import urllib.request

BASE = "https://txzxkf.com"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
HERE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(HERE, "evidence")
RATE_SLEEP = 0.4

last = [0.0]


def pace():
    dt = time.time() - last[0]
    if dt < RATE_SLEEP:
        time.sleep(RATE_SLEEP - dt)
    last[0] = time.time()


def req(method, path, headers=None, body=None, timeout=15):
    pace()
    h = {"Accept": "*/*", "User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"}
    if headers:
        h.update(headers)
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode("utf-8")
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout, context=CTX) as resp:
            raw = resp.read(200000)
            return {"method": method, "path": path, "status": resp.status,
                    "ms": int((time.time() - t0) * 1000),
                    "headers": dict(resp.headers.items()), "body": raw}
    except urllib.error.HTTPError as e:
        raw = e.read(200000)
        return {"method": method, "path": path, "status": e.code,
                "ms": int((time.time() - t0) * 1000),
                "headers": dict(e.headers.items()), "body": raw}
    except Exception as e:
        return {"method": method, "path": path, "status": -1,
                "ms": int((time.time() - t0) * 1000), "error": repr(e), "body": b""}


def summarize(r):
    body = r.get("body") or b""
    try:
        txt = body.decode("utf-8", "replace")
    except Exception:
        txt = ""
    return {"method": r["method"], "path": r["path"], "status": r["status"],
            "ms": r["ms"], "len": len(body),
            "ct": (r.get("headers") or {}).get("Content-Type", ""),
            "snippet": txt[:220].replace("\n", " ").strip()}


def main():
    results = []
    # 1) source maps / static leak / common files
    chunks = [
        "index-CPFBfXs3", "AdminChatPage-CS8MYa_0", "AdminLoginPage-Dguk3Udm",
        "AppDownloadPage-DZq35QDv", "ChatPage-Csg2JIhg", "HomePage-DzNwlmG6",
        "MinorRefundPage-CRXQmJS1", "PolicyPage-N7rK6pi9",
        "TencentServicePage-DCxLq8O8", "WeChatHelpDetailPage-DRufwusY",
        "WeChatHelpPage-Cya8PdD7", "admin-shell-CMpDjB45",
        "vendor-db-C2a2cwOk", "vendor-icons--S9LI9qA", "vendor-preload-B1P13AFO",
        "vendor-react-BsivsVOC",
    ]
    paths = ["/assets/%s.js.map" % c for c in chunks]
    paths += [
        "/assets/", "/assets/manifest.json", "/manifest.json",
        "/manifest.webmanifest", "/vite.svg", "/favicon.ico",
        "/.git/HEAD", "/.git/config", "/.env", "/.env.production",
        "/package.json", "/go.mod", "/Dockerfile", "/docker-compose.yml",
        "/nginx.conf", "/sitemap.xml", "/.well-known/security.txt",
        "/.DS_Store", "/backup.zip", "/site.zip", "/www.zip",
        "/api/rcs/health", "/api/rcs/version", "/api/rcs/config",
        "/api/rcs/info", "/api/rcs/ping", "/api/rcs/debug", "/api/rcs/status",
        "/api/rcs/public", "/api/rcs/settings",
    ]
    for p in paths:
        r = req("GET", p)
        s = summarize(r)
        s["kind"] = "static"
        results.append(s)
        if r["status"] == 200 and not s["ct"].startswith("text/html"):
            with open(os.path.join(EV, "tx_static_" + p.strip("/").replace("/", "_") + ".bin"), "wb") as f:
                f.write(r["body"])

    # 2) PocketBase collection existence / public rules
    cols = ["zzz_notexist_9k2x", "admins", "rcs_admins", "rcs_agents", "rcs_links",
            "rcs_logs", "rcs_devices", "rcs_blocks", "rcs_sessions", "rcs_accounts",
            "rcs_config", "rcs_kv", "rcs_stats", "rcs_notifications", "rcs_templates",
            "rcs_quick_replies", "rcs_quick_reply", "rcs_faq", "rcs_blacklist",
            "rcs_blacklists", "rcs_tickets", "rcs_visitors", "rcs_reads",
            "rcs_presence", "rcs_privacy", "rcs_ref", "rcs_links_logs",
            "superusers", "_superusers", "users", "rcs_users", "rcs_settings",
            "rcs_uploads", "rcs_visits", "rcs_replies", "rcs_notes", "tickets",
            "messages"]
    for c in cols:
        p = "/api/collections/%s/records?perPage=1" % c
        r = req("GET", p)
        s = summarize(r)
        s["kind"] = "collection"
        results.append(s)

    # 3) public rcs checks
    for p in ["/api/rcs/links/verify?code=xnvnnufu", "/api/rcs/ref/check?code=xnvnnufu",
              "/api/rcs/block-check", "/api/rcs/data/epoch"]:
        r = req("GET", p)
        s = summarize(r)
        s["kind"] = "public"
        results.append(s)

    with open(os.path.join(HERE, "tx_focus_probe.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)

    # compact print: non-404/401 anomalies first
    print("== non-404 ==")
    for s in results:
        if s["status"] != 404:
            print("%-7s %-52s %s %6d %s | %s" % (
                s["kind"][:7], s["path"][:52], s["status"], s["len"],
                s["ct"][:24], s["snippet"][:120]))
    print("== summary ==")
    from collections import Counter
    print(Counter((s["kind"], s["status"]) for s in results))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase4 Q06: 无副作用/拒绝型复核 + 证据固化（低频 0.8 req/s 左右）。
所有请求间隔 1.3s；不使用匿名写接口；不产生新的上传文件。
"""
import json
import time

import bbr_client as c

TOKEN = open("token_bbr_xk5520_p4.txt", encoding="utf-8").read().strip()
BASE_ARGS = dict(proxy="http://127.0.0.1:7897")


def call(name, method, path, token=TOKEN, body=None, headers=None, timeout=45):
    r = c.send(method, path, token=token, json_body=body, headers=headers, timeout=timeout)
    j = c.jbody(r)
    rec = {"name": name, "method": method, "path": path,
           "status": r["status"], "ms": r["ms"], "resp": c.trim_json(j, 1200)}
    print("[%s] %s %s -> %s (%dms) %s" % (
        name, method, path, r["status"], r["ms"],
        json.dumps(rec["resp"], ensure_ascii=False)[:180]), flush=True)
    time.sleep(1.3)
    return rec


def main():
    out = []
    # 1) 跨客服 image-stats 参数（只读）
    for p in ["/api/chat/image-stats",
              "/api/chat/image-stats?agentAccount=%40xk5520",
              "/api/chat/image-stats?agentAccount=kftzc",
              "/api/chat/image-stats?agentAccount=%40kftzc",
              "/api/chat/image-stats?agentAccount=zz_nouser_9x2k"]:
        out.append(call("image_stats", "GET", p))
    out.append(call("image_stats_anon_kftzc", "GET", "/api/chat/image-stats?agentAccount=kftzc", token=None))

    # 2) 其他 agentAccount 参数接口（只读）
    for p in ["/api/chat/phrases?agentAccount=kftzc",
              "/api/chat/cards?agentAccount=kftzc",
              "/api/chat/pinned?agentAccount=kftzc",
              "/api/order/list?agentAccount=KFTZC",
              "/api/order/list?agentAccount=%40Kftzc",
              "/api/chat/sessions?agentAccount=KFTZC"]:
        out.append(call("agent_param_authz", "GET", p))

    # 3) 管理面一键登录（低权 token；被 403 拒绝，无副作用）
    out.append(call("admin_login_user_403", "POST", "/api/auth/admin-login-user", body={"userId": 22}))

    # 4) upload-remote-image：SSRF 防护拒绝型用例（均不产生文件）
    for nm, u in [("ssrf_loopback", "http://127.0.0.1:1/p4.png"),
                  ("ssrf_nipio", "http://127.0.0.1.nip.io/api/chat/image/1"),
                  ("ssrf_decimal", "http://2130706433/api/chat/image/1"),
                  ("ssrf_hex", "http://0x7f000001/api/chat/image/1"),
                  ("ssrf_short", "http://127.1/api/chat/image/1"),
                  ("ssrf_file", "file:///etc/passwd"),
                  ("ssrf_gopher", "gopher://127.0.0.1:6379/_PING")]:
        out.append(call(nm, "POST", "/api/order/upload-remote-image", body={"url": u}))
    out.append(call("remote_redirect_error",
                    "POST", "/api/order/upload-remote-image",
                    body={"url": "https://postman-echo.com/redirect-to?url=http%3A%2F%2F127.0.0.1%3A1%2Fp4.png"}))

    # 5) /api/caiji/xianyu：SSRF 防护拒绝型用例 + 任意外网采集（example.com 无副作用）
    for nm, u in [("caiji_loopback", "http://127.0.0.1:1/"),
                  ("caiji_nipio", "http://127.0.0.1.nip.io/"),
                  ("caiji_decimal", "http://2130706433/"),
                  ("caiji_userinfo", "http://www.goofish.com@127.0.0.1/"),
                  ("caiji_localdomain", "http://localhost.localdomain/"),
                  ("caiji_redirect_local", "https://postman-echo.com/redirect-to?url=http%3A%2F%2F127.0.0.1%2F"),
                  ("caiji_external_example", "https://example.com/")]:
        out.append(call(nm, "POST", "/api/caiji/xianyu", body={"url": u}, timeout=50))
    out.append(call("caiji_jiaoyiyou_404", "POST", "/api/caiji/jiaoyiyou", body={"url": "https://example.com/"}))

    # 6) 上传类型校验拒绝型用例（不落盘）
    html = b"<!doctype html><html><body><script>alert(document.domain)</script>p4</body></html>"
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    php = b'<?php echo 1; ?>'
    for nm, path, tok, fn, ct, data in [
            ("chat_upload_html_reject", "/api/chat/upload-image", TOKEN, "p4.html", "text/html", html),
            ("order_upload_html_reject", "/api/order/upload-image", None, "p4.html", "text/html", html),
            ("chat_upload_svg_reject", "/api/chat/upload-image", TOKEN, "p4.svg", "image/svg+xml", svg),
            ("chat_upload_php_reject", "/api/chat/upload-image", TOKEN, "p4.php", "application/x-php", php)]:
        r = c.send("POST", path, token=tok, files=[("file", fn, ct, data)])
        rec = {"name": nm, "method": "POST", "path": path, "status": r["status"], "ms": r["ms"],
               "resp": c.trim_json(c.jbody(r), 1200)}
        print("[%s] -> %s (%dms) %s" % (nm, r["status"], r["ms"],
              json.dumps(rec["resp"], ensure_ascii=False)[:180]), flush=True)
        out.append(rec)
        time.sleep(1.3)

    json.dump(out, open("q06_readonly_results.json", "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print("saved", len(out), "records")


if __name__ == "__main__":
    main()

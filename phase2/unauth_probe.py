#!/usr/bin/env python3
"""Q22 未授权面只读探测（低频、无写操作参数）。

每条请求发两次：
  1) 不带任何凭据
  2) 带错误凭据（Authorization: Bearer invalid / Cookie: session=invalid）
对每个接口做判定：命中(未授权可访问敏感数据) / 公开配置 / 有鉴权 / 路由不存在 / 方法不符 / 待人工。

用法：
  python3 unauth_probe.py -b https://TARGET --proxy http://127.0.0.1:7897 \
      -f requests.tsv -o probe.csv --rate 2.5 --label bbr
"""
import argparse
import csv
import http.client
import json
import ssl
import sys
import time
import urllib.parse

SENSITIVE = ["token", "password", "passwd", "secret", "mobile", "phone", "id_card", "balance",
             "email", "session", "cookie", "private", "api_key", "apikey", "authorization"]
AUTH_MARKERS = ["未提供认证", "未登录", "尚未登录", "请先登录", "登录已失效", "unauthorized",
                "Unauthorized", "requires valid record authorization", "FORBIDDEN", "没有权限", "无权限"]
NOT_FOUND_MARKERS = ["Cannot GET", "Cannot POST", "Cannot DELETE", "Cannot PUT", "File not found",
                     "404 Not Found", "<title>404 Not Found</title>"]
PUBLIC_PREFIXES = ("/api/health", "/api/announcement/active", "/api/rcs/data/epoch",
                   "/api/rcs/block-check", "/api/settings/public/", "/api/chat-page-config/public",
                   "/api/chat-room-product/public", "/api/loan-officer/public/",
                   "/api/renew/packages", "/api/recharge/config", "/api/push/vapid-key",
                   "/api/landing/check", "/api/rcs/app/webex", "/api/chat-page-config/customer-override/public")


def make_conn(base, proxy, timeout=15):
    u = urllib.parse.urlsplit(base)
    ctx = ssl._create_unverified_context()
    if proxy:
        p = urllib.parse.urlsplit(proxy)
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(p.hostname, p.port or 80, timeout=timeout, context=ctx)
            conn.set_tunnel(u.hostname, u.port or 443)
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=timeout)
            conn.set_tunnel(u.hostname, u.port or 80)
        return conn, u
    if u.scheme == "https":
        return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx), u
    return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout), u


def send(base, proxy, method, path, body, headers):
    conn, u = make_conn(base, proxy)
    h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Accept": "application/json, text/plain, */*",
         "Host": u.netloc}
    h.update(headers)
    if body:
        h.setdefault("Content-Type", "application/json")
    t0 = time.time()
    try:
        conn.request(method, path, body=body or None, headers=h)
        r = conn.getresponse()
        data = r.read()
        return {"status": r.status, "len": len(data), "ct": r.getheader("Content-Type") or "",
                "server": r.getheader("Server") or "", "body": data, "ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"status": -1, "len": 0, "ct": "", "server": "", "body": repr(e).encode(), "ms": int((time.time() - t0) * 1000)}
    finally:
        conn.close()


def is_public(path):
    return any(path.startswith(p) for p in PUBLIC_PREFIXES)


def classify(path, res, bad):
    body = res["body"].decode("utf-8", "ignore")
    low = body.lower()
    if res["status"] == -1:
        return "错误", "请求异常:" + body[:80]
    if res["status"] in (401, 403):
        return "有鉴权", "HTTP %d" % res["status"]
    if any(m in body for m in AUTH_MARKERS) or '"code":401' in body or '"code":403' in body:
        return "有鉴权", "HTTP %d 响应含鉴权提示" % res["status"]
    if res["status"] == 404 and any(m in body for m in NOT_FOUND_MARKERS):
        return "路由不存在", "HTTP 404"
    if res["status"] == 405:
        return "方法不符", "HTTP 405"
    if res["status"] == 200 and "text/html" in res["ct"]:
        if is_public(path):
            return "公开配置", "HTTP 200 HTML"
        if "<html" in low or "<!doctype" in low:
            return "前端回退页(误报)", "HTTP 200 返回 HTML 页面(非接口数据)"
        return "待人工", "HTTP 200 HTML（可能是前端路由回退页）"
    if res["status"] in (200, 201, 202, 204):
        hits = [k for k in SENSITIVE if k in low]
        if is_public(path):
            return ("公开配置(含字段:%s)" % ",".join(hits[:3])) if hits else "公开配置", "白名单接口 HTTP %d len=%d" % (res["status"], res["len"])
        if hits:
            return "命中", "HTTP %d len=%d 含敏感字段:%s" % (res["status"], res["len"], ",".join(hits[:5]))
        return "待人工", "HTTP %d len=%d 非白名单接口返回数据" % (res["status"], res["len"])
    if res["status"] == 400:
        return "待人工", "HTTP 400 参数校验先于鉴权"
    return "待人工", "HTTP %d len=%d" % (res["status"], res["len"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--base", required=True)
    ap.add_argument("--proxy", default="")
    ap.add_argument("-f", "--file", required=True)
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--json", default="")
    ap.add_argument("--rate", type=float, default=2.5, help="全局请求速率 请求/秒")
    ap.add_argument("--label", default="")
    ap.add_argument("--max", type=int, default=0)
    args = ap.parse_args()

    reqs = []
    for line in open(args.file, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        method, path = parts[0].strip().upper(), parts[1].strip()
        body = parts[2] if len(parts) > 2 and parts[2].strip() else None
        reqs.append((method, path, body))
    if args.max:
        reqs = reqs[:args.max]
    print("[*] %s: %d 条请求, 速率 %.1f req/s" % (args.label or args.base, len(reqs), args.rate), file=sys.stderr)

    interval = 1.0 / args.rate
    last = [0.0]

    def pace():
        wait = last[0] + interval - time.time()
        if wait > 0:
            time.sleep(wait)
        last[0] = time.time()

    rows, details = [], []
    for method, path, body in reqs:
        pace()
        r1 = send(args.base, args.proxy, method, path, body, {})
        pace()
        r2 = send(args.base, args.proxy, method, path, body,
                  {"Authorization": "Bearer invalid.token.value", "Cookie": "session=invalid; token=invalid"})
        verdict, reason = classify(path, r1, r2)
        rows.append([method, path, verdict, reason, r1["status"], r1["len"], r2["status"], r2["len"], r1["ms"]])
        details.append({"method": method, "path": path, "verdict": verdict, "reason": reason,
                        "noauth": {"status": r1["status"], "len": r1["len"], "ct": r1["ct"], "server": r1["server"],
                                   "snippet": r1["body"][:400].decode("utf-8", "replace")},
                        "badauth": {"status": r2["status"], "len": r2["len"]}})
        flag = "!" if verdict == "命中" else ("?" if verdict == "待人工" else " ")
        if verdict in ("命中", "待人工"):
            print("[%s] %-6s %s  %s" % (flag, method, path, reason), file=sys.stderr)

    with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["method", "path", "verdict", "reason", "noauth_status", "noauth_len", "badauth_status", "badauth_len", "ms"])
        w.writerows(rows)
    if args.json:
        json.dump(details, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    summary = {}
    for r in rows:
        summary[r[2]] = summary.get(r[2], 0) + 1
    print("[*] 汇总: %s -> %s" % (summary, args.out), file=sys.stderr)


if __name__ == "__main__":
    main()

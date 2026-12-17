#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Q22 第三步对照：用低权有效凭据（@xk5520 user）重放只读接口，与无凭据基线对比。
只发 GET；只读。
"""
import argparse
import csv
import http.client
import json
import ssl
import sys
import time
import urllib.parse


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
    h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
         "Accept": "application/json, text/plain, */*", "Host": u.netloc}
    h.update(headers)
    if body:
        h.setdefault("Content-Type", "application/json")
    t0 = time.time()
    try:
        conn.request(method, path, body=body or None, headers=h)
        r = conn.getresponse()
        data = r.read()
        return {"status": r.status, "len": len(data), "ct": r.getheader("Content-Type") or "",
                "body": data, "ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"status": -1, "len": 0, "body": repr(e).encode(), "ct": "", "ms": 0}
    finally:
        conn.close()


def load_baseline(files):
    m = {}
    for f in files:
        try:
            for x in json.load(open(f, encoding="utf-8")):
                key = (x["method"], x["path"])
                noauth = x.get("noauth", {})
                m[key] = {"status": noauth.get("status"), "len": noauth.get("len"), "verdict": x.get("verdict")}
        except Exception as e:
            print("baseline load fail", f, e, file=sys.stderr)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--base", required=True)
    ap.add_argument("--proxy", default="")
    ap.add_argument("-f", "--file", required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--json", required=True)
    ap.add_argument("--baseline", nargs="*", default=[])
    ap.add_argument("--rate", type=float, default=2.5)
    args = ap.parse_args()

    token = open(args.token_file, encoding="utf-8").read().strip()
    baseline = load_baseline(args.baseline)

    reqs = []
    seen = set()
    for line in open(args.file, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        method, path = parts[0].strip().upper(), parts[1].strip()
        body = parts[2] if len(parts) > 2 and parts[2].strip() else None
        if method != "GET":
            continue
        if (method, path) in seen:
            continue
        seen.add((method, path))
        reqs.append((method, path, body))

    interval = 1.0 / args.rate
    last = [0.0]
    rows, details = [], []
    for method, path, body in reqs:
        wait = last[0] + interval - time.time()
        if wait > 0:
            time.sleep(wait)
        last[0] = time.time()
        res = send(args.base, args.proxy, method, path, body,
                   {"Authorization": "Bearer " + token})
        baseinfo = baseline.get((method, path), {})
        bstat = baseinfo.get("status")
        astat = res["status"]
        snippet = res["body"][:500].decode("utf-8", "replace")
        low = snippet.lower()

        if astat == -1:
            verdict, reason = "错误", "请求异常"
        elif astat in (401, 403):
            verdict, reason = "鉴权拒绝", "HTTP %d" % astat
        elif astat == 404:
            verdict, reason = "404", "HTTP 404"
        elif astat == 200 and "text/html" in res["ct"]:
            verdict, reason = "HTML", "text/html"
        elif astat in (200, 201):
            admin_like = any(path.startswith(p) for p in (
                "/api/admin", "/api/cardkey", "/api/registerkey", "/api/recharge/admin",
                "/api/channel/admin", "/api/custom-anti-red/admin", "/api/announcement",
                "/api/domain/list"))
            if admin_like:
                verdict, reason = "P1_低权命中管理面?", "有效 user token 返回 HTTP %d len=%d" % (astat, res["len"])
            elif bstat in (401, 403):
                verdict, reason = "鉴权通过(需读内容)", "无凭据 %s -> 带 token %d len=%d" % (bstat, astat, res["len"])
            elif bstat == 200:
                verdict, reason = "公开(前后一致)", "无凭据 200 -> 带 token %d" % astat
            else:
                verdict, reason = "需人工", "无凭据 %s -> 带 token %d len=%d" % (bstat, astat, res["len"])
        else:
            verdict, reason = "需人工", "HTTP %d len=%d" % (astat, res["len"])

        rows.append([method, path, astat, res["len"], bstat, baseinfo.get("verdict", ""), verdict, reason])
        details.append({"method": method, "path": path, "auth": {"status": astat, "len": res["len"],
                        "ct": res["ct"], "snippet": snippet}, "baseline": baseinfo,
                        "verdict": verdict, "reason": reason})
        if verdict.startswith("P1") or verdict in ("鉴权通过(需读内容)", "需人工", "错误"):
            print("[%s] %s %s -> %d len=%d | base=%s | %s" % (
                verdict, method, path, astat, res["len"], bstat, snippet[:120].replace("\n", " ")),
                file=sys.stderr)

    with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["method", "path", "auth_status", "auth_len", "noauth_status", "noauth_verdict", "verdict", "reason"])
        w.writerows(rows)
    json.dump(details, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    from collections import Counter
    print("SUMMARY", dict(Counter(r[6] for r in rows)), file=sys.stderr)


if __name__ == "__main__":
    main()

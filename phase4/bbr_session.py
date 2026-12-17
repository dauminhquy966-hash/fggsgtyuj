#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase4: 单次登录 @xk5520 获取新 token（设备 103 已被踢，旧 token 失效）。
仅登录 1 次，读取 RateLimit-* 头；口令不落盘。
"""
import argparse
import base64
import hashlib
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

BASE = "https://yjkftzczczc.yjkft.bbroot.com"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def make_opener(proxy):
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy, "http": proxy}),
            urllib.request.HTTPSHandler(context=CTX))
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def jwt_payload(tok):
    try:
        seg = tok.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
    except Exception as e:
        return {"_decode_error": str(e)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:7897")
    ap.add_argument("--account", default="@xk5520")
    ap.add_argument("--password", required=True)
    ap.add_argument("--token-out", required=True)
    ap.add_argument("--meta-out", required=True)
    args = ap.parse_args()

    opener = make_opener(args.proxy)
    payload = json.dumps({"account": args.account, "password": args.password,
                          "deviceInfo": UA}).encode("utf-8")
    req = urllib.request.Request(
        BASE + "/api/auth/login", data=payload,
        headers={"Content-Type": "application/json",
                 "Accept": "application/json",
                 "Origin": BASE, "Referer": BASE + "/login",
                 "User-Agent": UA},
        method="POST")
    rec = {"account": args.account, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        with opener.open(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
            hdrs = dict(resp.headers.items())
            rec["status"] = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        hdrs = dict(e.headers.items())
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, e)
        json.dump(rec, open(args.meta_out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(json.dumps(rec, ensure_ascii=False))
        sys.exit(3)

    rec["ratelimit"] = {k: v for k, v in hdrs.items() if k.lower().startswith("ratelimit")}
    try:
        body = json.loads(raw)
    except Exception:
        body = None
        rec["raw"] = raw[:400]
    if isinstance(body, dict):
        rec["code"] = body.get("code")
        rec["msg"] = body.get("msg")
        data = body.get("data") or {}
        rec["data_keys"] = sorted(data.keys()) if isinstance(data, dict) else None
        if isinstance(data, dict):
            rec["role"] = data.get("role")
            rec["expireDays"] = data.get("expireDays")
            tok = data.get("token")
            if isinstance(tok, str) and tok.count(".") == 2:
                rec["token_len"] = len(tok)
                rec["token_sha256_16"] = hashlib.sha256(tok.encode()).hexdigest()[:16]
                rec["jwt_payload"] = jwt_payload(tok)
                with open(args.token_out, "w", encoding="utf-8") as f:
                    f.write(tok)
                rec["token_saved"] = True
    json.dump(rec, open(args.meta_out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(rec, ensure_ascii=False, indent=1))
    sys.exit(0 if rec.get("code") == 0 and rec.get("token_saved") else 2)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BBR-01 影响面只读探测：/api/chat/image/{id} 的有效 ID 范围抽样。
只用 Range: bytes=0-255 取 256 字节，不下载整图。
"""
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

BASE = "https://yjkftzczczc.yjkft.bbroot.com"
PROXY = "http://127.0.0.1:7897"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"https": PROXY, "http": PROXY}),
    urllib.request.HTTPSHandler(context=CTX))


def head_range(i):
    r = urllib.request.Request(BASE + "/api/chat/image/%d" % i,
                               headers={"Range": "bytes=0-255",
                                        "User-Agent": UA,
                                        "Accept": "*/*"})
    try:
        with opener.open(r, timeout=20) as resp:
            data = resp.read()
            return {"id": i, "status": resp.status,
                    "ct": resp.headers.get("Content-Type"),
                    "cr": resp.headers.get("Content-Range"),
                    "cl": resp.headers.get("Content-Length"),
                    "got": len(data),
                    "magic": data[:4].hex()}
    except urllib.error.HTTPError as e:
        body = e.read(200)
        return {"id": i, "status": e.code, "body": body.decode("utf-8", "replace")[:120]}


def main():
    ids = [int(x) for x in sys.argv[1].split(",")]
    out = sys.argv[2]
    res = []
    for n, i in enumerate(ids):
        if n:
            time.sleep(0.6)
        rec = head_range(i)
        res.append(rec)
        print(json.dumps(rec, ensure_ascii=False), flush=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()

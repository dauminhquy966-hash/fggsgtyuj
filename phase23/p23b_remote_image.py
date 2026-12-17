#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase23 candidate B: probe POST /api/order/upload-remote-image success shape + saved-content readability.

NOT RUN BY DEFAULT. Requires operator approval (writes 1 uploaded file; no delete API).

Usage:
  python phase23/p23b_remote_image.py --url http://104.248.156.75/q7k2.png
  python phase23/p23b_remote_image.py --url http://104.248.156.75/q7k2h.png   # .png suffix, HTML body

Reports: upload response (code/msg/imagePath), then GET /api/order/image/<imagePath>
(status/len/content-type/first bytes) to see whether fetched body is stored and served.
"""
import argparse
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc  # noqa: E402

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")


def admin_token():
    return open(os.path.join(ROOT, "phase15", "admin_token.txt"), encoding="utf-8").read().strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    a = ap.parse_args()
    os.makedirs(EV, exist_ok=True)
    r = bc.send("POST", "/api/order/upload-remote-image", token=admin_token(),
                json_body={"url": a.url}, proxy=PROXY, timeout=30)
    raw = r.get("body") or b""
    try:
        j = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        j = {"_raw": raw[:300].decode("utf-8", "replace")}
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "url": a.url,
           "status": r.get("status"), "ms": r.get("ms"), "resp": j}
    ip = (j.get("data") or {}).get("imagePath") if isinstance(j, dict) else None
    if ip:
        time.sleep(0.8)
        g = bc.send("GET", "/api/order/image/%s" % ip, proxy=PROXY, timeout=25)
        b = g.get("body") or b""
        out["image_fetch"] = {
            "status": g.get("status"), "len": len(b), "md5": hashlib.md5(b).hexdigest() if b else None,
            "content_type": (g.get("headers") or {}).get("Content-Type"),
            "head": b[:160].decode("utf-8", "replace"),
        }
    p = os.path.join(EV, "p23b_remote_image_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
    json.dump(out, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(out, ensure_ascii=False)[:1200])
    print("saved", p)


if __name__ == "__main__":
    main()

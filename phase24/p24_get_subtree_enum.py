#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase24: depth-2 hidden-route GET enumeration for the 28 /api subtrees (gap left by phase18/23).

Single-threaded, sleep between requests, resumable JSONL. Admin token.
Miss: Express 404 (Cannot GET / len<200) | nginx 404 | catch-all chat-room-product "商品不存在".
"""
import argparse, json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc

PROXY = "http://127.0.0.1:7897"
EV = os.path.join(HERE, "evidence")
DONE = os.path.join(EV, "p24_get_enum.jsonl")
HITS = os.path.join(EV, "p24_get_hits.jsonl")

PREFIXES = [
    "/api/announcement/", "/api/caiji/", "/api/cardkey/", "/api/channel/", "/api/chat-page-config/",
    "/api/chat-room-product/", "/api/chat/", "/api/custom-anti-red/", "/api/domain/", "/api/files/",
    "/api/kakou-card/", "/api/landing/", "/api/license/", "/api/loan-officer/", "/api/meeting/",
    "/api/order/", "/api/pangxie/", "/api/panzhi/", "/api/payment/", "/api/phrases/", "/api/push/",
    "/api/recharge/", "/api/redirect/", "/api/registerkey/", "/api/renew/", "/api/settings/",
    "/api/user/", "/api/zagent/",
]

WORDS = """
download export list info detail status config logs backup restore search query stats report
check verify health admin internal upload notify callback run exec debug renew refund pay return
create update delete add remove send push
""".split()
WORDS = list(dict.fromkeys(WORDS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sleep", type=float, default=1.0)
    ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    os.makedirs(EV, exist_ok=True)
    tok = open(os.path.join(ROOT, "phase15", "admin_token.txt"), encoding="utf-8").read().strip()
    todo = [p + w for p in PREFIXES for w in WORDS]
    done = set()
    if os.path.exists(DONE):
        for line in open(DONE, encoding="utf-8"):
            try:
                done.add(json.loads(line)["path"])
            except Exception:
                pass
    todo = [p for p in todo if p not in done]
    if a.max:
        todo = todo[:a.max]
    print("words=%d todo=%d sleep=%.2f (~%.1f min)" % (len(WORDS), len(todo), a.sleep, len(todo) * (a.sleep + 0.4) / 60.0), flush=True)
    if a.dry_run:
        return
    hits = 0
    with open(DONE, "a", encoding="utf-8") as fd, open(HITS, "a", encoding="utf-8") as fh:
        for i, path in enumerate(todo, 1):
            try:
                r = bc.send("GET", path, token=tok, proxy=PROXY, timeout=15)
                raw = r.get("body") or b""
                txt = raw[:300].decode("utf-8", "replace")
                status = r.get("status")
                miss = (status == 404 and ("Cannot GET" in txt or len(raw) < 200))
                if status == 200 and "商品不存在" in txt:
                    miss = True  # /api/chat-room-product/:id catch-all
                hit = not miss
            except Exception as e:
                fd.write(json.dumps({"path": path, "err": str(e)[:120], "ts": time.strftime("%H:%M:%S")}, ensure_ascii=False) + "\n")
                fd.flush(); time.sleep(a.sleep); continue
            rec = {"path": path, "status": status, "len": len(raw), "ts": time.strftime("%H:%M:%S")}
            fd.write(json.dumps(rec, ensure_ascii=False) + "\n"); fd.flush()
            if hit:
                hits += 1
                hrec = {"path": path, "status": status, "len": len(raw), "head": txt}
                fh.write(json.dumps(hrec, ensure_ascii=False) + "\n"); fh.flush()
                print("[HIT]", path, status, len(raw), txt[:150].replace("\n", " "), flush=True)
            if i % 50 == 0:
                print("[%d/%d] hits=%d" % (i, len(todo), hits), flush=True)
            time.sleep(a.sleep)
    print("done. hits=%d" % hits, flush=True)


if __name__ == "__main__":
    main()

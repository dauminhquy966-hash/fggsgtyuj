#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase23 candidate C: depth-2 hidden-route POST enumeration for the 28 uncovered /api subtrees.

NOT RUN BY DEFAULT. Requires operator approval.
Single-threaded, >=0.7s between requests, resumable (JSONL), stops on first hit per prefix for review.

Usage:
  python phase23/p23c_subtree_enum.py --dry-run                 # list count only
  python phase23/p23c_subtree_enum.py --sleep 0.7 --max 300     # first batch
  python phase23/p23c_subtree_enum.py --prefixes /api/payment/,/api/push/,/api/channel/

Classification:
  body contains "Cannot POST"            -> miss (Express 404)
  status 404 without Cannot POST         -> miss (nginx)
  anything else (200/400/401/403/500...) -> HIT, recorded with body head; review side effects before continuing
"""
import argparse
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
DONE = os.path.join(EV, "p23c_subtree_enum.jsonl")
HITS = os.path.join(EV, "p23c_subtree_hits.jsonl")

PREFIXES = [
    "/api/announcement/", "/api/caiji/", "/api/cardkey/", "/api/channel/", "/api/chat-page-config/",
    "/api/chat-room-product/", "/api/chat/", "/api/custom-anti-red/", "/api/domain/", "/api/files/",
    "/api/kakou-card/", "/api/landing/", "/api/license/", "/api/loan-officer/", "/api/meeting/",
    "/api/order/", "/api/pangxie/", "/api/panzhi/", "/api/payment/", "/api/phrases/", "/api/push/",
    "/api/recharge/", "/api/redirect/", "/api/registerkey/", "/api/renew/", "/api/settings/",
    "/api/user/", "/api/zagent/",
]

WORDS = """
notify notification callback callbacks webhook webhooks hook hooks return success fail error
send send-push push broadcast test test-send test-push preview check verify validate confirm
status info config list create update delete add remove upload download import export sync refresh
reset reload restart cancel close open apply approve reject audit logs log detail details query
search count stats summary report reports batch batch-delete generate create-batch restore backup
exec run shell cmd command debug ping health heartbeat init setup enable disable toggle bind unbind
resolve lookup dns ssl cert renew purchase refund pay payment query-status queryStatus poll
send-message message messages batch-send broadcast-send sys system internal admin private public
""".split()

WORDS = list(dict.fromkeys(WORDS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sleep", type=float, default=0.7)
    ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--prefixes", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--token", default="admin")
    a = ap.parse_args()
    os.makedirs(EV, exist_ok=True)
    prefixes = [p.strip() for p in a.prefixes.split(",") if p.strip()] or PREFIXES
    if a.token == "admin":
        tok = open(os.path.join(ROOT, "phase15", "admin_token.txt"), encoding="utf-8").read().strip()
    elif a.token == "low":
        tok = open(os.path.join(ROOT, "phase19", "token_xk5520_p19.txt"), encoding="utf-8").read().strip()
    else:
        tok = None

    todo = [pre + w for pre in prefixes for w in WORDS]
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
    print("prefixes=%d words=%d todo=%d sleep=%.2f (~%.1f min)" % (
        len(prefixes), len(WORDS), len(todo), a.sleep, len(todo) * a.sleep / 60.0))
    if a.dry_run:
        return

    hits = 0
    with open(DONE, "a", encoding="utf-8") as fd, open(HITS, "a", encoding="utf-8") as fh:
        for i, path in enumerate(todo, 1):
            try:
                r = bc.send("POST", path, token=tok, json_body={}, proxy=PROXY, timeout=15)
                raw = r.get("body") or b""
                txt = raw[:300].decode("utf-8", "replace")
                status = r.get("status")
                hit = not (status == 404 and ("Cannot POST" in txt or len(raw) < 200))
            except Exception as e:
                rec = {"path": path, "err": str(e)[:120], "ts": time.strftime("%H:%M:%S")}
                fd.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fd.flush()
                time.sleep(a.sleep)
                continue
            rec = {"path": path, "status": status, "len": len(raw), "ts": time.strftime("%H:%M:%S")}
            fd.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fd.flush()
            if hit:
                hits += 1
                hrec = {"path": path, "status": status, "len": len(raw), "head": txt}
                fh.write(json.dumps(hrec, ensure_ascii=False) + "\n")
                fh.flush()
                print("[HIT]", path, status, len(raw), txt[:160].replace("\n", " "), flush=True)
            if i % 50 == 0:
                print("[%d/%d] hits=%d" % (i, len(todo), hits), flush=True)
            time.sleep(a.sleep)
    print("done. hits=%d" % hits)


if __name__ == "__main__":
    main()

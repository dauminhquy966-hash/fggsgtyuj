#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase23 offline audit of the bbr front-end bundle.

Goals (zero/low request, read-only):
 1. verify served bundle hash vs local copy (one GET via Clash);
 2. inventory every URL/outbound-ish request input in the SPA bundle and classify
    server-side-fetch candidates vs client-side-only vs stored-only;
 3. compute hidden-route enumeration coverage gaps (depth-2 subtrees never probed).

Evidence -> phase23/evidence/p23_offline_audit.json
"""
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "phase4"))
import bbr_client as bc  # noqa: E402

PROXY = "http://127.0.0.1:7897"
BUNDLE = os.path.join(ROOT, "phase2", "js", "bbr_main.js")
BUNDLE_URL = "/assets/main-qt99bf9e09.js"
EV = os.path.join(HERE, "evidence")
os.makedirs(EV, exist_ok=True)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def main():
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    raw_local = open(BUNDLE, "rb").read()
    s = raw_local.decode("utf-8", "replace")
    out["local_bundle"] = {"bytes": len(raw_local), "sha256": sha256(raw_local)}

    # 1) served bundle hash (single read-only GET)
    r = bc.send("GET", BUNDLE_URL, proxy=PROXY, timeout=40)
    served = r.get("body") or b""
    out["served_bundle"] = {
        "status": r["status"], "bytes": len(served), "sha256": sha256(served),
        "same_as_local": sha256(served) == sha256(raw_local),
    }
    print("[bundle] local=%s served=%s same=%s" % (
        out["local_bundle"]["bytes"], out["served_bundle"]["bytes"], out["served_bundle"]["same_as_local"]))
    time.sleep(0.6)

    # 2) API paths
    paths = sorted(set(re.findall(r"/api/[A-Za-z0-9_\-/:.]+", s)))
    out["api_path_count"] = len(paths)

    # 3) URL-ish request inputs: find body keys in JSON.stringify({...}) and nearby /api/ call
    url_keys = ["url", "urls", "apiUrl", "interfaceUrl", "endpoint", "domain", "landingFile",
                "link", "host", "proxy", "webhook", "callback", "notify", "remoteUrl", "imageUrl"]
    key_hits = {}
    for k in url_keys:
        pat = re.compile(r'(?<![A-Za-z0-9_$])' + re.escape(k) + r'\s*:')
        hits = []
        for m in pat.finditer(s):
            a = max(0, m.start() - 260)
            b = min(len(s), m.end() + 260)
            seg = s[a:b]
            # only keep if near an API call / body payload
            if "/api/" in seg or "JSON.stringify" in seg or "body:" in seg:
                hits.append({"offset": m.start(), "ctx": seg.replace("\n", " ")[:520]})
        key_hits[k] = {"count": len(hits), "samples": hits[:4]}
    out["url_key_hits"] = key_hits

    # 4) classification of server-side outbound candidates (by bundle semantics, phase16/17 evidence)
    out["outbound_classification"] = {
        "server_fetch_confirmed": [
            {"endpoint": "POST /api/caiji/xianyu", "body": "{url}", "method": "GET", "notes": "phase17 BBR-27 DNS rebinding; only title/price/image/description echoed"},
            {"endpoint": "POST /api/caiji/jiaoyiyou", "body": "{url}", "method": "GET", "notes": "same guard"},
            {"endpoint": "POST /api/order/upload-remote-image", "body": "{url}", "method": "GET", "notes": "image suffix whitelist; saves to uploads and returns imagePath"},
        ],
        "server_outbound_candidate_untested": [
            {"endpoint": "POST /api/push/subscribe", "body": "{endpoint,p256dh,auth}",
             "why": "Web Push subscription; server keeps vapid_private_key in settings and sends push on new chat message -> server-side POST to arbitrary endpoint URL if unvalidated",
             "tested_before": "phase6 stored endpoint https://example.invalid/pp (id 34) accepted; send path never triggered/observed"},
            {"endpoint": "POST /api/order/upload-remote-image",
             "why": "fetched body is saved to /uploads and returned as imagePath -> possible internal-response read oracle if rebinding hits 127.0.0.1:3000",
             "tested_before": "phase17 rebinding attempts to :3000 got only timeout/blocked, never a 127.0.0.1 hit"},
        ],
        "client_side_only": [
            {"field": "channel.interfaceUrl", "where": "/api/channel/add", "why": "concatenated client-side: interfaceUrl.replace(/\\/$/,'') + btoa(target)"},
            {"field": "custom-anti-red.apiUrl", "where": "/api/custom-anti-red/add|update", "why": "used client-side to build final link (generateFinalLink)"},
            {"field": "ai_config", "where": "localStorage", "why": "AI provider/key/model stored and called in browser, not server"},
        ],
        "stored_only": [
            {"field": "api-links url/urls", "where": "/api/admin/api-links, /api/admin/api-links/batch"},
            {"field": "chat cards link", "where": "/api/chat/cards"},
            {"field": "domain", "where": "/api/domain/bind"},
            {"field": "landingFile", "where": "PUT /api/admin/domains/:id/landing-file"},
        ],
    }

    # 5) hidden-route enumeration coverage gaps
    prefixes = {}
    for p in paths:
        seg = p.split("/")
        if len(seg) >= 4 and seg[2] not in ("", "api"):
            pre = "/" + seg[1] + "/" + seg[2] + "/"
        elif len(seg) >= 3:
            pre = "/" + seg[1] + "/" + seg[2] + "/"
        else:
            pre = p
        prefixes.setdefault(pre, 0)
        prefixes[pre] += 1
    covered_post = {"/api/admin/", "/api/meeting-app/", "/api/", "/api/auth/"}
    subtrees = sorted(k for k in prefixes if k.startswith("/api/") and k not in covered_post and k != "/api/")
    out["enumeration_gap"] = {
        "phase19_post_covered_prefixes": sorted(covered_post),
        "uncovered_depth2_subtrees": subtrees,
        "uncovered_count": len(subtrees),
        "note": "phase18 GET matrix = 171 known endpoints + 45 top-level words; phase19 POST = 4 prefixes x 286 words. Depth-2 hidden routes under the subtrees below were never enumerated.",
    }

    ev = os.path.join(EV, "p23_offline_audit.json")
    with open(ev, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("[saved]", ev)
    print("[url keys]", {k: v["count"] for k, v in key_hits.items() if v["count"]})
    print("[uncovered subtrees]", len(subtrees))
    for t in subtrees:
        print("  ", t)


if __name__ == "__main__":
    main()

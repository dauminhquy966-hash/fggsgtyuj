#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tx line fingerprint watch (read-only, GET only, 1 req/s).

Usage (on VPS or any host that can reach TARGET:443):
  python3 tx_fingerprint_watch.py --ip 38.55.99.8 --domain txzxkf.com --out baseline.json
  python3 tx_fingerprint_watch.py --ip 38.55.99.8 --domain txzxkf.com --baseline baseline.json

Purpose: detect any change on the tx front (patch applied, version bump, nginx filter changed)
without touching auth/login/write surfaces. Exits 0 always; prints CHANGED/UNCHANGED per probe.
"""
import argparse, hashlib, json, subprocess, sys, time

PROBES = [
    ("health",        "/api/health"),
    ("epoch",         "/api/rcs/data/epoch"),
    ("netinfo",       "/api/rcs/netinfo"),
    ("settings_lit",  "/api/settings"),                 # nginx literal block -> 404 HTML
    ("settings_enc",  "/api/%73ettings"),               # encoded bypass -> PB 401 JSON (if still open)
    ("su_methods_enc","/api/%63ollections/_superusers/auth-methods"),
    ("spa_index",     "/"),
]


def fetch(ip, domain, path, timeout=10):
    url = "https://%s%s" % (domain, path)
    cmd = [
        "curl", "-sk", "-m", str(timeout), "--path-as-is",
        "--resolve", "%s:443:%s" % (domain, ip),
        "-D", "-", "-o", "-", "-w", "\n__META__%{http_code} %{size_download}",
        url,
    ]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    raw = p.stdout
    marker = b"\n__META__"
    if marker not in raw:
        return {"error": p.stderr.decode("utf-8", "replace")[:200] or "no-response"}
    head, meta = raw.rsplit(marker, 1)
    # split headers/body: curl -D - -o - prints headers then body
    parts = head.split(b"\r\n\r\n", 1)
    if len(parts) == 2:
        hdrs, body = parts[0], parts[1]
    else:
        hdrs, body = b"", head
    hdr_txt = hdrs.decode("iso-8859-1", "replace")
    ctype = ""
    server = ""
    for line in hdr_txt.splitlines():
        low = line.lower()
        if low.startswith("content-type:"):
            ctype = line.split(":", 1)[1].strip()
        if low.startswith("server:"):
            server = line.split(":", 1)[1].strip()
    code = meta.split()[0].decode() if meta.split() else "?"
    return {
        "status": code,
        "size": len(body),
        "ctype": ctype,
        "server": server,
        "sha16": hashlib.sha256(body).hexdigest()[:16],
        "head": body[:120].decode("utf-8", "replace").replace("\n", " "),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="38.55.99.8")
    ap.add_argument("--domain", default="txzxkf.com")
    ap.add_argument("--out", default="")
    ap.add_argument("--baseline", default="")
    ap.add_argument("--delay", type=float, default=1.0)
    a = ap.parse_args()

    cur = {}
    for i, (name, path) in enumerate(PROBES):
        cur[name] = fetch(a.ip, a.domain, path)
        cur[name]["path"] = path
        if i < len(PROBES) - 1:
            time.sleep(a.delay)

    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(cur, f, ensure_ascii=False, indent=2, sort_keys=True)
        print("baseline written:", a.out)

    if a.baseline:
        try:
            base = json.load(open(a.baseline, encoding="utf-8"))
        except Exception as e:
            print("cannot read baseline:", e); sys.exit(1)
        changed = 0
        for name, _ in PROBES:
            b = base.get(name, {}); c = cur.get(name, {})
            same = (b.get("status") == c.get("status") and b.get("sha16") == c.get("sha16"))
            if not same:
                changed += 1
            print("%-14s %s  base=[%s %s %s] cur=[%s %s %s]" % (
                name, "UNCHANGED" if same else "CHANGED ",
                b.get("status"), b.get("size"), b.get("sha16"),
                c.get("status"), c.get("size"), c.get("sha16")))
        print("TOTAL_CHANGED=%d" % changed)

    for name, _ in PROBES:
        c = cur[name]
        print("%-14s %s %s %s %s | %s" % (name, c.get("status"), c.get("size"),
              c.get("ctype", "")[:34], c.get("server", ""), c.get("head", "")[:80]))


if __name__ == "__main__":
    main()

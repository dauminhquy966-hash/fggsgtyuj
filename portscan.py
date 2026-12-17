#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Proxy-CONNECT TCP port scanner + service fingerprinter (no raw sockets needed).
All egress goes through the local HTTP proxy (default 127.0.0.1:18012), matching
the "scan from VPS/egress exit, not local identity" rule in the playbook.
"""
import argparse
import json
import os
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

def _proxy_from_env():
    raw = os.environ.get("SCAN_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "http://127.0.0.1:18012"
    raw = raw.split("//", 1)[-1].split("/", 1)[0]
    h, _, p = raw.rpartition(":")
    return h or "127.0.0.1", int(p or "8080")


PROXY_HOST, PROXY_PORT = _proxy_from_env()

_lock = threading.Lock()
_stats = {"attempts": 0, "tunnel_200": 0, "proxy_fail": 0, "sock_err": 0}


def _bump(key, n=1):
    with _lock:
        _stats[key] += n


def connect_tunnel(host, port, timeout=3.0):
    """Ask local HTTP proxy for a CONNECT tunnel. Returns (sock, http_code)."""
    s = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=timeout)
    s.settimeout(timeout)
    req = (
        "CONNECT {h}:{p} HTTP/1.1\r\n"
        "Host: {h}:{p}\r\n"
        "Proxy-Connection: keep-alive\r\n\r\n"
    ).format(h=host, p=port)
    s.sendall(req.encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 4096:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
    line = buf.split(b"\r\n", 1)[0].decode("latin1", "ignore")
    parts = line.split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else -1
    return s, code


def probe(host, port, timeout=3.0):
    """Return (state, code, elapsed). state: open / deny / error."""
    t0 = time.time()
    _bump("attempts")
    s = None
    try:
        s, code = connect_tunnel(host, port, timeout)
        if code == 200:
            _bump("tunnel_200")
            return "open", code, time.time() - t0
        _bump("proxy_fail")
        return "deny", code, time.time() - t0
    except Exception:
        _bump("sock_err")
        return "error", -1, time.time() - t0
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def scan_pass(host, ports, workers=160, timeout=3.0, label=""):
    results = {}
    t0 = time.time()
    done = 0
    total = len(ports)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(probe, host, p, timeout): p for p in ports}
        for fut in as_completed(futs):
            p = futs[fut]
            try:
                state, code, el = fut.result()
            except Exception:
                state, code, el = "error", -1, 0.0
            results[p] = {"state": state, "code": code, "elapsed": round(el, 3)}
            done += 1
            if done % 2000 == 0 or done == total:
                rate = done / max(time.time() - t0, 0.001)
                opens = sorted(k for k, v in results.items() if v["state"] == "open")
                print(
                    "[%s] %s %d/%d (%.0f/s) open=%s" % (label, host, done, total, rate, opens),
                    flush=True,
                )
    return results, time.time() - t0


def parse_ports(spec):
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--ports", default="1-65535")
    ap.add_argument("--workers", type=int, default=160)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--label", default="pass")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=0, help="randomize port order if non-zero")
    args = ap.parse_args()

    ports = parse_ports(args.ports)
    if args.seed:
        import random
        random.Random(args.seed).shuffle(ports)

    t0 = time.time()
    results, dur = scan_pass(
        args.host, ports, workers=args.workers, timeout=args.timeout, label=args.label
    )
    opens = sorted(p for p, v in results.items() if v["state"] == "open")
    payload = {
        "host": args.host,
        "label": args.label,
        "ports_total": len(ports),
        "duration_s": round(dur, 1),
        "proxy": "%s:%d" % (PROXY_HOST, PROXY_PORT),
        "stats": dict(_stats),
        "open_ports": opens,
        "results": {str(k): v for k, v in sorted(results.items())},
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=1)
    print("DONE %s %s open=%s dur=%.1fs stats=%s -> %s" % (
        args.label, args.host, opens, dur, _stats, args.out), flush=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fast SOCKS5 sweep through local Clash mixed port (127.0.0.1:7897).
For every port we do SOCKS5 CONNECT, then observe the tunnel for `wait` seconds:
  - data received        -> state=open, banner=<bytes>
  - EOF (b'') within wait-> state=closed  (upstream refused / reset)
  - timeout, no bytes    -> state=silent  (open-but-silent OR filtered/DROP: needs stage-2 check)
Any port that is not clearly "closed" is handed to stage 2 (HTTP CONNECT proxy / protocol probes).
"""
import argparse
import json
import os
import random
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

PROXY = ("127.0.0.1", int(os.environ.get("SOCKS_PORT", "7897")))


def socks_probe(host, port, wait=0.9, timeout=3.0):
    t0 = time.time()
    s = None
    try:
        s = socket.create_connection(PROXY, timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if len(s.recv(2)) < 2:
            return "err", None, 0.0
        hb = host.encode("ascii")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port))
        rep = b""
        while len(rep) < 10:
            c = s.recv(10 - len(rep))
            if not c:
                break
            rep += c
        if len(rep) < 2 or rep[1] != 0:
            return "closed", None, time.time() - t0
        # read phase: distinguish accept-banner / EOF / silence
        s.settimeout(wait)
        try:
            data = s.recv(256)
            if data == b"":
                return "closed", None, time.time() - t0
            return "open", data[:128].hex(), time.time() - t0
        except socket.timeout:
            return "silent", None, time.time() - t0
        except (ConnectionResetError, OSError):
            return "closed", None, time.time() - t0
    except Exception:
        return "err", None, time.time() - t0
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def scan(host, ports, workers, wait, label):
    out = {}
    t0 = time.time()
    done = 0
    total = len(ports)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(socks_probe, host, p, wait): p for p in ports}
        for fut in as_completed(futs):
            p = futs[fut]
            try:
                state, banner, el = fut.result()
            except Exception:
                state, banner, el = "err", None, 0.0
            out[p] = {"state": state, "banner": banner, "elapsed": round(el, 3)}
            done += 1
            if done % 5000 == 0 or done == total:
                rate = done / max(time.time() - t0, 0.001)
                c = {}
                for v in out.values():
                    c[v["state"]] = c.get(v["state"], 0) + 1
                print("[%s] %s %d/%d %.0f/s %s" % (label, host, done, total, rate, c), flush=True)
    return out, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--ports", default="1-65535")
    ap.add_argument("--workers", type=int, default=150)
    ap.add_argument("--wait", type=float, default=0.9)
    ap.add_argument("--label", default="socks")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    ports = []
    for part in a.ports.split(","):
        if "-" in part:
            x, y = part.split("-")
            ports.extend(range(int(x), int(y) + 1))
        else:
            ports.append(int(part))
    if a.seed:
        random.Random(a.seed).shuffle(ports)
    out, dur = scan(a.host, ports, a.workers, a.wait, a.label)
    opens = sorted(p for p, v in out.items() if v["state"] == "open")
    silents = sorted(p for p, v in out.items() if v["state"] == "silent")
    payload = {
        "host": a.host, "label": a.label, "duration_s": round(dur, 1),
        "workers": a.workers, "wait_s": a.wait, "proxy": "%s:%d" % PROXY,
        "open": opens, "silent": silents,
        "results": {str(k): v for k, v in sorted(out.items()) if v["state"] != "closed"},
    }
    json.dump(payload, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("DONE %s %s open=%s silent_n=%d dur=%.1fs -> %s" % (
        a.label, a.host, opens, len(silents), dur, a.out), flush=True)


if __name__ == "__main__":
    main()

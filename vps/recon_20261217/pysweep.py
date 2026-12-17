#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Threaded TCP connect sweep (second-opinion pass for hosts where nmap stalls)."""
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

host = sys.argv[1]
out_path = sys.argv[2]
workers = int(sys.argv[3]) if len(sys.argv) > 3 else 500
timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 1.5


def probe(p):
    s = socket.socket()
    s.settimeout(timeout)
    t0 = time.time()
    try:
        r = s.connect_ex((host, p))
        return p, r, time.time() - t0
    except Exception:
        return p, -2, time.time() - t0
    finally:
        s.close()


def main():
    ports = list(range(1, 65536))
    t0 = time.time()
    opens, closed, filtered = [], 0, 0
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(probe, p): p for p in ports}
        for fut in as_completed(futs):
            try:
                p, r, el = fut.result()
            except Exception:
                p, r, el = futs[fut], -2, 0.0
            if r == 0:
                opens.append({"port": p, "elapsed": round(el, 3)})
            elif r == 111:
                closed += 1
            else:
                filtered += 1
            done += 1
            if done % 5000 == 0 or done == len(ports):
                print("%d/%d %.0f/s open=%s closed=%d other=%d" % (
                    done, len(ports), done / max(time.time() - t0, 0.001),
                    sorted(o["port"] for o in opens), closed, filtered), flush=True)
    opens.sort(key=lambda x: x["port"])
    payload = {
        "host": host, "tool": "python-connect-sweep", "workers": workers,
        "timeout_s": timeout, "duration_s": round(time.time() - t0, 1),
        "open_ports": [o["port"] for o in opens], "open_detail": opens,
        "closed_rst": closed, "no_response_or_err": filtered,
    }
    json.dump(payload, open(out_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("DONE", host, "open=", payload["open_ports"], "dur=%.1fs" % payload["duration_s"], flush=True)


if __name__ == "__main__":
    main()

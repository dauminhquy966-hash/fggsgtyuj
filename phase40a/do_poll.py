# -*- coding: utf-8 -*-
"""phase40a: collect lab outputs from the throwaway droplet's read-only :8080 HTTP server.
Tries Clash proxy first, then direct. Saves files into phase40a/evidence/droplet_out/."""
import json, os, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "evidence", "droplet_out")
os.makedirs(OUT, exist_ok=True)
info = json.load(open(os.path.join(HERE, "droplet.json"), encoding="utf-8"))
IP = info["ip"]
PROXIES = [{"http": "http://127.0.0.1:7897"}, None]


def get(name, timeout=15):
    last = None
    for pr in PROXIES:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(pr)) if pr else urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request("http://%s:8080/%s" % (IP, name), headers={"User-Agent": "wb-r148"})
            with opener.open(req, timeout=timeout) as r:
                return r.read(), ("clash" if pr else "direct")
        except Exception as e:
            last = "%s:%s" % (type(e).__name__, str(e)[:60])
    return None, last


def main():
    limit = float(sys.argv[1]) if len(sys.argv) > 1 else 600
    t0 = time.time()
    done = False
    while time.time() - t0 < limit:
        b, via = get("DONE")
        if b is not None:
            done = True
            print("[%4.0fs] DONE via %s" % (time.time() - t0, via)); break
        if int(time.time() - t0) % 30 < 6:
            print("[%4.0fs] waiting (%s)" % (time.time() - t0, via))
        time.sleep(6)
    for name in ("DONE", "lab_results.json", "environment.json", "run_stdout.txt", "cloud-init.log"):
        b, via = get(name, timeout=30)
        if b is None:
            print("MISS", name, via); continue
        open(os.path.join(OUT, name), "wb").write(b)
        print("GOT", name, len(b), "via", via)
    return 0 if done else 5


if __name__ == "__main__":
    sys.exit(main())

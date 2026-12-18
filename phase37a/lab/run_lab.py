#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase37a isolated lab runner. Loopback only (127.0.0.1). Zero traffic to any external target.
Runs the same node-fetch 2.6.7 + streaming br path on:
  - official Node v20.19.5 win-x64 (lab/dl, sha256 checked against nodejs.org SHASUMS256)
  - system Node v22.23.4 win-x64 (fixed control)
and the direct zlib sync/stream controls.
"""
import json, os, subprocess, sys, time, urllib.request, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.abspath(os.path.join(HERE, "..", "evidence"))
os.makedirs(EV, exist_ok=True)
ATTACKER_PORT = 18431
BASE = "http://127.0.0.1:%d" % ATTACKER_PORT

NODE20 = os.path.join(HERE, "node-v20.19.5-win-x64", "node.exe")
NODE22 = "node"

T8 = "4200800801002082"
T13 = "90004004010040040501014000"


def probe(node, label):
    code = ("const z=require('zlib');console.log(JSON.stringify({label:process.argv[1],node:process.versions.node,"
            "brotli:process.versions.brotli,zlib:process.versions.zlib,v8:process.versions.v8,arch:process.arch,platform:process.platform,"
            "execPath:process.execPath,block_switch:z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH===undefined?'ABSENT':z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH}));")
    r = subprocess.run([node, "-e", code, label], capture_output=True, text=True, timeout=30)
    return json.loads(r.stdout.strip().splitlines()[-1])


def run_victim(node, label, case, timeout):
    rf = os.path.join(EV, "tmp_%s_%s.result.json" % (label, case))
    cf = os.path.join(EV, "tmp_%s_%s.cpu.json" % (label, case))
    for p in (rf, rf + ".http", cf):
        if os.path.exists(p):
            os.remove(p)
    url = "%s/%s" % (BASE, case)
    t0 = time.time()
    p = subprocess.Popen([node, os.path.join(HERE, "nf_victim.js"), url, rf, cf], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    timed_out = False
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
    wall = round(time.time() - t0, 2)
    result = None
    if os.path.exists(rf):
        try:
            result = json.load(open(rf, encoding="utf-8"))
        except Exception as e:
            result = {"parse_error": str(e)}
    http = None
    if os.path.exists(rf + ".http"):
        try:
            http = json.loads(open(rf + ".http", encoding="utf-8").read().strip().splitlines()[-1])
        except Exception:
            http = None
    cpu = None
    if os.path.exists(cf):
        try:
            c = json.load(open(cf, encoding="utf-8"))
            cpu = {"user_s": round(c["user"] / 1e6, 2), "system_s": round(c["system"] / 1e6, 2), "total_s": round((c["user"] + c["system"]) / 1e6, 2)}
        except Exception:
            cpu = None
    out = {"node": label, "case": case, "timed_out": timed_out, "wall_s": wall, "exit_code": p.returncode,
           "cpu": cpu, "result": result, "http": http}
    try:
        out["stderr_tail"] = (p.stderr.read() or "")[-400:]
    except Exception:
        out["stderr_tail"] = ""
    for x in (rf, rf + ".http", cf):
        if os.path.exists(x):
            os.remove(x)
    return out


def run_direct(node, label, mode, hexs, timeout=10):
    t0 = time.time()
    try:
        r = subprocess.run([node, os.path.join(HERE, "nf_direct.js"), mode, hexs], capture_output=True, text=True, timeout=timeout)
        wall = round(time.time() - t0, 2)
        try:
            out = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            out = {"raw": r.stdout[-400:]}
        return {"node": label, "mode": mode, "wall_s": wall, "exit_code": r.returncode, "out": out, "stderr_tail": (r.stderr or "")[-300:]}
    except subprocess.TimeoutExpired as e:
        return {"node": label, "mode": mode, "wall_s": timeout, "timed_out": True, "out": None, "stderr_tail": (e.stderr or "")[-300:] if isinstance(e.stderr, str) else ""}


def main():
    res = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "scope": "loopback 127.0.0.1 only; no external target traffic", "probes": {}, "victim": [], "direct": []}
    # attacker server (system node; it only serves bytes)
    att = subprocess.Popen([NODE22, os.path.join(HERE, "nf_attacker.js")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ready = False
    t0 = time.time()
    while time.time() - t0 < 10:
        line = att.stdout.readline()
        if "ATTACKER_READY" in line:
            ready = True
            break
    if not ready:
        print("attacker failed", att.stderr.read()[:500])
        sys.exit(2)
    res["attacker"] = {"pid": att.pid, "port": ATTACKER_PORT, "node": subprocess.run([NODE22, "-v"], capture_output=True, text=True).stdout.strip()}
    try:
        res["probes"]["20.19.5"] = probe(NODE20, "20.19.5-win-x64-official")
        res["probes"]["22.23.4"] = probe(NODE22, "22.23.4-win-x64-system")
        for label, node in (("20.19.5", NODE20), ("22.23.4", NODE22)):
            for case, to in (("valid", 20), ("fake-br", 20), ("trigger8", 10), ("trigger13", 10),
                             ("trigger8-hold", 26), ("trigger13-hold", 26),
                             ("drain23m", 12), ("drain23m", 12), ("drain23m", 12)):
                r = run_victim(node, label, case, to)
                res["victim"].append(r)
                print(json.dumps({k: r[k] for k in ("node", "case", "timed_out", "wall_s", "exit_code", "cpu")}, ensure_ascii=False), "|", json.dumps(r.get("result"), ensure_ascii=False)[:260], flush=True)
                time.sleep(0.3)
        for label, node in (("20.19.5", NODE20), ("22.23.4", NODE22)):
            for mode, hx in (("sync", T13), ("stream", T13), ("sync", T8), ("stream", T8),
                             ("sync", "drain"), ("stream", "drain")):
                r = run_direct(node, label, mode, hx, timeout=20)
                res["direct"].append(r)
                print(json.dumps(r, ensure_ascii=False)[:320], flush=True)
    finally:
        att.kill()
    out = os.path.join(EV, "lab_results.json")
    json.dump(res, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("SAVED", out)


if __name__ == "__main__":
    main()

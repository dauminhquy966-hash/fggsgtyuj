#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase40a Linux x64 lab runner v2: 20.20.2 upper-bound confirmation + streaming payload variants on 20.19.5.
Loopback only (127.0.0.1). Zero traffic to any external target. Each victim case = fresh node process with timeout."""
import json, os, subprocess, sys, time, hashlib, struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "out")
os.makedirs(OUT, exist_ok=True)
ATTACKER_PORT = 18431
BASE = "http://127.0.0.1:%d" % ATTACKER_PORT

NODES = {
    "20.19.5": os.path.join(ROOT, "node-v20.19.5-linux-x64", "bin", "node"),
    "20.20.2": os.path.join(ROOT, "node-v20.20.2-linux-x64", "bin", "node"),
    "22.23.4": os.path.join(ROOT, "node-v22.23.4-linux-x64", "bin", "node"),
}


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def elf_type(p):
    with open(p, "rb") as f:
        hdr = f.read(20)
    return {2: "ET_EXEC", 3: "ET_DYN"}.get(struct.unpack("<H", hdr[16:18])[0], "other")


def probe(node, label):
    code = ("const z=require('zlib');console.log(JSON.stringify({label:process.argv[1],node:process.versions.node,"
            "brotli:process.versions.brotli,zlib:process.versions.zlib,arch:process.arch,platform:process.platform,"
            "block_switch:z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH===undefined?'ABSENT':z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH}));")
    r = subprocess.run([node, "-e", code, label], capture_output=True, text=True, timeout=30)
    return json.loads(r.stdout.strip().splitlines()[-1])


def run_case(node, label, case, qs, timeout, extra_env=None):
    tag = (case + "_" + qs.replace("&", "_").replace("=", "")).strip("_")
    rf = os.path.join(OUT, "tmp_%s_%s.result.json" % (label, tag))
    cf = os.path.join(OUT, "tmp_%s_%s.cpu.json" % (label, tag))
    for p in (rf, rf + ".http", cf):
        if os.path.exists(p):
            os.remove(p)
    url = "%s/%s%s" % (BASE, case, ("?" + qs) if qs else "")
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    t0 = time.time()
    p = subprocess.Popen([node, os.path.join(HERE, "nf_victim.js"), url, rf, cf], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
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
            cpu = round((c["user"] + c["system"]) / 1e6, 2)
        except Exception:
            cpu = None
    out = {"node": label, "case": case, "q": qs, "env": (extra_env or {}), "timed_out": timed_out, "wall_s": wall,
           "exit_code": p.returncode, "cpu_total_s": cpu, "result": result, "http": http}
    for x in (rf, rf + ".http", cf):
        if os.path.exists(x):
            os.remove(x)
    return out


def main():
    res = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "scope": "loopback 127.0.0.1 only; no external target traffic", "probes": {}, "cases": []}
    att = subprocess.Popen([NODES["22.23.4"], os.path.join(HERE, "nf_attacker2.js")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ready = False
    t0 = time.time()
    while time.time() - t0 < 10:
        line = att.stdout.readline()
        if "ATTACKER_READY" in line:
            ready = True
            print(line.strip()); break
    if not ready:
        print("attacker failed", att.stderr.read()[:500]); sys.exit(2)
    try:
        for label in ("20.19.5", "20.20.2", "22.23.4"):
            res["probes"][label] = probe(NODES[label], label + "-linux-x64-official")
        plan = []
        # baseline on all three builds
        for label in ("20.19.5", "20.20.2", "22.23.4"):
            for case, qs, to in (("valid", "", 20), ("fake-br", "", 20), ("drain23m", "", 15), ("trigger8", "", 10), ("trigger13", "", 10)):
                plan.append((label, case, qs, to, None))
        # variants on 20.19.5 (and 20.20.2 for the chunked/trunc ones)
        L = 23068764
        for label in ("20.19.5", "20.20.2"):
            for k in (1024, 16384, 262144):
                plan.append((label, "drain-chunk", "k=%d" % k, 20, None))
            for name, b in (("25", L // 4), ("50", L // 2), ("75", L * 3 // 4), ("99", L * 99 // 100), ("nomarker", L - 1)):
                plan.append((label, "drain-trunc", "b=%d" % b, 15, None))
            plan.append((label, "drain-extra", "", 15, None))
            for n in (1, 4, 16):
                plan.append((label, "trigger8-tail", "n=%d" % n, 10, None))
                plan.append((label, "trigger13-tail", "n=%d" % n, 10, None))
        for tp in ("1", "8"):
            plan.append(("20.19.5", "drain23m", "", 15, {"UV_THREADPOOL_SIZE": tp}))
        for label, case, qs, to, env in plan:
            r = run_case(NODES[label], label, case, qs, to, env)
            res["cases"].append(r)
            rr = r.get("result") or {}
            print(json.dumps({"n": label, "c": case, "q": qs, "env": r["env"], "to": r["timed_out"], "w": r["wall_s"], "rc": r["exit_code"], "cpu": r["cpu_total_s"], "ok": rr.get("ok"), "http": rr.get("http"), "bytes": rr.get("bytes"), "sha": (rr.get("sha256") or "")[:12], "err": (rr.get("error") or "")[:70]}, ensure_ascii=False), flush=True)
            time.sleep(0.2)
    finally:
        att.kill()
    json.dump(res, open(os.path.join(OUT, "lab_results2.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    def osline(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception as e:
            return "ERR " + str(e)

    env = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scope": "DO throwaway droplet loopback lab (phase40a); zero requests to the bbr target",
        "host": {"uname": osline(["uname", "-a"]), "id": osline(["id"]), "ldd": osline(["sh", "-c", "ldd --version | head -1"]), "aslr": osline(["sh", "-c", "cat /proc/sys/kernel/randomize_va_space"]), "nproc": osline(["nproc"])},
        "node_builds": {},
        "client_library": {"version": json.load(open(os.path.join(HERE, "pkg", "node_modules", "node-fetch", "package.json")))["version"],
                           "lib_index_js_sha256": sha256_file(os.path.join(HERE, "pkg", "node_modules", "node-fetch", "lib", "index.js"))},
        "payloads": {"drain23m_bytes": L, "variants": ["chunk k=1024/16384/262144", "trunc 25/50/75/99% and nomarker(len-1)", "extra(+64 zero bytes)", "trigger8/13 + tail n=1/4/16", "UV_THREADPOOL_SIZE=1/8"]},
    }
    for label, v in (("20.19.5", "20.19.5"), ("20.20.2", "20.20.2"), ("22.23.4", "22.23.4")):
        tar = os.path.join(ROOT, "node-v%s-linux-x64.tar.xz" % v)
        exp = osline(["sh", "-c", "grep ' node-v%s-linux-x64.tar.xz$' %s/SHASUMS256-%s.txt" % (v, ROOT, v)])
        env["node_builds"][label] = {"tarball_sha256": sha256_file(tar), "shasums256_line": exp, "sha_match": exp.startswith(sha256_file(tar)),
                                     "elf_type": elf_type(NODES[label]), "bin_node_sha256": sha256_file(NODES[label])}
    json.dump(env, open(os.path.join(OUT, "environment2.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("SAVED", OUT)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase38a Linux x64 lab runner. Loopback only (127.0.0.1). Zero traffic to any external target.
Runs the same node-fetch 2.6.7 + streaming br path on:
  - official Node v20.19.5 linux-x64 (sha256 checked against nodejs.org SHASUMS256)
  - official Node v22.23.4 linux-x64 (fixed control)
and the direct zlib sync/stream controls. Writes lab_results.json + environment.json to ../out.
"""
import json, os, subprocess, sys, time, hashlib, platform, struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "out")
os.makedirs(OUT, exist_ok=True)
ATTACKER_PORT = 18431
BASE = "http://127.0.0.1:%d" % ATTACKER_PORT

NODE20 = os.path.join(ROOT, "node-v20.19.5-linux-x64", "bin", "node")
NODE22 = os.path.join(ROOT, "node-v22.23.4-linux-x64", "bin", "node")
T8 = "4200800801002082"
T13 = "90004004010040040501014000"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def elf_type(p):
    with open(p, "rb") as f:
        hdr = f.read(20)
    e_type = struct.unpack("<H", hdr[16:18])[0]
    return {2: "ET_EXEC", 3: "ET_DYN"}.get(e_type, "0x%x" % e_type)


def probe(node, label):
    code = ("const z=require('zlib');console.log(JSON.stringify({label:process.argv[1],node:process.versions.node,"
            "brotli:process.versions.brotli,zlib:process.versions.zlib,v8:process.versions.v8,arch:process.arch,platform:process.platform,"
            "execPath:process.execPath,block_switch:z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH===undefined?'ABSENT':z.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH}));")
    r = subprocess.run([node, "-e", code, label], capture_output=True, text=True, timeout=30)
    return json.loads(r.stdout.strip().splitlines()[-1])


def run_victim(node, label, case, timeout):
    rf = os.path.join(OUT, "tmp_%s_%s.result.json" % (label, case))
    cf = os.path.join(OUT, "tmp_%s_%s.cpu.json" % (label, case))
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


def run_direct(node, label, mode, hexs, timeout=20):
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
        return {"node": label, "mode": mode, "wall_s": timeout, "timed_out": True, "out": None, "stderr_tail": ""}


def main():
    res = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "scope": "loopback 127.0.0.1 only; no external target traffic", "probes": {}, "victim": [], "direct": []}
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
        res["probes"]["20.19.5"] = probe(NODE20, "20.19.5-linux-x64-official")
        res["probes"]["22.23.4"] = probe(NODE22, "22.23.4-linux-x64-official")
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
    json.dump(res, open(os.path.join(OUT, "lab_results.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    # environment record
    def osline(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
        except Exception as e:
            return "ERR " + str(e)

    env = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scope": "DO throwaway droplet (wb-r147) loopback lab; zero requests to the bbr target",
        "host": {"uname": osline(["uname", "-a"]), "id": osline(["id"]), "os_release": osline(["sh", "-c", "cat /etc/os-release | head -4"]),
                 "ldd": osline(["sh", "-c", "ldd --version | head -1"]), "aslr": osline(["sh", "-c", "cat /proc/sys/kernel/randomize_va_space"]),
                 "nproc": osline(["nproc"])},
        "node_builds": {
            "20.19.5-linux-x64": {"tarball_sha256": sha256_file(os.path.join(ROOT, "node-v20.19.5-linux-x64.tar.xz")), "elf_type_of_bin_node": elf_type(NODE20), "bin_node_sha256": sha256_file(NODE20)},
            "22.23.4-linux-x64": {"tarball_sha256": sha256_file(os.path.join(ROOT, "node-v22.23.4-linux-x64.tar.xz")), "elf_type_of_bin_node": elf_type(NODE22), "bin_node_sha256": sha256_file(NODE22)},
        },
        "shasums256_lines": {
            "20.19.5": osline(["sh", "-c", "grep ' node-v20.19.5-linux-x64.tar.xz$' %s/SHASUMS256-20.txt" % ROOT]),
            "22.23.4": osline(["sh", "-c", "grep ' node-v22.23.4-linux-x64.tar.xz$' %s/SHASUMS256-22.txt" % ROOT]),
        },
        "client_library": {"name": "node-fetch", "version": json.load(open(os.path.join(HERE, "pkg", "node_modules", "node-fetch", "package.json")))["version"],
                           "lib_index_js_sha256": sha256_file(os.path.join(HERE, "pkg", "node_modules", "node-fetch", "lib", "index.js"))},
        "payloads_hex": {"trigger8": T8, "trigger13": T13, "drain23m_bytes": 33 + 11 * 2097151 + 4 + 65 + 1},
    }
    json.dump(env, open(os.path.join(OUT, "environment.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("SAVED", OUT)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""phase40a: create one throwaway DO droplet (wb-r148) for the Linux x64 Node2Shell lab.
Only exact-name cleanup; never tag-based delete (see R145 incident note)."""
import base64, io, json, os, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TOK = r"C:/Users/austin/WorkBuddy/2026-12-07-momo/harness/do/.do_token"
NAME = "wb-r148"
TAG = "wb-temp-r147"


def api(method, path, body=None, tries=4):
    tok = io.open(TOK, encoding="utf-8").read().strip()
    data = json.dumps(body).encode() if body is not None else None
    last = ("NOATTEMPT", {})
    for i in range(tries):
        req = urllib.request.Request("https://api.digitalocean.com" + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json", "User-Agent": "wb-r148"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read().decode() or "{}"
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            try:
                b = json.loads(e.read().decode() or "{}")
            except Exception:
                b = {}
            last = (e.code, b)
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(1.5 * (i + 1)); continue
            return last
        except Exception as e:
            last = (type(e).__name__, {})
            time.sleep(1.5 * (i + 1))
    return last


def b64(p):
    return base64.b64encode(open(p, "rb").read()).decode()


def main():
    body = io.open(os.path.join(HERE, "lab_linux2.sh"), encoding="utf-8").read()
    for k, f in (("__ATTACKER_B64__", "lab/nf_attacker2.js"), ("__VICTIM_B64__", "lab/nf_victim.js"),
                 ("__RUNNER_B64__", "lab/run_lab2_linux.py")):
        body = body.replace(k, b64(os.path.join(HERE, f)))
    ud = body.encode("utf-8")
    print("user_data_bytes=%d" % len(ud))
    if len(ud) > 62000:
        print("TOO_BIG"); return 2

    st, dl = api("GET", "/v2/droplets?per_page=200")
    for d in (dl.get("droplets") or []):
        if d.get("name") == NAME:
            print("cleanup same-name id=%s" % d["id"]); api("DELETE", "/v2/droplets/%d" % d["id"])

    req_body = {"name": NAME, "region": "sgp1", "size": "s-1vcpu-1gb", "image": "ubuntu-22-04-x64",
                "tags": [TAG], "backups": False, "ipv6": False, "monitoring": False, "user_data": body}
    st, d = api("POST", "/v2/droplets", req_body)
    print("CREATE status=%s" % st)
    if st not in (201, 202):
        print(json.dumps(d)[:600]); return 3
    did = d["droplet"]["id"]
    info = {"id": did, "name": NAME, "tag": TAG, "created_at": time.strftime("%Y-%m-%d %H:%M:%S"), "ip": None}
    print("DROPLET_ID=%d" % did)
    for i in range(30):
        time.sleep(5)
        st, g = api("GET", "/v2/droplets/%d" % did)
        dr = g.get("droplet") or {}
        nets = (dr.get("networks") or {}).get("v4") or []
        pub = [n["ip_address"] for n in nets if n.get("type") == "public"]
        print("  t=%3ds status=%s ip=%s" % (5 * (i + 1), dr.get("status"), pub[0] if pub else "-"))
        if dr.get("status") == "active" and pub:
            info["ip"] = pub[0]
            break
    json.dump(info, open(os.path.join(HERE, "droplet.json"), "w", encoding="utf-8"), indent=1)
    return 0 if info["ip"] else 4


if __name__ == "__main__":
    sys.exit(main())

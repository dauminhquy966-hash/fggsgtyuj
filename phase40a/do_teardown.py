# -*- coding: utf-8 -*-
"""phase40a: DELETE the throwaway droplet and verify it is gone (GET 404 + name census)."""
import io, json, os, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TOK = r"C:/Users/austin/WorkBuddy/2026-12-07-momo/harness/do/.do_token"
info = json.load(open(os.path.join(HERE, "droplet.json"), encoding="utf-8"))
DID = int(info["id"])


def api(method, path):
    tok = io.open(TOK, encoding="utf-8").read().strip()
    req = urllib.request.Request("https://api.digitalocean.com" + path, method=method,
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
        return e.code, b


st, b = api("DELETE", "/v2/droplets/%d" % DID)
print("DELETE status=%s" % st)
gone = False
for i in range(20):
    time.sleep(3)
    st2, g = api("GET", "/v2/droplets/%d" % DID)
    print("  t=%2ds GET status=%s" % (3 * (i + 1), st2))
    if st2 == 404:
        gone = True
        break
st3, dl = api("GET", "/v2/droplets?per_page=200")
names = [d.get("name") for d in (dl.get("droplets") or [])]
same = names.count(info["name"])
print("404_verified=%s same_name_remaining=%d" % (gone, same))
res = {"deleted": st in (202, 204), "get_404": gone, "same_name_remaining": same, "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
json.dump(res, open(os.path.join(HERE, "evidence", "teardown.json"), "w", encoding="utf-8"), indent=1)
sys.exit(0 if (gone and same == 0) else 6)

import json, sys, time, random, string
sys.path.insert(0, "../phase4")
import bbr_client as c
T = open("token_p10.txt", encoding="utf-8").read().strip()
def rnd(n=7): return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))
name = rnd(); content = rnd(9)
out = []
def rec(tag, method, path, token=False, body=None):
    r = c.send(method, path, token=(T if token else None), json_body=body, timeout=25)
    j = c.jbody(r) if r.get("body") else None
    def red(o):
        if isinstance(o, dict): return {k: ("<redacted:%d>" % len(v) if k in ("token", "jwt") and isinstance(v, str) else red(v)) for k, v in o.items()}
        if isinstance(o, list): return [red(x) for x in o]
        return o
    print(f"{tag:24s} {method:5s} {r.get('status')} {json.dumps(red(j), ensure_ascii=False)[:300]}", flush=True)
    out.append({"tag": tag, "method": method, "status": r.get("status"), "body": red(j)})
    time.sleep(1.35)
    return j

j = rec("own_create", "POST", "/api/loan-officer/create", token=True, body={"productId": 9, "officerName": name, "officerAvatar": "", "expiresAt": "2027-03-01T00:00:00"})
d = (j or {}).get("data") or {}
oid, otok = d.get("id"), d.get("token")
print("own officer id", oid, "toklen", len(otok or ""), flush=True)
if oid and otok:
    sid = f"officer-{oid}-default"
    rec("own_sessions", "GET", "/api/loan-officer/sessions?token=" + otok)
    rec("own_send_anon", "POST", "/api/loan-officer/send", body={"token": otok, "sessionId": sid, "content": content, "customerName": "访客"})
    j2 = rec("own_messages_anon", "GET", "/api/loan-officer/messages?token=" + otok + "&sessionId=" + sid + "&limit=10")
    msgs = (j2 or {}).get("data") or []
    print("messages count", len(msgs), "last content match", any(content in (m.get("content") or "") for m in msgs if isinstance(m, dict)), flush=True)
    rec("own_delete", "DELETE", f"/api/loan-officer?id={oid}", token=True)
json.dump(out, open("evidence/p10_lo_send.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

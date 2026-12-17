import json, sys, time, random, string
sys.path.insert(0, "../phase4")
import bbr_client as c
T = open("token_p10.txt", encoding="utf-8").read().strip()
name = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(7))
print("rand name:", name)
out = []
r = c.send("POST", "/api/loan-officer/create", token=T, json_body={"productId": 34, "officerName": name, "officerAvatar": "", "expiresAt": "2027-02-01T00:00:00"}, timeout=25)
j = c.jbody(r)
d = (j or {}).get("data") or {}
print("create:", r.get("status"), json.dumps({"code": (j or {}).get("code"), "msg": (j or {}).get("msg"), "id": d.get("id"), "agentAccount": d.get("agentAccount"), "productId": d.get("productId"), "expiresAt": d.get("expiresAt"), "officerName": d.get("officerName")}, ensure_ascii=False))
out.append({"tag": "create_on_kftzc_product34", "status": r.get("status"), "code": (j or {}).get("code"), "msg": (j or {}).get("msg"), "data": {k: d.get(k) for k in ("id", "agentAccount", "productId", "officerName", "expiresAt", "status")}})
time.sleep(1.35)
new_id = d.get("id"); new_tok = d.get("token")
if new_id and new_tok:
    # confirm record content
    r2 = c.send("GET", f"/api/loan-officer?id={new_id}", token=T); j2 = c.jbody(r2); time.sleep(1.35)
    r3 = c.send("GET", "/api/loan-officer/info?token=" + new_tok); j3 = c.jbody(r3); time.sleep(1.35)
    print("info on new:", r3.get("status"), json.dumps({"code": (j3 or {}).get("code"), "msg": (j3 or {}).get("msg"), "acct": ((j3 or {}).get("data") or {}).get("agentAccount"), "hasJwt": bool(((j3 or {}).get("data") or {}).get("jwt"))}, ensure_ascii=False))
    r4 = c.send("GET", "/api/loan-officer/sessions?token=" + new_tok); j4 = c.jbody(r4); time.sleep(1.35)
    print("sessions on new:", r4.get("status"), (j4 or {}).get("code"), (j4 or {}).get("msg"), "count", len((j4 or {}).get("data") or []) if isinstance((j4 or {}).get("data"), list) else None)
    # cleanup: try delete the synthesized record
    r5 = c.send("DELETE", f"/api/loan-officer?id={new_id}", token=T); j5 = c.jbody(r5); time.sleep(1.35)
    print("delete new:", r5.get("status"), json.dumps(j5, ensure_ascii=False)[:200])
    r6 = c.send("GET", f"/api/loan-officer?id={new_id}", token=T); j6 = c.jbody(r6)
    print("after delete GET:", r6.get("status"), json.dumps(j6, ensure_ascii=False)[:160])
    out.append({"tag": "cleanup_delete", "delete_status": r5.get("status"), "delete_body": j5, "after": j6})
json.dump(out, open("evidence/p10_lo_create.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

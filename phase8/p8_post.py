# -*- coding: utf-8 -*-
"""Phase8 step2: anonymous state-change probes with harmless / nonexistent keys + CORS reflection."""
import json, sys, time
sys.path.insert(0, "../phase4")
import bbr_client as c

out = []

def rec(name, method, path, **kw):
    r = c.send(method, path, **kw)
    ct = (r.get("headers") or {}).get("Content-Type", "")
    raw = r.get("body") or b""
    j = c.jbody(r, limit=3000) if "json" in ct or raw[:1] in (b"{", b"[") else raw[:200].decode("utf-8", "replace")
    item = {"name": name, "method": method, "path": path, "status": r.get("status"),
            "len": len(raw), "body": j}
    out.append(item)
    print(f"{name:28s} {method:5s} {path[:48]:48s} {r.get('status')} {json.dumps(j, ensure_ascii=False)[:170]}", flush=True)
    time.sleep(1.4)

# 1) harmless probes against unauth endpoints using NONEXISTENT identifiers
rec("online_status_fake", "POST", "/api/chat/online-status",
    json_body={"username": "wbprobe_no_such", "userType": "agent", "isOnline": False})
rec("heartbeat_fake", "POST", "/api/chat/heartbeat", json_body={"username": "wbprobe_no_such"})
rec("session_note_fake", "POST", "/api/chat/session/note",
    json_body={"sessionKey": "wbprobe_no_such", "note": "x"})
rec("mark_read_fake", "POST", "/api/chat/mark-read", json_body={"sessionKey": "wbprobe_no_such"})
rec("read_position_fake", "POST", "/api/chat/read-position",
    json_body={"sessionKey": "wbprobe_no_such", "lastReadId": 0})
rec("track_visit_fake", "POST", "/api/chat/track-visit?linkId=999999&linkType=wbprobe",
    json_body={})
rec("block_session_fake", "POST", "/api/chat/block-session",
    json_body={"sessionKey": "wbprobe_no_such"})
rec("kakou_submit_empty", "POST", "/api/kakou-card/submit", json_body={})
rec("kakou_reset_fake", "DELETE", "/api/kakou-card/reset/wbprobe_no_such")
rec("clear_images_get_anon", "GET", "/api/chat/clear-images")
rec("sessions_batchdel_anon", "POST", "/api/chat/sessions/batch-delete", json_body={"sessionKeys": []})
rec("messages_batchdel_anon", "POST", "/api/chat/messages/batch-delete", json_body={"ids": []})
rec("admin_upload_anon", "POST", "/api/admin/upload", json_body={})

# 2) CORS reflection check on a public JSON endpoint with evil Origin
for origin in ["https://evil.example", "null"]:
    r = c.send("GET", "/api/chat/verify-agent?agentAccount=kftzc", headers={"Origin": origin})
    h = r.get("headers") or {}
    keep = {k: v for k, v in h.items() if k.lower().startswith(("access-control", "vary", "content-type"))}
    out.append({"name": "cors_" + origin, "status": r.get("status"), "headers": keep})
    print("CORS", origin, r.get("status"), keep, flush=True)
    time.sleep(1.4)

open("p8_post_sweep.json", "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=1))
print("saved", len(out))

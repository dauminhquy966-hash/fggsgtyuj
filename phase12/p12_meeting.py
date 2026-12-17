#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phase12b: meeting create/verify rate-limit + ownership probes on SELF-created meeting."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "phase4"))
from bbr_client import send, jbody
P = "http://127.0.0.1:7897"
T = open(os.path.join(HERE, "token_p12.txt"), encoding="utf-8").read().strip()
out = []
def call(tag, method, path, token=None, body=None, gap=1.2, limit=700):
    r = send(method, path, token=token, json_body=body, proxy=P, timeout=30)
    j = jbody(r, limit)
    out.append({"tag": tag, "method": method, "path": path, "auth": bool(token), "status": r.get("status"), "body": j})
    print(tag, r.get("status"), json.dumps(j, ensure_ascii=False)[:300], flush=True)
    if gap: time.sleep(gap)
    return r, j

_, j = call("meeting_create", "POST", "/api/meeting/create", token=T, body={"password": "4931"})
d = (j or {}).get("data") or {}
mid = d.get("meetingId") or d.get("roomId") or d.get("id")
print("meeting id:", mid, "resp keys:", list(d.keys()), flush=True)
if mid:
    call("meeting_my_active", "GET", "/api/meeting/my-active", token=T)
    call("meeting_exists_anon", "GET", "/api/meeting/exists?meetingId=" + mid)
    # brute-force style: 8 wrong passwords in quick succession, watch for 429/lock
    for i in range(8):
        call("verify_wrong_%d" % (i + 1), "POST", "/api/meeting/verify", body={"meetingId": mid, "password": "000%d" % (i + 1 % 9)}, gap=0.4)
    call("verify_correct", "POST", "/api/meeting/verify", body={"meetingId": mid, "password": "4931"})
    call("meeting_end_token", "POST", "/api/meeting/end", token=T, body={"meetingId": mid})
    call("meeting_exists_after_end", "GET", "/api/meeting/exists?meetingId=" + mid)
out.append({"meetingId": mid})
json.dump(out, open(os.path.join(HERE, "evidence", "p12_meeting.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("saved")

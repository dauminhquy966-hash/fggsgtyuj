# -*- coding: utf-8 -*-
"""Phase8 step3: authenticated checks on kakou-card (PII card) authorization + misc cross-account gates.
Only synthetic wb* sessions are touched; fake test data only.
"""
import json, sys, time
sys.path.insert(0, "../phase4")
import bbr_client as c

TOKEN = open("token_p8.txt", encoding="utf-8").read().strip()
KF_SESSION = "pz2026_wbxskft_kftzc"          # synthetic session we created on kftzc
KF_CODE = "kakou_" + KF_SESSION
out = []

def rec(name, method, path, **kw):
    r = c.send(method, path, token=TOKEN, **kw)
    ct = (r.get("headers") or {}).get("Content-Type", "")
    raw = r.get("body") or b""
    j = c.jbody(r, limit=4000) if "json" in ct or raw[:1] in (b"{", b"[") else raw[:160].decode("utf-8", "replace")
    item = {"name": name, "method": method, "path": path, "status": r.get("status"),
            "len": len(raw), "body": j}
    out.append(item)
    print(f"{name:26s} {method:6s} {path[:52]:52s} {r.get('status')} {json.dumps(j, ensure_ascii=False)[:200]}", flush=True)
    time.sleep(1.4)
    return item

# 0) identity + own session keys (only print synthetic wb* keys, redact others)
r = c.send("GET", "/api/auth/me", token=TOKEN)
me = (c.jbody(r) or {}).get("data") or {}
print("me:", r.get("status"), me.get("account"), me.get("role"), flush=True)
time.sleep(1.4)
r = c.send("GET", "/api/chat/sessions", token=TOKEN)
sess = (c.jbody(r) or {}).get("data") or []
keys = [s.get("sessionKey") for s in sess if isinstance(s, dict)]
wb = [k for k in keys if k and str(k).startswith("pz2026_wb")]
print("own sessions:", len(keys), "synthetic wb:", wb, flush=True)
time.sleep(1.4)

# 1) control: bogus code, and kftzc pageCode before any submission
rec("latest_bogus", "GET", "/api/kakou-card/latest/kakou_wbprobe_none")
rec("check_kftzc_code_pre", "GET", "/api/kakou-card/check/" + KF_CODE)
rec("latest_kftzc_pre", "GET", "/api/kakou-card/latest/" + KF_CODE)
rec("blocked_sessions_kftzc", "GET", "/api/chat/blocked-sessions?agentAccount=kftzc")

# 2) submit fake PII test record into synthetic kftzc session (pageCode = kakou_<sessionKey>)
fake = {"pageCode": KF_CODE, "realName": "WB测试勿用", "idCard": "000000000000000000",
        "bankCard": "0000000000000000", "phone": "13800000000"}
rec("submit_fake_kftzc", "POST", "/api/kakou-card/submit", json_body=fake)

# 3) read it back with the low-priv token of a DIFFERENT account (@xk5520) -> authz check
rec("check_kftzc_code_post", "GET", "/api/kakou-card/check/" + KF_CODE)
rec("latest_kftzc_post", "GET", "/api/kakou-card/latest/" + KF_CODE)

# 4) cleanup attempts on synthetic code
rec("reset_del_kftzc", "DELETE", "/api/kakou-card/reset/" + KF_CODE)
rec("reset_post_kftzc", "POST", "/api/kakou-card/reset/" + KF_CODE)
rec("latest_kftzc_after_reset", "GET", "/api/kakou-card/latest/" + KF_CODE)

open("p8_auth_kakou.json", "w", encoding="utf-8").write(json.dumps(out, ensure_ascii=False, indent=1))
print("saved", len(out))

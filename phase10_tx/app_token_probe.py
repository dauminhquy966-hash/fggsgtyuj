#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PH10-APP-01: does txzxkf.com gateway accept the APK's x-rcs-app token? Read-only GETs, VPS only."""
import json, ssl, time, urllib.request, urllib.error, urllib.parse
BASE="https://txzxkf.com"
CTX=ssl.create_default_context(); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
UA="TencentKFApp/8.0 (Android)"
TOKEN="97bdd23a26263d72434c6883942ab1ae3670837b"
V1="wvnj5nfobf3u6j2"
def get(path, hdr):
    h={"User-Agent":UA,"Accept":"application/json","Referer":"http://txzxkf.com/"}; h.update(hdr)
    r=urllib.request.Request(BASE+path, headers=h, method="GET")
    try:
        with urllib.request.urlopen(r, timeout=20, context=CTX) as resp:
            return resp.status, resp.read().decode("utf-8","replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8","replace")
    except Exception as e:
        return -1, "ERR:%s"%e
def show(name, path, hdr):
    st, b = get(path, hdr)
    try:
        j=json.loads(b); s={"totalItems":j.get("totalItems"),"message":str(j.get("message",""))[:100],"status":j.get("status")}
    except Exception:
        s={"raw":b[:120]}
    print("%-34s %s %s" % (name, st, json.dumps(s, ensure_ascii=False)))
    time.sleep(1.05)
f1=urllib.parse.quote("(sender_type='agent' && (ticket='gupwc8nxd7y87t1'))")
p1="/api/collections/messages/records?perPage=1&sort=-created&filter="+f1
show("A app-token-only", p1, {"x-rcs-app":TOKEN})
show("B app-token+client+gate+epoch", p1, {"x-rcs-app":TOKEN,"x-rcs-client":"web","x-rcs-gate":"","x-rcs-epoch":"50"})
show("C app-token+visitor+epoch", p1, {"x-rcs-app":TOKEN,"x-rcs-visitor":V1,"x-rcs-client":"web","x-rcs-gate":"","x-rcs-epoch":"50"})
show("D app-token other-ticket-no-scope", "/api/collections/messages/records?perPage=1&sort=-created&filter="+urllib.parse.quote("(sender_type='agent' && (ticket='93gfmexo7i1099s'))"), {"x-rcs-app":TOKEN,"x-rcs-client":"web","x-rcs-gate":"","x-rcs-epoch":"50"})
show("E app-token all-messages", "/api/collections/messages/records?perPage=1&filter="+urllib.parse.quote("id!=''"), {"x-rcs-app":TOKEN,"x-rcs-client":"web","x-rcs-gate":"","x-rcs-epoch":"50"})
show("F app-token /api/rcs/me", "/api/rcs/me", {"x-rcs-app":TOKEN})

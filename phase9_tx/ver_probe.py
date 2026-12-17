#!/usr/bin/env python3
# Read-only PB version-marker probes over visitor token (run on VPS).
import json, ssl, http.client, urllib.parse, time, datetime, sys

HOST="txzxkf.com"; V1="wvnj5nfobf3u6j2"
CTX=ssl.create_default_context(); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE

def req(method, path, visitor=None, epoch=None, ua=None):
    h={"Accept":"application/json","User-Agent":ua or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","Origin":"https://"+HOST,"Referer":"https://"+HOST+"/"}
    if visitor:
        h.update({"x-rcs-visitor":visitor,"x-rcs-client":"web","x-rcs-gate":"","x-rcs-epoch":str(epoch)})
    c=http.client.HTTPSConnection(HOST,443,timeout=15,context=CTX)
    c.request(method,path,headers=h)
    r=c.getresponse(); raw=r.read(); st=r.status; hd={k.lower():v for k,v in r.getheaders()}
    c.close()
    return st, raw, hd

out={"ts":datetime.datetime.now(datetime.timezone.utc).isoformat(),"tests":[]}
st,raw,hd=req("GET","/api/rcs/data/epoch")
print("epoch:",st,raw[:200])
try:
    ep=json.loads(raw)
    epoch=ep.get("epoch") or ep.get("data",{}).get("epoch") or 50
except Exception:
    epoch=50
out["epoch"]=epoch

def t(name, q):
    st,raw,hd=req("GET","/api/collections/tickets/records?"+q,visitor=V1,epoch=epoch)
    try: body=json.loads(raw)
    except Exception: body=raw.decode("utf-8","replace")[:400]
    if isinstance(body,dict) and isinstance(body.get("items"),list):
        body={"totalItems":body.get("totalItems"),"page":body.get("page"),"perPage":body.get("perPage"),"n_items":len(body["items"]),"head":(body["items"][0] if body["items"] else None)}
        if isinstance(body.get("head"),dict): body["head"]={k:body["head"].get(k) for k in ("id","status","user_id") }
    rec={"name":name,"query":q,"status":st,"body":body}
    out["tests"].append(rec)
    print(name,"->",st,json.dumps(body,ensure_ascii=False)[:260])
    time.sleep(0.6)

base="user_id='%s'" % V1
t("baseline", urllib.parse.urlencode({"perPage":"1","filter":base}))
t("perPage_abc", urllib.parse.urlencode({"perPage":"abc","filter":base}))
t("page_0", urllib.parse.urlencode({"page":"0","filter":base}))
t("perPage_9999", urllib.parse.urlencode({"perPage":"9999","filter":base}))
t("bad_filter_paren", urllib.parse.urlencode({"perPage":"1","filter":"("}))
t("geodistance", urllib.parse.urlencode({"perPage":"1","filter":base+" || geoDistance(0,0,1,1) >= 0"}))
t("strftime", urllib.parse.urlencode({"perPage":"1","filter":base+" || strftime('%Y', created) = '2026'"}))
t("sort_bad", urllib.parse.urlencode({"perPage":"1","filter":base,"sort":"zzz_nofield"}))
t("fields_bad", urllib.parse.urlencode({"perPage":"1","filter":base,"fields":"zzz_nofield"}))

json.dump(out,open("/root/phase9_tx/ver_probe_target.json","w"),ensure_ascii=False,indent=1)

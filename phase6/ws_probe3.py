# -*- coding: utf-8 -*-
"""Phase6 step3b (fixed): global channel / cross-account subscribe delivery tests."""
import asyncio, json, socket, ssl, sys, time
import websockets
sys.path.insert(0, "../phase4")
import bbr_client as c

PROXY = ("127.0.0.1", 7897); HOST = "yjkftzczczc.yjkft.bbroot.com"; PORT = 443
TOKEN = open("token_xk5520_p6.txt", encoding="utf-8").read().strip()

def proxy_tcp():
    s = socket.create_connection(PROXY, timeout=15)
    s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n" % (HOST, PORT, HOST, PORT)).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        ch = s.recv(4096)
        if not ch: raise RuntimeError("proxy closed")
        buf += ch
    if b" 200 " not in buf.split(b"\r\n")[0]: raise RuntimeError("CONNECT failed")
    return s

async def run_case(label, query, frames, trigger, listen=6.0):
    out = {"label": label, "query": query.replace(TOKEN, "<token>"), "events": []}
    try:
        async with websockets.connect("wss://%s/ws/chat?%s" % (HOST, query), sock=proxy_tcp(),
                                      ssl=ssl.create_default_context(), server_hostname=HOST,
                                      open_timeout=12, ping_interval=None, close_timeout=3,
                                      max_size=131072, user_agent_header="Mozilla/5.0") as ws:
            out["opened"] = True
            for fr in frames:
                await ws.send(json.dumps(fr, ensure_ascii=False)); out["events"].append({"dir": "sent", "data": fr})
            t0 = time.time(); triggered = False
            while time.time() - t0 < listen:
                if not triggered and time.time() - t0 >= 1.5:
                    triggered = True
                    r = c.send("POST", "/api/chat/send", json_body=trigger)
                    out["events"].append({"dir": "trigger", "status": r.get("status"), "msg": (c.jbody(r) or {}).get("msg")})
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=0.4)
                except asyncio.TimeoutError:
                    continue
                except websockets.ConnectionClosed as e:
                    out["events"].append({"dir": "closed", "code": e.rcvd.code if e.rcvd else None}); break
                try:
                    d = json.loads(msg if isinstance(msg, str) else msg.decode("utf-8", "replace"))
                    out["events"].append({"dir": "recv", "data": {k: d.get(k) for k in ("type", "sessionId", "sessionKey", "content", "msg")} if isinstance(d, dict) else d})
                except Exception:
                    out["events"].append({"dir": "recv_raw", "data": str(msg)[:200]})
            try: await ws.close()
            except Exception: pass
    except Exception as e:
        out["opened"] = False; out["error"] = repr(e)
    return out

async def main():
    res = []
    # A) own account, subscribe ONLY "global" -> does global push newMessage for own sessions?
    a = await run_case("own_agent_global_only", "agentAccount=%40xk5520&token=" + TOKEN,
                       [{"action": "subscribe", "sessionId": "global"}],
                       {"sessionId": "pz2026_wbtestx1_@xk5520", "agentAccount": "@xk5520", "speakerType": 1,
                        "content": "WS_GLOBAL_TEST", "customerName": "pz2026_wbtestx1"})
    res.append(a); await asyncio.sleep(1.5)

    # B) token=@xk5520 but agentAccount=kftzc, subscribe global only; trigger a NEW session under kftzc
    b = await run_case("cross_account_kftzc_global", "agentAccount=kftzc&token=" + TOKEN,
                       [{"action": "subscribe", "sessionId": "global"}],
                       {"sessionId": "pz2026_wbxsws_kftzc", "agentAccount": "kftzc", "speakerType": 1,
                        "content": "WS_PING_BENIGN", "customerName": "pz2026_wbxsws"})
    res.append(b); await asyncio.sleep(1.5)

    # C) our token, subscribe the kftzc session directly; trigger another message on the same NEW session
    cse = await run_case("cross_subscribe_kftzc_session", "agentAccount=%40xk5520&token=" + TOKEN,
                         [{"action": "subscribe", "sessionId": "pz2026_wbxsws_kftzc"}],
                         {"sessionId": "pz2026_wbxsws_kftzc", "agentAccount": "kftzc", "speakerType": 1,
                          "content": "WS_PING_2", "customerName": "pz2026_wbxsws"})
    res.append(cse)
    json.dump(res, open("ws_probe3.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    for r in res:
        print("==", r["label"], "opened", r.get("opened"), r.get("error", ""))
        for e in r["events"]:
            print("   ", e.get("dir"), json.dumps(e.get("data"), ensure_ascii=False)[:200])
        print()

asyncio.run(main())

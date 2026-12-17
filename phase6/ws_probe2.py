# -*- coding: utf-8 -*-
"""Phase6 step3: WebSocket authorization probes over Clash HTTP proxy."""
import asyncio, json, socket, ssl, sys, time, urllib.request
import websockets
sys.path.insert(0, "../phase4")
import bbr_client as c

PROXY = ("127.0.0.1", 7897)
HOST = "yjkftzczczc.yjkft.bbroot.com"
PORT = 443
TOKEN = open("token_xk5520_p6.txt", encoding="utf-8").read().strip()

def proxy_tcp():
    s = socket.create_connection(PROXY, timeout=15)
    req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n" % (HOST, PORT, HOST, PORT)).encode()
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("proxy closed during CONNECT")
        buf += chunk
    head, _ = buf.split(b"\r\n\r\n", 1)
    if b" 200 " not in head.split(b"\r\n")[0]:
        raise RuntimeError("CONNECT failed: %r" % head[:80])
    return s

async def ws_case(label, query, frames, listen=3.5, trigger=None):
    uri = "wss://%s/ws/chat?%s" % (HOST, query)
    out = {"label": label, "query": query.replace(TOKEN, "<token>"), "events": []}
    try:
        async with websockets.connect(uri, sock=proxy_tcp(), ssl=ssl.create_default_context(),
                                      server_hostname=HOST, open_timeout=12, ping_interval=None,
                                      close_timeout=3, max_size=65536, user_agent_header="Mozilla/5.0") as ws:
            out["opened"] = True
            out["events"].append({"dir": "open"})
            for fr in frames:
                await ws.send(json.dumps(fr, ensure_ascii=False))
                out["events"].append({"dir": "sent", "data": fr})
            end = time.time() + listen
            if trigger:
                await asyncio.sleep(trigger.get("delay", 1.5))
                r = c.send("POST", "/api/chat/send", json_body=trigger["body"])
                out["events"].append({"dir": "trigger", "status": r.get("status"), "msg": (c.jbody(r) or {}).get("msg")})
            while time.time() < end:
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=max(0.1, end - time.time()))
                except asyncio.TimeoutError:
                    break
                except websockets.ConnectionClosed as e:
                    out["events"].append({"dir": "closed", "code": e.rcvd.code if e.rcvd else None,
                                          "reason": (e.rcvd.reason if e.rcvd else str(e))})
                    break
                s = msg if isinstance(msg, str) else msg.decode("utf-8", "replace")
                try:
                    out["events"].append({"dir": "recv", "data": json.loads(s)})
                except Exception:
                    out["events"].append({"dir": "recv_raw", "data": s[:300]})
            try:
                await ws.close()
            except Exception:
                pass
    except Exception as e:
        out["opened"] = False
        resp = getattr(e, "response", None)
        if resp is not None:
            out["http_status"] = getattr(resp, "status_code", None)
        out["error"] = repr(e)
    return out

async def main():
    res = []
    # Control 1: our token, own agentAccount -> expect connected, subscribe global, receive newMessage triggered by anon send
    case = await ws_case("ctrl_own_agent_global", "agentAccount=%40xk5520&token=" + TOKEN,
                         [{"action": "ping"}, {"action": "subscribe", "sessionId": "global"},
                          {"action": "subscribe", "sessionId": "pz2026_wbtestx1_@xk5520"}],
                         listen=5.0,
                         trigger={"delay": 1.5, "body": {"sessionId": "pz2026_wbtestx1_@xk5520", "agentAccount": "@xk5520",
                                                          "speakerType": 1, "content": "WS_CTRL_PING", "customerName": "pz2026_wbtestx1"}})
    res.append(case)
    print(json.dumps(case, ensure_ascii=False)[:1500])
    await asyncio.sleep(1.5)

    # Test 2: our (role=user) token claiming agentAccount=kftzc (admin) -> does server bind token to account?
    case = await ws_case("cross_agent_kftzc_with_user_token", "agentAccount=kftzc&token=" + TOKEN,
                         [{"action": "ping"}, {"action": "subscribe", "sessionId": "global"}], listen=3.5)
    res.append(case)
    print(json.dumps(case, ensure_ascii=False)[:1500])
    await asyncio.sleep(1.5)

    # Test 3: our token but agentAccount=random -> still accepted?
    case = await ws_case("bogus_agent_with_user_token", "agentAccount=zz_nouser_9x2k&token=" + TOKEN,
                         [{"action": "ping"}], listen=2.5)
    res.append(case)
    print(json.dumps(case, ensure_ascii=False)[:1200])
    await asyncio.sleep(1.5)

    # Test 4: anonymous, subscribe to a session not ours (the kftzc-targeted session) -> can we eavesdrop?
    case = await ws_case("anon_subscribe_other_session", "sessionId=pz2026_wbxskft_kftzc",
                         [{"action": "ping"}, {"action": "subscribe", "sessionId": "pz2026_wbxskft_kftzc"}], listen=2.5)
    res.append(case)
    print(json.dumps(case, ensure_ascii=False)[:1200])
    json.dump(res, open("ws_probe2.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

asyncio.run(main())

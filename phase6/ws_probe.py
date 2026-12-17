# -*- coding: utf-8 -*-
"""Minimal WebSocket probe over the local Clash HTTP proxy (stdlib + websockets)."""
import asyncio, json, socket, ssl, sys, time
import websockets

PROXY = ("127.0.0.1", 7897)
HOST = "yjkftzczczc.yjkft.bbroot.com"
PORT = 443

def proxy_tcp():
    s = socket.create_connection(PROXY, timeout=15)
    req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n" % (HOST, PORT, HOST, PORT)).encode()
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("proxy closed during CONNECT: %r" % buf)
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    status = head.split(b"\r\n")[0].decode(errors="replace")
    if " 200 " not in status:
        raise RuntimeError("proxy CONNECT failed: %s" % status)
    return s

async def probe(label, path, send_frames=None, listen=4.0):
    uri = "wss://%s%s" % (HOST, path)
    ctx = ssl.create_default_context()
    sock = proxy_tcp()
    out = {"label": label, "path": path.replace("token=", "token=<redacted>&"), "events": []}
    try:
        async with websockets.connect(
            uri, sock=sock, ssl=ctx, server_hostname=HOST,
            open_timeout=12, ping_interval=None, close_timeout=3,
            max_size=65536, user_agent_header="Mozilla/5.0",
        ) as ws:
            out["opened"] = True
            out["events"].append({"t": 0, "dir": "open"})
            for fr in (send_frames or []):
                await ws.send(json.dumps(fr, ensure_ascii=False))
                out["events"].append({"dir": "sent", "data": fr})
            end = time.time() + listen
            while time.time() < end:
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=max(0.1, end - time.time()))
                except asyncio.TimeoutError:
                    break
                except websockets.ConnectionClosed as e:
                    out["events"].append({"dir": "closed", "code": e.rcvd.code if e.rcvd else None, "reason": (e.rcvd.reason if e.rcvd else str(e))})
                    break
                s = msg if isinstance(msg, str) else msg.decode("utf-8", "replace")
                try:
                    out["events"].append({"dir": "recv", "data": json.loads(s)})
                except Exception:
                    out["events"].append({"dir": "recv_raw", "data": s[:500]})
            try:
                await ws.close()
            except Exception:
                pass
    except Exception as e:
        out["opened"] = False
        code = getattr(e, "response", None)
        if code is not None:
            out["http_status"] = getattr(code, "status_code", None)
            out["http_body"] = (getattr(code, "body", b"") or b"")[:300].decode("utf-8", "replace")
        else:
            out["error"] = repr(e)
    return out

async def main():
    cases = []
    # 1) no credentials, claim to be admin agent
    cases.append(await probe("agent_no_token_kftzc", "/ws/chat?agentAccount=kftzc", [{"action": "ping"}], 3.0))
    await asyncio.sleep(1.4)
    # 2) no credentials, customer sessionId flow with our own known sessionKey
    cases.append(await probe("customer_session_own", "/ws/chat?sessionId=pz2026_yeqea4sw_%40xk5520",
                             [{"action": "ping"}, {"action": "subscribe", "sessionId": "pz2026_yeqea4sw_@xk5520"}], 3.0))
    print(json.dumps(cases, ensure_ascii=False, indent=1))

asyncio.run(main())

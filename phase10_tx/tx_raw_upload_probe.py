#!/usr/bin/env python3
"""Raw single-connection TLS+h2 ingest throughput probe (benign, no state change).

Sends RFC 7540 unknown frame types (type 0xFA), which nginx must ignore
(`type >= NGX_HTTP_V2_FRAME_STATES` -> ngx_http_v2_state_skip). No streams are
opened, no flow control is touched, no DATA/HEADERS/WINDOW_UPDATE is sent.
A trailing PING is acknowledged only after nginx has consumed every preceding
byte, giving an end-to-end upload rate for one connection.

Purpose: measure how fast 38.55.99.8:443 can ingest one h2 connection (needed
to estimate wall time for the 119 GiB CVE-2026-123007 schedule).
"""
import argparse, datetime, hashlib, json, socket, ssl, sys, time

MAX = 0x7fffffff
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
ACK, END_HEADERS = 1, 4
KIND = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
        5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="38.55.99.8")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--sni", default="txzxkf.com")
    ap.add_argument("--total-mib", type=float, default=64.0)
    ap.add_argument("--frame-payload", type=int, default=16384)
    ap.add_argument("--frame-type", type=int, default=250)
    ap.add_argument("--batch-frames", type=int, default=16)
    ap.add_argument("--ack-timeout", type=float, default=60.0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    total = int(args.total_mib * 1024 * 1024)
    if args.frame_payload > 0xffffff:
        raise SystemExit("frame-payload too large")
    payload = b"\x00" * args.frame_payload
    one = frame(args.frame_type, 0, 0, payload)
    batch = one * args.batch_frames
    ev = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": f"{args.ip}:{args.port}", "sni": args.sni,
        "total_bytes_planned": total, "frame_payload": args.frame_payload,
        "frame_type": args.frame_type, "batch_frames": args.batch_frames,
        "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
    }

    raw = socket.socket()
    raw.settimeout(8)
    t_conn = time.monotonic()
    raw.connect((args.ip, args.port))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2"])
    s = ctx.wrap_socket(raw, server_hostname=args.sni)
    if s.selected_alpn_protocol() != "h2":
        raise RuntimeError("server did not negotiate h2")
    ev["alpn"], ev["tls"] = s.selected_alpn_protocol(), s.version()
    ev["connect_s"] = round(time.monotonic() - t_conn, 3)

    # empty client SETTINGS + ACK so the server's SETTINGS exchange completes
    s.sendall(PREFACE + frame(SETTINGS, 0, 0) + frame(SETTINGS, ACK, 0))

    sent = 0
    t0 = time.monotonic()
    while sent < total:
        n = min(len(batch), total - sent)
        s.sendall(batch[:n])
        sent += n
    t_send = time.monotonic() - t0
    # trailing PING: ACK arrives only after nginx processed all preceding bytes
    t1 = time.monotonic()
    s.sendall(frame(PING, 0, 0, b"SPD-SYNC"))

    s.settimeout(0.5)
    buf = bytearray()
    ack = False
    frames_seen = []
    goaway = []
    closed = False
    deadline = time.monotonic() + args.ack_timeout
    while time.monotonic() < deadline:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            if ack:
                break
            continue
        except OSError as e:
            frames_seen.append({"kind": "SOCKERR", "err": str(e)})
            closed = True
            break
        if not chunk:
            closed = True
            break
        buf.extend(chunk)
        while len(buf) >= 9:
            ln = int.from_bytes(buf[:3], "big")
            if len(buf) < 9 + ln:
                break
            kind, flags = buf[3], buf[4]
            sid = int.from_bytes(buf[5:9], "big") & MAX
            p = bytes(buf[9:9 + ln])
            del buf[:9 + ln]
            name = KIND.get(kind, str(kind))
            item = {"kind": name, "flags": flags, "stream": sid, "len": ln}
            if kind == PING:
                item["payload"] = p.hex()
                if flags & ACK and sid == 0 and p == b"SPD-SYNC":
                    ack = True
                    t_ack = time.monotonic() - t1
            if kind == GOAWAY and ln >= 8:
                item["last_stream"] = int.from_bytes(p[:4], "big") & MAX
                item["err"] = int.from_bytes(p[4:8], "big")
                goaway.append(item)
            if len(frames_seen) < 40:
                frames_seen.append(item)
        if ack:
            break
    try:
        s.close()
    except OSError:
        pass

    ev.update({
        "bytes_sent": sent,
        "send_elapsed_s": round(t_send, 3),
        "send_rate_mb_s": round(sent / t_send / 1e6, 2) if t_send > 0 else None,
        "ack_after_send_s": round(t_ack, 3) if ack else None,
        "end_to_end_s": round(t_send + (t_ack if ack else 0), 3) if ack else None,
        "end_to_end_mb_s": (round(sent / (t_send + (t_ack if ack else 0)) / 1e6, 2)
                            if ack else None),
        "ping_ack": ack,
        "closed": closed,
        "goaway": goaway,
        "frames_seen": frames_seen,
    })
    if args.out:
        json.dump(ev, open(args.out, "w"), ensure_ascii=False, indent=1)
    print(json.dumps(ev, ensure_ascii=False, indent=1))
    return 0 if (ack and not goaway and not closed) else 1


if __name__ == "__main__":
    sys.exit(main())

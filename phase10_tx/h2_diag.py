#!/usr/bin/env python3
"""Diagnose nginx HTTP/2 SETTINGS and oversized-frame tolerance (read-only-ish)."""
import socket, ssl, struct, sys, time

HOST, PORT, SNI = "38.55.99.8", 443, "txzxkf.com"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
NAMES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
         5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_frames(sock, duration, limit=40):
    out = []
    end = time.time() + duration
    while time.time() < end and len(out) < limit:
        sock.settimeout(max(0.2, end - time.time()))
        try:
            h = read_exact(sock, 9)
        except socket.timeout:
            break
        except OSError as e:
            out.append(("ERR", str(e)))
            break
        if not h:
            out.append(("CLOSED", ""))
            break
        ln = int.from_bytes(h[:3], "big")
        kind, flags = h[3], h[4]
        sid = int.from_bytes(h[5:9], "big") & 0x7fffffff
        try:
            pl = read_exact(sock, ln) if ln else b""
        except socket.timeout:
            out.append(("TIMEOUT_PAYLOAD", f"{NAMES.get(kind,kind)} len={ln}"))
            break
        if pl is None:
            out.append(("CLOSED_MIDFRAME", ""))
            break
        item = {"kind": NAMES.get(kind, kind), "flags": flags, "stream": sid, "len": ln}
        if kind == 4 and not (flags & 1):
            sets = []
            for i in range(0, len(pl) - 5, 6):
                k = int.from_bytes(pl[i:i+2], "big")
                v = int.from_bytes(pl[i+2:i+6], "big")
                sets.append((k, v))
            item["settings"] = sets
        if kind == 7 and len(pl) >= 8:
            item["last_stream"] = int.from_bytes(pl[:4], "big") & 0x7fffffff
            item["err"] = int.from_bytes(pl[4:8], "big")
        if kind == 3 and len(pl) == 4:
            item["err"] = int.from_bytes(pl, "big")
        out.append(item)
    return out


def connect():
    raw = socket.create_connection((HOST, PORT), timeout=5)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    s = ctx.wrap_socket(raw, server_hostname=SNI)
    return s


def init_settings():
    return frame(4, 0, 0, b"\x00\x01\x00\x00\x00\x00\x00\x04\x00\x00\xff\xff")


def req(stream, pad=0):
    # HPACK: :method GET(0x82), :scheme https(0x87), :authority literal idx1, :path idx4, range idx50
    auth = b"txzxkf.com"
    path = b"/index.html"
    rng = b"bytes=0-895"
    lits = b""
    lits += b"\x01" + bytes([len(auth)]) + auth
    lits += b"\x04" + bytes([len(path)]) + path
    lits += b"\x32" + bytes([len(rng)]) + rng
    block = b"\x20" * pad + b"\x82\x87" + lits
    return frame(1, 1 | 4, stream, block)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "settings"
    s = connect()
    s.sendall(PREFACE + init_settings())
    print("ALPN:", s.selected_alpn_protocol(), "TLS:", s.version())
    if mode == "settings":
        for f in read_frames(s, 1.5):
            print("  ", f)
        s.sendall(frame(4, 1, 0))
        s.sendall(req(1))
        for f in read_frames(s, 2.0):
            print("  ", f)
    elif mode.startswith("pad"):
        pad = int(mode[3:])
        print("sending HEADERS with padding", pad)
        s.sendall(frame(4, 1, 0))
        t0 = time.time()
        s.sendall(req(1, pad=pad))
        for f in read_frames(s, 3.0):
            if f.get("kind") == "DATA":
                print("   DATA stream", f["stream"], "len", f["len"])
            else:
                print("  ", f)
        print("elapsed", round(time.time() - t0, 2))
    s.close()


if __name__ == "__main__":
    main()

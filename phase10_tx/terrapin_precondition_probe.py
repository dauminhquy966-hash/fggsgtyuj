#!/usr/bin/env python3
"""CVE-2023-48795 (Terrapin) precondition probe - banner + KEXINIT only.

Opens one TCP connection, exchanges version strings and reads the server's
SSH_MSG_KEXINIT (no key exchange is completed, no authentication attempted).
Reports whether the server lacks the strict-KEX extension and offers
chacha20-poly1305 / CBC-EtM ciphers (Terrapin preconditions).

Outputs verdict TERRAPIN_PRECONDITION_MET / NOT_MET / INCONCLUSIVE.
"""
import argparse, datetime, json, socket, struct, sys, time

SSH_MSG_KEXINIT = 20


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def read_packet(sock):
    hdr = recv_exact(sock, 4)
    plen = struct.unpack(">I", hdr)[0]
    if plen > 35000:
        raise ValueError("bad packet length %d" % plen)
    body = recv_exact(sock, plen)
    padlen = body[0]
    payload = body[1:plen - padlen]
    return payload


def parse_namelist(buf, off):
    (ln,) = struct.unpack(">I", buf[off:off + 4])
    off += 4
    val = buf[off:off + ln].decode("ascii", "replace")
    off += ln
    return [x for x in val.split(",") if x], off


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="38.55.99.8")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--banner", default="SSH-2.0-Probe_1.0")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    ev = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
          "host": args.host, "port": args.port, "cve": "CVE-2023-48795"}
    s = socket.create_connection((args.host, args.port), timeout=args.timeout)
    s.settimeout(args.timeout)
    try:
        banner = b""
        while not banner.endswith(b"\n"):
            ch = s.recv(1)
            if not ch:
                raise EOFError("closed before banner")
            banner += ch
        ev["server_banner"] = banner.decode("ascii", "replace").strip()
        s.sendall((args.banner + "\r\n").encode("ascii"))
        payload = None
        for _ in range(4):
            p = read_packet(s)
            if p and p[0] == SSH_MSG_KEXINIT:
                payload = p
                break
        if payload is None:
            ev["verdict"] = "INCONCLUSIVE"
            ev["error"] = "no KEXINIT received"
        else:
            # payload[0]=msg, [1..16]=cookie, then 10 name-lists + bool + uint32
            off = 17
            names = ["kex_algorithms", "server_host_key_algorithms",
                     "encryption_algorithms_client_to_server",
                     "encryption_algorithms_server_to_client",
                     "mac_algorithms_client_to_server",
                     "mac_algorithms_server_to_client",
                     "compression_algorithms_client_to_server",
                     "compression_algorithms_server_to_client",
                     "languages_client_to_server", "languages_server_to_client"]
            parsed = {}
            for name in names:
                lst, off = parse_namelist(payload, off)
                parsed[name] = lst
            ev["kexinit"] = parsed
            kex = parsed["kex_algorithms"]
            enc = parsed["encryption_algorithms_client_to_server"]
            mac = parsed["mac_algorithms_client_to_server"]
            strict_ext = any(x.startswith("kex-strict-") for x in kex)
            chacha = any("chacha20-poly1305" in x for x in enc)
            cbcmac = any(x.endswith("-etm@openssh.com") or "-cbc" in x for x in enc + mac)
            ev["strict_kex_extension"] = strict_ext
            ev["offers_chacha20_poly1305"] = chacha
            ev["offers_cbc_or_etm"] = cbcmac
            if (not strict_ext) and (chacha or cbcmac):
                ev["verdict"] = "TERRAPIN_PRECONDITION_MET"
            else:
                ev["verdict"] = "TERRAPIN_PRECONDITION_NOT_MET"
    except Exception as e:
        ev["error"] = type(e).__name__ + ": " + str(e)
        ev["verdict"] = "INCONCLUSIVE"
    finally:
        try:
            s.close()
        except OSError:
            pass
    if args.out:
        json.dump(ev, open(args.out, "w"), ensure_ascii=False, indent=1)
    print(json.dumps(ev, ensure_ascii=False, indent=1))
    return 0 if ev.get("verdict") == "TERRAPIN_PRECONDITION_MET" else 1


if __name__ == "__main__":
    sys.exit(main())

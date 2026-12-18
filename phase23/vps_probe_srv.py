#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Temporary VPS :80 probe for phase23 (candidates A/B). Deployed to /tmp/q7k2srv/srv.py, systemd q7k2probe.
Logs every request (method/path/headers/body head) to /tmp/q7k2srv/access.log.
Serves /q7k2.png (1x1 PNG), /q7k2h.png (HTML body with .png suffix), anything else -> 418.
"""
import http.server
import json
import socketserver
import struct
import time
import zlib

LOG = "/tmp/q7k2srv/access.log"


def _png_1x1():
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


PNG = _png_1x1()
HTML = b"<html><body><h1>q7k2h probe</h1><script>document.title='q7k2h'</script></body></html>"


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n > 0 else b""
        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "method": self.command, "path": self.path,
               "client": self.client_address[0], "headers": dict(self.headers.items()),
               "body_len": len(body), "body_head": body[:160].decode("latin1")}
        try:
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass
        p = self.path.split("?")[0]
        if p == "/q7k2.png":
            data, ct, code = PNG, "image/png", 200
        elif p == "/q7k2h.png":
            data, ct, code = HTML, "text/html; charset=utf-8", 200
        else:
            data, ct, code = b"q7k2ok\n", "text/plain", 418
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _handle

    def log_message(self, *a):
        pass


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", 80), H).serve_forever()

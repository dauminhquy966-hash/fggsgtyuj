#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minimal HTTP client for bbr phase4 probes (urllib only, proxy-aware, TLS unverified)."""
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = "https://yjkftzczczc.yjkft.bbroot.com"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def _opener(proxy):
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy, "http": proxy}),
            urllib.request.HTTPSHandler(context=CTX))
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def multipart(fields=None, files=None):
    """files: list of (name, filename, content_type, bytes)."""
    boundary = "----wb" + uuid.uuid4().hex
    out = []
    for k, v in (fields or {}).items():
        out.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                    % (boundary, k, v)).encode("utf-8"))
    for name, filename, ctype, data in (files or []):
        head = ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                "Content-Type: %s\r\n\r\n" % (boundary, name, filename, ctype))
        out.append(head.encode("utf-8") + data + b"\r\n")
    out.append(("--%s--\r\n" % boundary).encode("utf-8"))
    return b"".join(out), "multipart/form-data; boundary=" + boundary


def send(method, path, token=None, json_body=None, form=None, files=None,
         headers=None, proxy="http://127.0.0.1:7897", timeout=30,
         base=BASE, referer=None):
    url = base.rstrip("/") + path
    h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
         "Origin": base.rstrip("/")}
    if referer:
        h["Referer"] = referer
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        h["Content-Type"] = "application/json"
    elif form is not None or files is not None:
        data, ctype = multipart(form or {}, files or [])
        h["Content-Type"] = ctype
    if token:
        h["Authorization"] = "Bearer " + token
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    opener = _opener(proxy)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read()
            return {"status": r.status, "headers": dict(r.headers.items()),
                    "body": body, "ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read()
        return {"status": e.code, "headers": dict(e.headers.items()),
                "body": body, "ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"status": -1, "headers": {}, "body": b"", "error": "%s: %s" % (type(e).__name__, e),
                "ms": int((time.time() - t0) * 1000)}


def jbody(res, limit=1200):
    raw = res.get("body") or b""
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"_raw": raw[:limit].decode("utf-8", "replace")}
    return obj


def trim_json(obj, limit=2000):
    s = json.dumps(obj, ensure_ascii=False)
    if len(s) <= limit:
        return obj
    return {"_truncated": s[:limit] + "...(%d chars)" % len(s)}

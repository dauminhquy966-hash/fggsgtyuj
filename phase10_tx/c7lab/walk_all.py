#!/usr/bin/env python3
"""Walk all chunks from spray region to heap end, tagging request-related chunks."""
import json, struct, os
EV = os.path.join(os.path.dirname(__file__), "evidence")
BIN = os.path.join(EV, "heapdump_benign.bin")
data = open(BIN, "rb").read()
base = json.load(open(BIN + ".json"))["heap_lo"]
size = len(data)
def q(o): return struct.unpack_from("<Q", data, o)[0]
def a(o): return base + o
TILED = struct.pack("<QQQ", 0x1111111122222222, 0x3333333344444444, 0)

o = 0x886d0
count = 0
rows = []
while o + 16 < size and count < 200:
    sz = q(o+8) & ~7
    if sz < 0x20 or sz > 0x200000:
        rows.append("@%#08x BAD size %#x" % (o, sz)); break
    p = o + 0x10
    tag = ""
    if p + 0x50 <= size:
        last, end, nxt, failed, mx = q(p), q(p+8), q(p+0x10), q(p+0x18), q(p+0x20)
        cleanup = q(p+0x40)
        if end == a(p) + 0x1000 and mx == 0xfb0 and cleanup != 0:
            tag = "R1 reqpool cleanup=%#x last=%#x" % (cleanup, last)
        elif end == a(p) + 0x1000 and mx in (0, 1) or (end == a(p)+0x1000 and mx == 0):
            # pool block header (non-first block) -> mx field is data; check d.next sanity
            pass
    if data[p:p+24] == TILED or data[p+0x10:p+0x10+24] == TILED:
        tag += " BODY(tiled@%#x)" % (p if data[p:p+24]==TILED else p+0x10)
    if data[p:p+10].startswith(b"POST /api/"):
        tag += " HDRBUF(POST)"
    if data[p:p+12].startswith(b"id > /tmp/rce"):
        tag += " CMDHOLDER"
    if not tag and sz == 0x1010:
        # check pool block header: d.end == p+0x1000
        if q(p+8) == a(p) + 0x1000:
            tag = "poolblock(d.last=%#x d.next=%#x)" % (q(p), q(p+0x10))
        else:
            tag = "??1010 first16=%s" % data[p:p+16].hex()
    if not tag and sz == 0x210:
        tag = "CHUNK210 %s" % data[p:p+24].hex()
    if not tag and sz == 0x810:
        tag = "CHUNK810 %s" % data[p:p+16]
    if not tag:
        tag = data[p:p+16].hex()
    rows.append("@%#08x size=%#x %s" % (o, sz, tag))
    o += sz
    count += 1
for r in rows:
    print(r)

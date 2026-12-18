#!/usr/bin/env python3
"""Analyze parked heap dump: find chunks, free chunks, top, pools."""
import json, struct, os, sys
EV = os.path.join(os.path.dirname(__file__), "evidence")
name = sys.argv[1] if len(sys.argv) > 1 else "heapdump_parked.bin"
BIN = os.path.join(EV, name)
data = open(BIN, "rb").read()
meta = json.load(open(BIN + ".json"))
base = meta["heap_lo"]
size = len(data)
libc_lo = None
for lo, hi, perms, nm in meta["maps"]:
    if "libc-2.17" in nm and "r-xp" in perms:
        libc_lo = lo
print("base=%#x size=%#x libc_text=%#x" % (base, size, libc_lo or 0))
def q(o): return struct.unpack_from("<Q", data, o)[0]
def a(o): return base + o
def isptr(v, lo=base, hi=None):
    hi = hi or base + size
    return lo <= v < hi
def is_libc(v):
    return libc_lo and libc_lo - 0x400000 <= v < libc_lo + 0x400000

# top chunk: find o with size == end - o
top = None
for o in range(size - 0x20, 0, -8):
    if o & 0xf: continue
    sz = q(o + 8) & ~7
    if sz >= 0x20 and o + sz == size:
        top = o
        print("top chunk @%#x size=%#x (prev=%#x)" % (o, sz, q(o)))
        break

# scan for R1 pool chunk headers: chunk at o, pool at o+0x10, max==0xfb0, end==pool+0x1000
r1s = []
for o in range(0x100, size - 0x1010, 0x10):
    if q(o + 8) & ~7 != 0x1010: continue
    p = o + 0x10
    if q(p + 8) == a(p) + 0x1000 and q(p + 0x20) == 0xfb0:
        r1s.append(o)
print("R1 candidates:", len(r1s), "first=%#x last=%#x" % (r1s[0], r1s[-1]) if r1s else "")

# walk from first R1 backwards is impossible; walk forward from r1s[0]
o = r1s[0]
TILED = struct.pack("<QQQ", 0x1111111122222222, 0x3333333344444444, 0)
rows = []
while o + 16 < size and len(rows) < 300:
    sz = q(o + 8) & ~7
    if sz < 0x20 or sz > 0x200000:
        rows.append((o, sz, "BAD")); break
    p = o + 0x10
    tag = ""
    if sz == 0x1010 and q(p + 8) == a(p) + 0x1000 and q(p + 0x20) == 0xfb0:
        tag = "R1 reqpool cleanup=%#x" % q(p + 0x40)
    elif sz == 0x1010 and q(p + 8) == a(p) + 0x1000:
        tag = "poolblk last=%#x next=%#x" % (q(p), q(p + 0x10))
    elif sz == 0x1010:
        if data[p:p+24] == TILED: tag = "TILED-body"
        else: tag = "1010data %s" % data[p:p+16].hex()
    elif sz == 0x810:
        tag = "hdr %s" % data[p:p+14]
    elif sz == 0x210:
        tag = "0x210 %s" % data[p:p+16].hex()
    # free chunk detection: fd/bk pointers
    if not tag and sz >= 0x20:
        fd, bk = q(p), q(p + 8)
        if (is_libc(fd) or isptr(fd)) and (is_libc(bk) or isptr(bk)):
            tag = "FREE? fd=%#x bk=%#x" % (fd, bk)
    rows.append((o, sz, tag))
    o += sz
print("walk rows:", len(rows))
for o, sz, tag in rows:
    print("@%#08x size=%#x %s" % (o, sz, tag))

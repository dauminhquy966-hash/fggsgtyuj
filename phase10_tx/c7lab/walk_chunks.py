#!/usr/bin/env python3
"""Map glibc chunks around victim pool and identify nginx pool chunks."""
import json, struct, sys, os
EV = os.path.join(os.path.dirname(__file__), "evidence")
BIN = os.path.join(EV, "heapdump_benign.bin")
data = open(BIN, "rb").read()
meta = json.load(open(BIN + ".json"))
base = meta["heap_lo"]
size = len(data)
def q(o): return struct.unpack_from("<Q", data, o)[0]
def a(o): return base + o

def describe_pool(o):
    # o = chunk start (glibc header). pool ptr = o+0x10
    p = o + 0x10
    if p + 0x50 > size: return None
    last, end, nxt = q(p), q(p+8), q(p+0x10)
    mx, cur, chain, large, cleanup, log = q(p+0x18), q(p+0x20), q(p+0x28), q(p+0x30), q(p+0x38), q(p+0x40)
    return (last, end, nxt, mx, cur, chain, large, cleanup, log)

# walk from an aligned point: find chunk boundary by scanning back from v pool chunk 0xa5de0
VP = 0xa5de0
# Try walking forward from 0x9da90+0x1010 (after last full-run chunk)
start = 0x9da90 + 0x1010  # guess
# Instead: collect all chunk starts by walking backward from VP using prev_size if nonzero
print("=== backward from victim request pool chunk 0xa5de0 ===")
o = VP
for k in range(30):
    if o < 16: break
    ps = q(o); sz = q(o+8)
    print("@%#08x prev=%#x size=%#x" % (o, ps, sz))
    if ps == 0: break
    o -= ps
print()
# forward from found start
print("=== forward walk ===")
o = VP - 0x1010 - 0x1010  # guess: 3 chunks before? adjust after seeing
# find a good start: walk back while prev_size sane
o = VP
for _ in range(10):
    ps = q(o)
    if ps and 0x400 <= ps <= 0x4000 and q(o - ps + 8) & ~7 == ps:
        o -= ps
    else:
        break
print("start chunk @%#x" % o)
count = 0
while o + 16 < size and count < 80:
    sz = q(o+8) & ~7
    if sz == 0 or sz > 0x40000: 
        print("bad size at %#x: %#x" % (o, sz)); break
    p = o + 0x10
    tag = ""
    dp = describe_pool(o)
    if dp:
        last, end, nxt, mx, cur, chain, large, cleanup, log = dp
        if end == a(p) + 0x1000 and mx == 0xfc0:
            tag = " POOL[last=%#x next=%#x cleanup=%#x log=%#x]" % (last, nxt, cleanup, log)
        elif end == a(p) + 0x400 and mx == 0x3c0:
            tag = " POOL4K[last=%#x cleanup=%#x]" % (last, cleanup)
        elif 0x100 <= (end - a(p)) <= 0x4000 and mx < 0x2000 and (nxt == 0 or (a(o) <= nxt < a(o)+0x40000)):
            tag = " pool?[end=%#x max=%#x cleanup=%#x]" % (end, mx, cleanup)
    # check for tiled pattern
    if data[o+0x10:o+0x10+24] == struct.pack("<QQQ",0x1111111122222222,0x3333333344444444,0):
        tag += " TILED"
    if data[o+0x10:o+0x10+12].startswith(b"id > /tmp/rce"):
        tag += " CMDHOLDER"
    print("@%#08x off=%#x size=%#x data=%#x%s" % (o, o, sz, o+0x10, tag))
    o += sz
    count += 1

#!/usr/bin/env python3
import json, struct, os, sys
EV = os.path.join(os.path.dirname(__file__), "evidence")
name = sys.argv[1] if len(sys.argv) > 1 else "heapdump_benign.bin"
BIN = os.path.join(EV, name)
data = open(BIN, "rb").read()
base = json.load(open(BIN + ".json"))["heap_lo"]
size = len(data)
def q(o): return struct.unpack_from("<Q", data, o)[0]
def a(o): return base + o
def off(v): return v - base

def poolchain(pool_addr):
    o = off(pool_addr)
    out = []
    seen = set()
    while o is not None and 0 <= o < size and o not in seen and len(out) < 40:
        seen.add(o)
        out.append((o, q(o), q(o+8), q(o+0x10), q(o+0x18)))
        nxt = q(o+0x10)
        if nxt == 0: break
        o = off(nxt)
    return out

for label, addr in [("a_pool", 0x6538d4ead5a0)]:
    print("==", label, hex(addr))
    for o, last, end, nxt, failed in poolchain(addr):
        print("  blk off=%#x addr=%#x last=%#x end=%#x next=%#x failed=%#x" % (o, addr, last, end, nxt, failed))

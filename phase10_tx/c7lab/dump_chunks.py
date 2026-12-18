#!/usr/bin/env python3
import json, struct, os
EV = os.path.join(os.path.dirname(__file__), "evidence")
BIN = os.path.join(EV, "heapdump_benign.bin")
data = open(BIN, "rb").read()
base = json.load(open(BIN + ".json"))["heap_lo"]
def q(o): return struct.unpack_from("<Q", data, o)[0]
def a(o): return base + o
for name, o in [("R1_pool", 0xa5df0), ("R2", 0xa6e00), ("R3_bodyblock", 0xa7e10), ("R4", 0xa8e20), ("nextR1", 0xa9630)]:
    print("==", name, hex(a(o)))
    for i in range(12):
        v = q(o + 8*i)
        print("   +%#04x: %#018x  %s" % (8*i, v, data[o+8*i:o+8*i+16].hex()))

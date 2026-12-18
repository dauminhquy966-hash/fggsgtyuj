#!/usr/bin/env python3
"""Analyze run3 heap dump: locate tiled bodies, cmd holder, S block, victim pool."""
import json, struct, sys, os

EV = os.path.join(os.path.dirname(__file__), "evidence")
BIN = os.path.join(EV, "heapdump_benign.bin")
META = BIN + ".json"

data = open(BIN, "rb").read()
meta = json.load(open(META))
base = meta["heap_lo"]
size = len(data)
print("base=%#x size=%#x" % (base, size))

def off(addr): return addr - base
def addr(o): return base + o
def q(o): return struct.unpack_from("<Q", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]

# tiled record pattern
rec = struct.pack("<QQQ", 0x1111111122222222, 0x3333333344444444, 0)
pat = rec * 4
# find all runs of tiled records
runs = []
i = 0
while True:
    j = data.find(pat, i)
    if j < 0: break
    # extend backwards/forwards on 24-byte record boundaries
    start = j
    while start - 24 >= 0 and data[start-24:start] == rec:
        start -= 24
    end = j + len(pat)
    while end + 24 <= size and data[end:end+24] == rec:
        end += 24
    runs.append((start, end - start))
    i = end
print("tiled runs:", len(runs))
for s, l in runs:
    print("  run off=%#08x len=%d (%d recs) addr=%#x" % (s, l, l // 24, addr(s)))

# cmd holder
needle = b"id > /tmp/rce_proof\x00"
c = data.find(needle)
print("cmd holder off=%#x addr=%#x" % (c, addr(c)) if c >= 0 else "cmd holder not found")
if c >= 0:
    print("  ctx:", data[c-32:c+64])

# S from gdb run3: 0x6538d4f08750
S_off = 0x6538d4f08750 - base
print("\nS off=%#x" % S_off)
print("bytes at S:", data[S_off:S_off+64])
# chunk header: block P = S-0x10 ; size at P-8
P = S_off - 0x10
print("P(block)=%#x prev_size=%#x size=%#x" % (P, q(P-0x10), q(P-8)))
# look at region before P
for k in range(1, 9):
    o = P - 0x10 * k
    print("  P-%#x: prev=%#x size=%#x" % (0x10*k, q(o), q(o+8)))
# dump pool struct fields at P
print("pool struct at P: last=%#x end=%#x next=%#x failed=%#x max=%#x current=%#x chain=%#x large=%#x cleanup=%#x log=%#x" % tuple(q(P+8*j) for j in range(1, 11)))
# what follows block P: next chunk at P+0x1000
N = P + 0x1000
print("next chunk @%#x: prev=%#x size=%#x" % (N, q(N), q(N+8)))
print("bytes at next:", data[N:N+96].hex())
# scan forward chunks assuming sizes plausible
o = N
for k in range(12):
    if o + 16 > size: break
    ps, sz = q(o), q(o+8)
    print("  chunk @%#x prev=%#x size=%#x" % (o, ps, sz & ~7))
    if (sz & ~7) == 0 or (sz & ~7) > 0x20000: break
    o += (sz & ~7)

# victim pool: v pool addr 0x6538d4eb1df0
VP = 0x6538d4eb1df0 - base
print("\nvictim pool off=%#x" % VP)
print("vpool chunk prev=%#x size=%#x" % (q(VP-0x10), q(VP-8)))
print("vpool: last=%#x end=%#x next=%#x failed=%#x max=%#x current=%#x chain=%#x large=%#x cleanup=%#x log=%#x" % tuple(q(VP+8*j) for j in range(1, 11)))
cl = q(VP + 0x40)
print("cleanup struct off=%#x: handler=%#x data=%#x next=%#x" % (off(cl), q(off(cl)), q(off(cl)+8), q(off(cl)+16)))
print("cdata:", data[off(cl):off(cl)+48].hex())
# walk chunks around victim pool
o = VP - 0x10
print("chunks around victim pool:")
for k in range(40):
    ps, sz = q(o), q(o+8)
    print("  @%#x off=%#x prev=%#x size=%#x" % (o, o, ps, sz & ~7))
    nsz = sz & ~7
    if nsz == 0 or o + nsz > size: break
    o += nsz
    if o > VP + 0x5000: break

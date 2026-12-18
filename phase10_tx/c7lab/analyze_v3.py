import struct, json, os, sys

EV = "/root/phase10_tx/c7lab" if os.path.isdir("/root/phase10_tx/c7lab") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")

def load(n):
    data = open(os.path.join(EV, 'heapdump_v3.bin.' + n), 'rb').read()
    meta = json.load(open(os.path.join(EV, 'heapdump_v3.bin.' + n + '.json')))
    return data, meta

def q(data, off):
    return struct.unpack_from('<Q', data, off)[0]

def analyze(name):
    data, meta = load(name)
    base = meta['heap_lo']; n = len(data)
    pools = []
    for off in range(0, n - 0x1020, 0x10):
        if (q(data, off + 8) & ~0xf) != 0x1010:
            continue
        m = off + 0x10; ma = base + m
        if q(data, m + 8) - ma == 0x1000 and q(data, m + 0x20) == 0xfb0 and q(data, m + 0x28) == ma:
            pools.append(m)
    top = None
    for off in range(n - 0x100000, n - 0x20, 0x10):
        sz = q(data, off + 8)
        if sz & 0xf == 1 and (sz & ~0xf) >= 0x20 and off + (sz & ~0xf) == n:
            top = off; break
    print('==', name, 'base', hex(base), 'len', hex(n), 'pools', len(pools),
          'lastpool', hex(pools[-1]) if pools else None, 'top', hex(top) if top else None,
          'topsize', hex(q(data, top + 8) & ~0xf) if top else None)
    if pools:
        off = pools[-1] - 0x10; out = []
        for _ in range(30):
            sz = q(data, off + 8) & ~0xf
            if sz < 0x20 or sz > 0x8000 or off + sz > n:
                break
            out.append('%s:%#x' % (hex(off), sz)); off += sz
        print('  walk from lastpool chunk:', ' '.join(out))
    if top:
        off = top - 0x8000; out = []
        for _ in range(60):
            sz = q(data, off + 8) & ~0xf
            if sz < 0x20 or sz > 0x8000:
                out.append('bad@%s=%#x' % (hex(off), q(data, off + 8))); break
            out.append('%s:%#x' % (hex(off), sz)); off += sz
            if off >= top:
                break
        print('  walk tail:', ' '.join(out[-25:]))

for name in ('postv', 'fodder', 'y', 'v', 'yclose'):
    try:
        analyze(name)
    except Exception as e:
        print(name, 'ERR', e)

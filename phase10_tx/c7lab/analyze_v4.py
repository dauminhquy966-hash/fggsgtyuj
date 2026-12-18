import struct, json, os, sys

EV = "/root/phase10_tx/c7lab" if os.path.isdir("/root/phase10_tx/c7lab") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")
NPAD = int(os.environ.get("N_PAD", "2794"))

def q(d, o):
    if o < 0 or o + 8 > len(d): return None
    return struct.unpack_from('<Q', d, o)[0]

def cstr(d, o, l=18):
    b = d[o:o+l]
    return ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)

def load(path):
    d = open(path, 'rb').read()
    m = json.load(open(path + '.json'))
    return d, m

def pools(d, base):
    out = []
    n = len(d)
    for off in range(0, n - 0x1020, 0x10):
        if (q(d, off + 8) & ~0xf) != 0x1010: continue
        m = off + 0x10; ma = base + m
        if q(d, m + 8) - ma == 0x1000 and q(d, m + 0x20) == 0xfb0 and q(d, m + 0x28) == ma:
            out.append(m)
    return out

def walk(d, base, start, limit=30, stop=None):
    off = start; res = []
    for _ in range(limit):
        sz = q(d, off + 8)
        if sz is None: break
        szm = sz & ~0xf
        if szm < 0x20 or szm > 0x80000:
            res.append('%s BAD %#x' % (hex(off), sz)); break
        nxt = off + szm
        nsz = q(d, nxt + 8) if nxt + 8 <= len(d) else None
        free = (nsz is not None) and ((nsz & 1) == 0)
        res.append('%s:%#x%s|%s' % (hex(off), szm, 'F' if free else '', cstr(d, off + 0x10, 12)))
        if stop and off == stop: break
        off = nxt
    return res

def analyze(path, label):
    d, m = load(path); base = m['heap_lo']; n = len(d)
    print('== %s base=%#x len=%#x' % (label, base, n))
    pat = b'A' * NPAD + b'%2B'
    i = d.find(pat)
    print('  S find:', hex(i) if i >= 0 else None)
    if i >= 0:
        # find chunk containing S: look back for chunk size field
        for back in range(0x30, 0x400, 0x10):
            off = i - back
            sz = q(d, off + 8)
            if sz and (sz & ~0xf) in (0x1010, 0x1020, 0x1030, 0x1040) and (off + (sz & ~0xf)) >= i + 0x100:
                print('  chunk hdr near S: @%s size=%#x S-off=%#x' % (hex(off), sz, i - off))
                break
        k = i + NPAD
        while d[k:k+3] == b'%2B': k += 3
        print('  esc run ends at %s (off from S %#x) tail %s' % (hex(k), k - i, d[k:k+16].hex()))
    pl = pools(d, base)
    print('  pools:', len(pl), 'last:', hex(pl[-1]) if pl else None)
    if pl:
        for p in pl[-3:]:
            print('   pool@%s cleanup_val=%s last=%s' % (hex(p), hex(q(d, p + 0x40) - base) if q(d, p + 0x40) > base else hex(q(d, p + 0x40)), hex(q(d, p) - base)))
    # find last postv pool? walk from 0xf9e40
    print('  walk 0xf9e40:', ' '.join(walk(d, base, 0xf9e40, 40)))

if __name__ == '__main__':
    files = sys.argv[1:]
    if not files:
        files = [os.path.join(EV, 'heapdump_v4.bin')]
    for f in files:
        analyze(f, os.path.basename(f))

import struct, json, os, sys

EV = "/root/phase10_tx/c7lab" if os.path.isdir("/root/phase10_tx/c7lab") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")

def load(n):
    data = open(os.path.join(EV, 'heapdump_v3.bin.' + n), 'rb').read()
    meta = json.load(open(os.path.join(EV, 'heapdump_v3.bin.' + n + '.json')))
    return data, meta

def q(data, off):
    if off < 0 or off + 8 > len(data):
        return None
    return struct.unpack_from('<Q', data, off)[0]

def cstr(data, off, l=16):
    b = data[off:off+l]
    return ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)

def walk(name, start=0xf9e40, limit=40):
    data, meta = load(name)
    base = meta['heap_lo']; n = len(data)
    print('== walk', name, 'base', hex(base), 'len', hex(n))
    off = start
    for i in range(limit):
        sz = q(data, off + 8)
        if sz is None: break
        szm = sz & ~0xf
        if szm < 0x20 or szm > 0x80000:
            print('  %s bad size %#x' % (hex(off), sz)); break
        nxt = off + szm
        nsz = q(data, nxt + 8) if nxt + 8 <= n else None
        free = (nsz is not None) and ((nsz & 1) == 0)
        extra = ''
        if free:
            fd = q(data, off + 0x10); bk = q(data, off + 0x18)
            extra = ' FREE fd=%#x bk=%#x' % (fd if fd else 0, bk if bk else 0)
        print('  %s sz=%#x%s | %s | %s' % (hex(off), szm, extra, cstr(data, off+0x10, 16), cstr(data, off+0x40, 16)))
        if nxt >= n - 0x20:
            print('  -> end at', hex(nxt)); break
        off = nxt

if __name__ == '__main__':
    for name in sys.argv[1:] or ['fodder', 'y', 'v', 'yclose']:
        walk(name)

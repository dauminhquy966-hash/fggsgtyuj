#!/usr/bin/env python3
# Extract every */locale/<lang>/LC_MESSAGES/*.mo from CentOS 7 RPM payloads (cpio+xz/gz).
# Usage: extract_mo_all.py <outdir> <rpm> [<rpm> ...]
import sys, os, lzma, gzip


def payload(path):
    d = open(path, 'rb').read()
    for magic, fn in [(b'\xfd7zXZ\x00', lzma.decompress), (b'\x1f\x8b', gzip.decompress)]:
        i = d.find(magic)
        if i >= 0:
            try:
                return fn(d[i:])
            except Exception:
                pass
    return d


def iter_cpio(raw):
    off = 0
    while True:
        i = raw.find(b'070701', off)
        if i < 0:
            break
        hdr = raw[i:i + 110]
        if len(hdr) < 110:
            break
        ns = int(hdr[94:102], 16)
        fs = int(hdr[54:62], 16)
        name = raw[i + 110:i + 110 + ns - 1].decode('utf-8', 'replace')
        off = i + 110 + ns
        off = (off + 3) & ~3
        data = raw[off:off + fs]
        off = (off + 3) & ~3
        yield name, data


def main():
    outdir = sys.argv[1]
    total = 0
    for rpm in sys.argv[2:]:
        raw = payload(rpm)
        n = 0
        for name, data in iter_cpio(raw):
            if not name.endswith('.mo') or '/locale/' not in name:
                continue
            parts = name.split('/')
            try:
                li = parts.index('locale')
                lang = parts[li + 1]
                dom = parts[-1]
            except (ValueError, IndexError):
                continue
            d = os.path.join(outdir, lang)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, dom), 'wb') as f:
                f.write(data)
            n += 1
        total += n
        print('%s -> %d mo' % (os.path.basename(rpm), n))
    print('TOTAL', total)


if __name__ == '__main__':
    main()

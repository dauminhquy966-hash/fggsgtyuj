#!/usr/bin/env python3
# Stage-II 136270: for the gettext msgids that actually flow into non-FORTIFY
# warn/warnx/err/errx format slots of CentOS 7 setuid binaries, convert their
# translations in every catalog/language with glibc 2.17 iconv and tally which
# printf directives the conversion injects. Expect: %s/%d leak-class only, %n = 0.
# Usage (inside c7nginx): python3 sink_conv.py <mo_root> <warn_sites_all.json> <out.json>
import sys, os, re, json, struct, ctypes

libc = ctypes.CDLL('libc.so.6', use_errno=True)
libc.iconv_open.restype = ctypes.c_void_p
libc.iconv_open.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
libc.iconv.restype = ctypes.c_size_t
libc.iconv.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
libc.iconv_close.restype = ctypes.c_int
libc.iconv_close.argtypes = [ctypes.c_void_p]
BAD = ctypes.c_size_t(-1).value


def convert(cd, data):
    inbuf = ctypes.create_string_buffer(data, len(data) if data else 1)
    inleft = ctypes.c_size_t(len(data))
    outsize = len(data) * 8 + 256
    outbuf = ctypes.create_string_buffer(outsize)
    outleft = ctypes.c_size_t(outsize)
    inptr = ctypes.c_void_p(ctypes.addressof(inbuf))
    outptr = ctypes.c_void_p(ctypes.addressof(outbuf))
    while inleft.value > 0:
        r = libc.iconv(cd, ctypes.byref(inptr), ctypes.byref(inleft), ctypes.byref(outptr), ctypes.byref(outleft))
        if r == BAD:
            return None
    libc.iconv(cd, None, None, ctypes.byref(outptr), ctypes.byref(outleft))
    return outbuf.raw[:outsize - outleft.value]


def parse_mo(data):
    n = struct.unpack('<I', data[8:12])[0]
    o = struct.unpack('<I', data[12:16])[0]
    ents = []
    for k in range(n):
        l, off = struct.unpack('<II', data[o + k * 8:o + k * 8 + 8])
        mid = data[off:off + l]
        l2, off2 = struct.unpack('<II', data[o + (n + 1 + k) * 8:o + (n + 1 + k) * 8 + 8])
        ents.append((mid, data[off2:off2 + l2]))
    return ents


DIR_RE = re.compile(rb"%(?:[0-9$.*+\-'# ]|hh|h|ll|l|j|z|t|L)*([diouxXeEfFgGaAcspn%])")


def real_directives(s):
    out = []
    i = 0
    while i < len(s):
        if s[i] == 0x25:
            j = i
            while j < len(s) and s[j] == 0x25:
                j += 1
            if (j - i) % 2 == 1:
                m = DIR_RE.match(s, j - 1)
                if m:
                    out.append((j - 1, chr(m.group(1)[0]), m.group(0)))
                    i = m.end()
                    continue
            i = j
        else:
            i += 1
    return out


def main():
    root, sites_path, outp = sys.argv[1], sys.argv[2], sys.argv[3]
    sites = json.load(open(sites_path, encoding='utf-8'))
    sink = {}
    for s in sites:
        if s.get('msgid'):
            sink.setdefault(s['msgid'], []).append((s['bin'], s['site'], s['kind']))
    print('sink_msgids=%d sink_sites=%d' % (len(sink), sum(len(v) for v in sink.values())))

    # load all translations indexed by msgid
    tr = {}
    for lang in sorted(os.listdir(root)):
        d = os.path.join(root, lang)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith('.mo'):
                continue
            ents = parse_mo(open(os.path.join(d, fn), 'rb').read())
            cs = 'utf-8'
            for mid, mstr in ents:
                if mid == b'':
                    m = re.search(rb'charset=([A-Za-z0-9_.-]+)', mstr)
                    if m:
                        cs = m.group(1).decode('ascii', 'replace')
            for mid, mstr in ents:
                if mid == b'' or not mstr:
                    continue
                try:
                    ms = mid.decode(cs, 'replace')
                except Exception:
                    continue
                key = ms if ms in sink else (ms.split('\x00')[0] if ms.split('\x00')[0] in sink else None)
                if key is None:
                    continue
                for part in mstr.split(b'\x00'):
                    if part:
                        tr.setdefault(key, []).append((lang, fn[:-3], cs, part))

    matched = [m for m in sink if m in tr]
    print('sink_msgids_with_translations=%d / %d' % (len(matched), len(sink)))

    charsets = ['ISO-2022-JP', 'ISO-2022-JP-2', 'ISO-2022-KR', 'ISO-2022-CN', 'ISO-2022-CN-EXT',
                'UTF-16LE', 'UTF-16BE', 'UCS-2BE', 'EBCDIC-CP-US']
    result = {'sink_msgids': len(sink), 'sink_sites': sum(len(v) for v in sink.values()),
              'sink_msgids_with_translations': len(matched), 'charsets': {}}
    for cs in charsets:
        cd = libc.iconv_open(cs.encode(), b'UTF-8')
        if cd == ctypes.c_void_p(-1).value or not cd:
            continue
        tally = {}
        n_hits = []
        n_entries = 0
        n_conv_err = 0
        for msgid in matched:
            for lang, dom, mcs, part in tr[msgid]:
                out = convert(cd, part + b'\x00')
                if out is None:
                    n_conv_err += 1
                    continue
                n_entries += 1
                cstr = out.split(b'\x00', 1)[0]
                for pos, ch, tok in real_directives(cstr):
                    tally[ch] = tally.get(ch, 0) + 1
                    if ch == 'n':
                        n_hits.append({'msgid': msgid[:160], 'lang': lang, 'dom': dom,
                                       'msgstr': part.decode('utf-8', 'replace')[:160],
                                       'sinks': sink[msgid]})
        libc.iconv_close(cd)
        result['charsets'][cs] = {'entries_converted': n_entries, 'conv_err': n_conv_err,
                                  'directive_tally': dict(sorted(tally.items(), key=lambda kv: -kv[1])),
                                  'n_hits': n_hits}
        print('%-16s converted=%d err=%d dirs=%s n_hits=%d' % (
            cs, n_entries, n_conv_err, dict(sorted(tally.items(), key=lambda kv: -kv[1])[:10]), len(n_hits)))
    json.dump(result, open(outp, 'w', encoding='utf-8'), ensure_ascii=True, indent=1)
    print('WROTE', outp)


if __name__ == '__main__':
    main()

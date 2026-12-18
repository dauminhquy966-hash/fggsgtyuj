#!/usr/bin/env python3
# Stage-II 136270 exhaustive scan (v3, deduped): for every extracted CentOS 7 .mo catalog and
# every glibc iconv target charset, convert each translated msgstr with the *container's*
# glibc 2.17 iconv (ctypes) and look for printf write directives (%n family) created by the
# conversion. Dedupes charsets by their per-character output signature and only converts
# entries containing a character that can emit byte 0x25 in that charset.
# Usage: python3 scan_iconv.py <mo_root> <out_json>
import sys, os, re, json, struct, ctypes, subprocess, hashlib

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
    guard = 0
    while inleft.value > 0:
        r = libc.iconv(cd, ctypes.byref(inptr), ctypes.byref(inleft), ctypes.byref(outptr), ctypes.byref(outleft))
        if r == BAD:
            return None
        guard += 1
        if guard > 10000:
            return None
    libc.iconv(cd, None, None, ctypes.byref(outptr), ctypes.byref(outleft))
    outlen = outsize - outleft.value
    return outbuf.raw[:outlen]


def parse_mo(data):
    n = struct.unpack('<I', data[8:12])[0]
    o = struct.unpack('<I', data[12:16])[0]
    ents = []
    for k in range(n):
        l, off = struct.unpack('<II', data[o + k * 8:o + k * 8 + 8])
        mid = data[off:off + l]
        l2, off2 = struct.unpack('<II', data[o + (n + 1 + k) * 8:o + (n + 1 + k) * 8 + 8])
        mstr = data[off2:off2 + l2]
        ents.append((mid, mstr))
    return ents


def mo_charset(ents):
    for mid, mstr in ents:
        if mid == b'':
            m = re.search(rb'charset=([A-Za-z0-9_.-]+)', mstr)
            if m:
                return m.group(1).decode('ascii', 'replace')
    return 'utf-8'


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
    root, outp = sys.argv[1], sys.argv[2]
    mos = []
    for lang in sorted(os.listdir(root)):
        d = os.path.join(root, lang)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if fn.endswith('.mo'):
                mos.append((lang, fn, os.path.join(d, fn)))

    entries = []
    allchars = set()
    for lang, dom, path in mos:
        try:
            ents = parse_mo(open(path, 'rb').read())
        except Exception as e:
            print('parse fail', path, e)
            continue
        cs = mo_charset(ents)
        for mid, mstr in ents:
            if mid == b'' or not mstr:
                continue
            for part in mstr.split(b'\x00'):
                if not part:
                    continue
                try:
                    s = part.decode(cs, 'replace')
                except Exception:
                    continue
                entries.append((lang, dom, cs, mid.decode(cs, 'replace'), part, s))
                allchars.update(s)
    print('mo_files=%d entries=%d distinct_chars=%d' % (len(mos), len(entries), len(allchars)))

    raw = subprocess.check_output(['iconv', '-l']).decode('ascii', 'replace')
    names = []
    seen = set()
    for tok in raw.replace('\n', ' ').split():
        base = tok.split('//')[0]
        if not base or base in seen:
            continue
        seen.add(base)
        names.append(base)

    probe_chars = [ch for ch in sorted(allchars) if ch != '%' and ch != '\x00']
    print('charsets_total=%d probe_chars=%d' % (len(names), len(probe_chars)))

    # group charsets by per-char output signature
    sigs = {}   # sig -> {'rep': cs, 'aliases': [..], 'out25': [chars], 'outs': [...]}
    for cs in names:
        cd = libc.iconv_open(cs.encode(), b'UTF-8')
        if cd == ctypes.c_void_p(-1).value or not cd:
            continue
        outs = []
        for ch in probe_chars:
            o = convert(cd, (ch + '\x00').encode('utf-8'))
            outs.append(b'' if o is None else o.split(b'\x00', 1)[0])
        libc.iconv_close(cd)
        h = hashlib.sha1(b'\x01'.join(outs)).hexdigest()
        if h in sigs:
            sigs[h]['aliases'].append(cs)
        else:
            out25 = [ch for ch, o in zip(probe_chars, outs) if b'%' in o]
            sigs[h] = {'rep': cs, 'aliases': [cs], 'out25': out25}
    print('unique_charset_behaviors=%d' % len(sigs))

    result = {'mo_files': len(mos), 'entries': len(entries), 'charsets_total': len(names),
              'unique_behaviors': len(sigs), 'charsets': {}}
    for h, info in sorted(sigs.items(), key=lambda kv: kv[1]['rep']):
        rep = info['rep']
        out25 = info['out25']
        if not out25:
            continue
        cd = libc.iconv_open(rep.encode(), b'UTF-8')
        if cd == ctypes.c_void_p(-1).value or not cd:
            continue
        o25set = set(out25)
        conv_err = 0
        n_hits = []
        dir_counts = {}
        n_created = n_preexisting = 0
        n_filtered = 0
        for lang, dom, mcs, mid, part, s in entries:
            if not any(c in o25set for c in s):
                continue
            n_filtered += 1
            out = convert(cd, part + b'\x00')
            if out is None:
                conv_err += 1
                continue
            cstr = out.split(b'\x00', 1)[0]
            dirs = real_directives(cstr)
            if not dirs:
                continue
            orig_write = [d for d in real_directives(s.encode('utf-8')) if d[1] == 'n']
            for pos, ch, tok in dirs:
                dir_counts[ch] = dir_counts.get(ch, 0) + 1
                if ch == 'n':
                    created = (len(orig_write) == 0)
                    n_created += created
                    n_preexisting += (not created)
                    n_hits.append({'lang': lang, 'dom': dom, 'charset': rep,
                                   'msgid': mid[:200], 'msgstr': s[:200],
                                   'directive': tok.decode('latin1'),
                                   'offset': pos, 'created': created,
                                   'converted_hex': cstr[:120].hex()})
        libc.iconv_close(cd)
        result['charsets'][rep] = {
            'aliases': info['aliases'],
            'out25_chars': [('U+%04X' % ord(c)) for c in out25[:40]],
            'out25_count': len(out25),
            'filtered_entries': n_filtered,
            'conv_err': conv_err,
            'dir_counts': dict(sorted(dir_counts.items(), key=lambda kv: -kv[1])),
            'n_hits_total': len(n_hits),
            'n_created': n_created,
            'n_preexisting': n_preexisting,
            'n_hits': n_hits[:500],
        }
        print('REP %s aliases=%d out25=%d filtered=%d conv_err=%d n_hits=%d created=%d pre=%d dirs=%s' % (
            rep, len(info['aliases']), len(out25), n_filtered, conv_err, len(n_hits), n_created, n_preexisting,
            dict(sorted(dir_counts.items(), key=lambda kv: -kv[1])[:10])))
        sys.stdout.flush()
    with open(outp, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=True, indent=1)
    print('WROTE', outp)


if __name__ == '__main__':
    main()

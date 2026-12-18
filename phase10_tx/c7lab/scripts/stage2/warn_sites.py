#!/usr/bin/env python3
# Extract gettext msgids that flow into non-FORTIFY warn()/warnx() format slots
# in CentOS 7 setuid binaries (the only printf-family sinks where %n is not
# killed by FORTIFY __printf_chk).
# Usage: warn_sites.py <binary> [<binary> ...]   (needs objdump + readelf)
import sys, re, subprocess, json, os

INSN_RE = re.compile(r'^\s*([0-9a-f]+):\s+(.*?)\s*$')
LEA_RE = re.compile(r'lea\s+0x[0-9a-f]+\(%rip\),%r(si|di)\s+#\s+([0-9a-f]+)')
CALL_RE = re.compile(r'call\s+\S+\s+<([^>]+)>')


def sections(path):
    out = subprocess.check_output(['readelf', '-S', '-W', path]).decode('utf-8', 'replace')
    secs = []
    for line in out.splitlines():
        m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
        if m:
            name, addr, off, size = m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)
            secs.append((name, addr, off, size))
    return secs


def read_cstr(data, secs, vaddr):
    for name, addr, off, size in secs:
        if addr and addr <= vaddr < addr + size:
            fo = off + (vaddr - addr)
            end = data.find(b'\x00', fo)
            if end < 0:
                end = fo + 200
            return data[fo:end]
    return None


def analyze(path):
    data = open(path, 'rb').read()
    secs = sections(path)
    dis = subprocess.check_output(['objdump', '-d', '--no-show-raw-insn', path]).decode('utf-8', 'replace')
    insns = []
    for line in dis.splitlines():
        m = INSN_RE.match(line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2)))
    sites = []
    SINKS = ('warnx@plt', 'warn@plt', 'errx@plt', 'err@plt', 'vwarn@plt', 'vwarnx@plt', 'verr@plt', 'verrx@plt')
    for i, (addr, insn) in enumerate(insns):
        cm = CALL_RE.search(insn)
        if not cm or cm.group(1) not in SINKS:
            continue
        kind = cm.group(1).split('@')[0]
        # look back for dcgettext/gettext call, then the msgid lea feeding it
        msgid_addr = None
        gettext_call = None
        for j in range(i - 1, max(-1, i - 25), -1):
            c2 = CALL_RE.search(insns[j][1])
            if c2 and c2.group(1) in ('dcgettext@plt', 'gettext@plt', 'dgettext@plt', 'dcngettext@plt', 'ngettext@plt'):
                gettext_call = c2.group(1)
                for k in range(j - 1, max(-1, j - 10), -1):
                    lm = LEA_RE.search(insns[k][1])
                    if lm:
                        msgid_addr = int(lm.group(2), 16)
                        break
                break
        rec = {'bin': os.path.basename(path), 'site': hex(addr), 'kind': kind,
               'gettext_call': gettext_call, 'msgid_addr': hex(msgid_addr) if msgid_addr else None}
        if msgid_addr:
            s = read_cstr(data, secs, msgid_addr)
            if s is not None:
                rec['msgid'] = s.decode('utf-8', 'replace')
        sites.append(rec)
    return sites


if __name__ == '__main__':
    allsites = []
    for p in sys.argv[1:]:
        allsites.extend(analyze(p))
    json.dump(allsites, sys.stdout, ensure_ascii=False, indent=1)

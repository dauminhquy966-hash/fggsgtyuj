#!/usr/bin/env python3
# Cross-reference scan_result.json (%n hits from conversion) with warn_sites.json
# (gettext msgids flowing into non-FORTIFY warn()/warnx() in CentOS 7 setuid bins).
# Usage: xref_scan.py scan_result.json warn_sites.json [out.json]
import json, sys

res = json.load(open(sys.argv[1], encoding='utf-8'))
sites = json.load(open(sys.argv[2], encoding='utf-8'))
site_by_msgid = {}
for s in sites:
    m = s.get('msgid')
    if m:
        site_by_msgid.setdefault(m, []).append(s)

rows = []
for cs, info in res['charsets'].items():
    for h in info['n_hits']:
        ss = site_by_msgid.get(h['msgid'], [])
        rows.append({
            'charset': cs, 'lang': h['lang'], 'dom': h['dom'],
            'created': h['created'], 'directive': h['directive'], 'offset': h['offset'],
            'msgid': h['msgid'], 'msgstr': h['msgstr'],
            'warn_sites': [{'bin': s['bin'], 'site': s['site'], 'kind': s['kind']} for s in ss],
            'in_warn_sink': bool(ss),
        })

hits = [r for r in rows if r['in_warn_sink']]
print('total %%n hits: %d, of which msgid reaches warn/warnx sink: %d' % (len(rows), len(hits)))
for r in hits:
    print('---')
    print('charset=%s lang=%s dom=%s created=%s directive=%r' % (r['charset'], r['lang'], r['dom'], r['created'], r['directive']))
    print('msgid=%r' % r['msgid'][:160])
    print('msgstr=%r' % r['msgstr'][:160])
    print('sinks=%s' % r['warn_sites'])
if len(sys.argv) > 3:
    json.dump({'rows': rows, 'warn_sink_hits': hits}, open(sys.argv[3], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print('WROTE', sys.argv[3])

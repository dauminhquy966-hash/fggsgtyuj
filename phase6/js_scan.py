# -*- coding: utf-8 -*-
import re, sys

p = sys.argv[1]
s = open(p, encoding="utf-8", errors="replace").read()

pats = [
    "window.__navigateTo",
    "window.__openKakouCard",
    "__navigateTo",
    'viewerType:"agent"',
    "viewerType=agent",
    'viewerType:"customer"',
    "viewerType=customer",
    "会议卡",
    "sanitizeRichText",
]
for pat in pats:
    ms = [m.start() for m in re.finditer(re.escape(pat), s)]
    print("%r: %d occurrences at %s" % (pat, len(ms), ms[:20]))

print("\n--- navigateTo contexts ---")
for m in re.finditer(re.escape("window.__navigateTo"), s):
    a = max(0, m.start() - 500)
    b = min(len(s), m.end() + 500)
    print(">>> at", m.start())
    print(s[a:b].replace("\n", "\\n"))
    print()

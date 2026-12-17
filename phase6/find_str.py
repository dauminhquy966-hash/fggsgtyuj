# -*- coding: utf-8 -*-
import re, sys
p = sys.argv[1]
s = open(p, encoding="utf-8", errors="replace").read()
for pat in sys.argv[2:]:
    ms = [m.start() for m in re.finditer(re.escape(pat), s)]
    print("%r -> %d at %s" % (pat, len(ms), ms[:30]))

if len(sys.argv) > 2 and False:
    pass

# -*- coding: utf-8 -*-
import re, sys

p = sys.argv[1]
s = open(p, encoding="utf-8", errors="replace").read()
positions = [int(x) for x in sys.argv[2:]]
for pos in positions:
    a = max(0, pos - 900)
    b = min(len(s), pos + 900)
    print("=" * 30, "at", pos)
    print(s[a:b].replace("\n", "\\n"))
    print()

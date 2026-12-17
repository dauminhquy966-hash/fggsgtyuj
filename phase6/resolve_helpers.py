# -*- coding: utf-8 -*-
import re, sys
s = open("../phase2/js/bbr_main.js", encoding="utf-8", errors="replace").read()
# args: name start end
names = sys.argv[1].split(",")
lo = int(sys.argv[2]); hi = int(sys.argv[3])
win = s[lo:hi]
for n in names:
    pats = [r"(?:const|let|var)\s+%s\s*=" % re.escape(n), r"function\s+%s\s*\(" % re.escape(n), r"%s\s*=\s*(?:V|G|D|x|s)\s*=>" % re.escape(n)]
    found = False
    for pat in pats:
        for m in re.finditer(pat, win):
            print("### %s @%d : %s" % (n, lo + m.start(), win[m.start():m.start() + 600].replace("\n", "\\n")[:600]))
            found = True
    if not found:
        # find all occurrences with small context
        ms = [m.start() for m in re.finditer(re.escape(n) + r"\b", win)]
        print("### %s NOT DEFINED in [%d,%d); occurrences=%d" % (n, lo, hi, len(ms)))
        for p in ms[:6]:
            print("   @%d %s" % (lo + p, win[max(0, p - 70):p + 120].replace("\n", "\\n")))

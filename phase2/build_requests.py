#!/usr/bin/env python3
"""从 JS bundle 里的接口字符串反推 HTTP 方法，生成 unauthenticated 探测请求清单。
输出 TSV：METHOD<TAB>PATH<TAB>BODY(可空)
"""
import re
import sys
from collections import Counter


def infer_methods(text, ep):
    idxs = [m.start() for m in re.finditer(re.escape(ep), text)]
    methods = Counter()
    for i in idxs:
        before = text[max(0, i - 260):i]
        after = text[i + len(ep):i + len(ep) + 300]
        for seg, weight in ((after, 2), (before, 1)):
            m = re.search(r'method\s*:\s*["\'`](GET|POST|PUT|DELETE|PATCH)["\'`]', seg)
            if m:
                methods[m.group(1)] += weight
    return methods


def main(src, endpoints_file, out_file):
    text = open(src, encoding="utf-8", errors="ignore").read()
    eps = [l.strip() for l in open(endpoints_file, encoding="utf-8") if l.strip() and not l.startswith("#")]
    rows, seen = [], set()
    for ep in eps:
        if "${" in ep:
            ep = ep.split("${")[0]
        if ep in ("/api/", "/api/collections/"):
            continue
        path = ep
        if path.endswith("/"):
            path = path + "1"
        methods = infer_methods(text, ep)
        if not methods:
            methods = Counter({"GET": 1})
        # 对 admin/写操作默认优先 POST/DELETE 的推断，但只保留得分最高的方法
        top = [m for m, _ in methods.most_common(2)]
        for meth in top:
            key = (meth, path)
            if key in seen:
                continue
            seen.add(key)
            body = "{}" if meth in ("POST", "PUT", "PATCH") else ""
            rows.append((meth, path, body))
    with open(out_file, "w", encoding="utf-8", newline="") as f:
        for r in sorted(rows, key=lambda x: (x[1], x[0])):
            f.write("%s\t%s\t%s\n" % r)
    print("[*] %d requests -> %s" % (len(rows), out_file))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])

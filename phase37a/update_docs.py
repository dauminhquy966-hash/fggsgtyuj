# -*- coding: utf-8 -*-
"""phase37a closeout: write actual lab results into §6.16, append stage row to long HANDOVER,
update HANDOVER_BBR_20261219.md status tables. Fails loudly on anchor mismatch."""
import os

RECON = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = "C:/Users/austin/WorkBuddy/2026-12-17-18-25-37"


def load(p):
    b = open(p, "rb").read()
    return b.decode("utf-8"), ("\r\n" if b"\r\n" in b else "\n")


def save(p, s):
    open(p, "wb").write(s.encode("utf-8"))
    print("WROTE", p, len(s))


def rep_line(s, prefix, new_line, nl):
    lines = s.split(nl)
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit("LINE FAIL (%d hits): %r" % (len(hits), prefix[:80]))
    lines[hits[0]] = new_line
    return nl.join(lines)


def insert_after(s, prefix, new_line, nl):
    lines = s.split(nl)
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit("INSERT FAIL (%d hits): %r" % (len(hits), prefix[:80]))
    lines.insert(hits[0] + 1, new_line)
    return nl.join(lines)


def rep(s, old, new, nl, count=1):
    if s.count(old) != count:
        raise SystemExit("ANCHOR FAIL (%d hits): %r" % (s.count(old), old[:80]))
    return s.replace(old, new, count)


# 1) ROOT_CHAIN_INVENTORY_BBR.md §6.16 bullet 2
p = os.path.join(WS, "ROOT_CHAIN_INVENTORY_BBR.md")
s, nl = load(p)
s = rep_line(s, "- **同版本隔离验证（phase37a/lab",
    "- **同版本隔离验证（phase37a/lab，仅本机回环 127.0.0.1，零生产流量）**：官方 Node **20.19.5 win-x64**（zip sha256 `c4815952…5695` 与官方 SHASUMS256 一致；brotli 1.1.0；`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` **ABSENT**）+ **node-fetch 2.6.7**（`lib/index.js` sha256 `5010821f…5d68`，与 phase36a evidence 逐字节一致）+ 与 `caiji/xianyu` 同构的最小 HTTP 服务（`POST /api/caiji/xianyu → fetch → body.pipe(zlib.createBrotliDecompress()) → 读流 → 200/500`）；对照系统 Node **22.23.4**（常量 `-17`）。结果：合法 br 200/2816B 一致；伪 br 头+明文 `Decompression failed` 一致；**23MB 块长耗尽流（drain23m，23,068,764B）20.19.5 3/3 静默接受（200、66B、sha256 `e2144b54…6519`），22.23.4 3/3 以 `ERR__ERROR_FORMAT_BLOCK_SWITCH`（-17）拒绝 → 同版本+同库+同流式 API 上复现补丁行为差分**；但**未出现 crash/OOB/自旋/代码执行**（8B/13B 短流两版本均 `Z_BUF_ERROR -5`，无差分，不能作 oracle；保持连接不结束也只 15s body-timeout、CPU 0.33–0.48s）。执行平台是 win-x64 PE，linux-x64 官方构建仅静态 ELF 结论（phase36a），本机无 Docker/WSL/QEMU 未执行；目标架构/构建类型/补丁号/线程池/进程身份仍 UNKNOWN，不把本机结果写成目标成功。详见 `phase37a/REPORT.md`。", nl)
save(p, s)

# 2) long HANDOVER_BBR.md stage row
p = os.path.join(RECON, "HANDOVER_BBR.md")
s, nl = load(p)
row = ("| **阶段三十七A** | `phase37a/` | 文档同步修订收口 + Node2Shell 同版本同路径隔离验证（仅本机回环，零生产流量） | "
       "旧文档就地修订（ROOT_CHAIN_INVENTORY §6.3/6.4/6.8/6.9/6.10/§七 + §6.16；HANDOVER 阶段三十三B/三十四A/三十四B 标历史；phase34b/33b/36a/36b 勘误与运行态声明）；"
       "隔离实验：官方 Node 20.19.5 win-x64（sha256 对官方 SHASUMS256；brotli 1.1.0；BLOCK_SWITCH ABSENT）+ node-fetch 2.6.7（与 phase36a evidence 同 sha256）+ caiji/xianyu 同构流式 br 服务；"
       "对照 22.23.4（-17）：合法 br 200 一致、伪 br 500 一致、8B/13B 短流无差分（均 Z_BUF_ERROR，无自旋）、**drain23m 23,068,764B：20.19.5 3/3 接受（200/66B），22.23.4 3/3 拒 -17** → 版本+库+流式 API 三维匹配下复现补丁行为差分；"
       "未观察到 crash/OOB/代码执行；win-x64 PE 非 linux-x64 ELF（Linux 运行时未执行），目标运行态全 UNKNOWN；02:19 可达性复核 HTTP 502 / HTTPS 000，0 完成请求 |")
s = insert_after(s, "| **阶段三十六B** | `phase36b/`", row, nl)
save(p, s)

# 3) HANDOVER_BBR_20261219.md
p = os.path.join(WS, "HANDOVER_BBR_20261219.md")
s, nl = load(p)
s = rep_line(s, "- 文档日期：2026-12-19 02:05（UTC+8）", "- 文档日期：2026-12-19 02:35（UTC+8；02:35 更新 phase37a 隔离验证结果与 02:19 可达性复核）", nl)
s = rep_line(s, "- 一句话状态：",
    "- 一句话状态：**未拿到 root，未拿到 shell；最强立足点是匿名管理员会话（BBR-25）+ 盲 SSRF（BBR-27）；唯一活跃 root 链卡在「目标路径代码执行未验证 + 运行态/内核快照缺失」；同版本同库同流式路径的隔离验证已在 win-x64 完成到「补丁行为差分」（phase37a，drain23m：20.19.5 接受 / 22.23.4 -17，未复现 crash/OOB/代码执行）；目标自 2026-12-19 00:09 起经 Clash 不可达（02:19 复核仍 502/000）。**", nl)
s = rep_line(s, "| 同版本 + 同库隔离复现（20.19.5–20.20.2 linux-x64 + node-fetch 2.6.7） |",
    "| 同版本 + 同库 + 同流式路径隔离复现 | **已完成到「补丁行为差分」**（2026-12-19 02:35，phase37a；仅本机回环） | 官方 Node **20.19.5 win-x64** + **node-fetch 2.6.7** + `caiji/xianyu` 同构服务（`fetch → body.pipe(createBrotliDecompress())`）：合法 br 200（2816B）一致；伪 br 500 一致；**drain23m（23,068,764B）20.19.5 3/3 静默接受（200/66B），22.23.4 3/3 `-17` 拒绝**；8B/13B 短流无差分（均 `Z_BUF_ERROR`，无自旋）；**未观察到 crash/OOB/代码执行**；执行平台 win-x64 PE，linux-x64 官方构建仅静态 ELF（本机无 Docker/WSL/QEMU），目标架构/构建类型仍 UNKNOWN。详见 `phase37a/REPORT.md` |", nl)
s = rep_line(s, "| P0 | 目标可达性 |",
    "| P0 | 目标可达性 | 自 2026-12-19 00:09 起经 Clash 不可达（HTTP :80 → 代理 502 ~10–12s；HTTPS :443 → CONNECT 200 后 TLS EOF）；无法区分目标侧 IP 封禁 vs 香港线路故障；最近复核 02:19 仍 HTTP 502（11.65s）/ HTTPS 000（10.32s） | 每轮最多一次单点复核；恢复后先跑只读 oracle |", nl)
s = rep_line(s, "| P1 | 同版本同路径隔离复现 |",
    "| P1 | 同版本同路径隔离复现（win-x64 已完成；linux-x64 运行时未做） | 本机无 Docker/VirtualBox、WSL 被策略拦截、无 qemu；目标架构 UNKNOWN | 已在 win-x64 官方 20.19.5 + node-fetch 2.6.7 上复现补丁行为差分（drain23m：200/66B vs -17，合法/伪 br 与 phase28 一致；未复现 crash/OOB）；剩余：linux-x64 运行时复现、内存破坏原语/偏移（需授权环境与明确批准） |", nl)
s = rep_line(s, "- 最新 phase 产物：",
    "- 最新 phase 产物：`phase37a/`（REPORT.md、findings.json、evidence/lab_results.json、evidence/environment.json、lab/×4、syncfix_docs.py）、`phase36a/`（REPORT.md、findings.json、applicability_matrix.json、evidence/×2）、`phase36b/`（REPORT.md、findings.json、kernel_candidate_audit.json、evidence/×9）、`phase35a/`（版本指纹矩阵 + `p35a_version_oracle.py`）、`phase34a/`（`p34a_client_fingerprint.py`）、`phase33a/`（结论 C + 隔离复现设计）、`phase33b/`、`phase32a/`、`phase28/`、`phase17/`。", nl)
s = rep_line(s, "- **隔离复现**：",
    "- **隔离复现（2026-12-19 02:35 更新：win-x64 部分已完成，见 phase37a）**：已在本机回环用官方 Node 20.19.5 win-x64 + node-fetch 2.6.7 + `caiji/xianyu` 同构流式服务验证——drain23m（23,068,764B）在 20.19.5 被静默接受（200/66B）、22.23.4 以 `-17` 拒绝（3/3），合法/伪 br 与 phase28 目标行为一致；8B/13B 短流无差分且无自旋；**未复现 crash/OOB/代码执行**。**仍未做**：linux-x64 / arm64 官方构建的运行时复现（本机无 Linux 运行时），以及内存破坏/偏移/ROP 层（需授权环境与操作者明确批准）。禁止对生产目标执行。", nl)
save(p, s)
print("ALL OK")

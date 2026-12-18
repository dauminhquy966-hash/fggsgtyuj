# -*- coding: utf-8 -*-
"""phase38a closeout: add §6.17, mark §6.16 linux-x64 gap as closed, append stage row, update handover."""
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


# 1) ROOT_CHAIN_INVENTORY_BBR.md
p = os.path.join(WS, "ROOT_CHAIN_INVENTORY_BBR.md")
s, nl = load(p)
s = rep(s, "linux-x64 官方构建仅静态 ELF 结论（phase36a），本机无 Docker/WSL/QEMU 未执行；目标架构/构建类型/补丁号/线程池/进程身份仍 UNKNOWN，不把本机结果写成目标成功。详见 `phase37a/REPORT.md`。",
    "linux-x64 官方构建仅静态 ELF 结论（phase36a），本机无 Docker/WSL/QEMU 未执行【已由 §6.17 补齐：linux-x64 官方构建运行时复现，结果与 win-x64 逐项一致】；目标架构/构建类型/补丁号/线程池/进程身份仍 UNKNOWN，不把本机结果写成目标成功。详见 `phase37a/REPORT.md`。", nl)
if not s.endswith(nl):
    s += nl
s += nl.join([
    "",
    "### 6.17 phase38a：Node2Shell 同版本同路径隔离验证——Linux x64 运行时（2026-12-19 02:36–02:45，目标 0 请求）",
    "",
    "- **环境**：一次性 DigitalOcean droplet `wb-r147`（id 631477940，sgp1，s-1vcpu-1gb，ubuntu-22-04-x64；Ubuntu 22.04.5，glibc 2.35，5.15 内核，ASLR=2，1 vCPU，cloud-init root）；仅回环 127.0.0.1 实验，零外部目标流量；结果取回后已删除并验证 GET 404 + 同名计数 0（`phase38a/evidence/teardown.json`）。",
    "- **构建**：官方 `node-v20.19.5-linux-x64.tar.xz`（sha256 `31504673…ac0f`，对官方 SHASUMS256 一致；`ET_EXEC` 非 PIE；brotli 1.1.0；`BLOCK_SWITCH` ABSENT）与对照 `node-v22.23.4-linux-x64.tar.xz`（sha256 `1805bcd3…e9ce`；`-17`）；`node-fetch@2.6.7`（`lib/index.js` sha256 `5010821f…5d68`）。",
    "- **结果（与 phase37a win-x64 逐项一致）**：合法 br 200/2816B；伪 br 500 `Decompression failed`；8B/13B 短流两版本均 `Z_BUF_ERROR -5`、保持连接不结束仅 15s body-timeout（CPU 0.16–0.21s，无自旋）；**`drain23m`（23,068,764B）20.19.5 3/3 静默接受（200、66B、sha256 `e2144b54…6519`），22.23.4 3/3 `-17` 拒绝**；直接 zlib sync/stream 同差分。",
    "- **判定**：三档不变——①内存损坏（版本+路径）成立且在 win-x64 / linux-x64 官方构建均复现补丁行为差分；②代码执行 UNVERIFIED（未构造内存破坏原语/偏移）；③稳定执行不成立。**未观察到 crash/OOB/自旋/代码执行**；目标运行态（精确版本、构建来源、架构、线程池、身份、内核）仍全部 UNKNOWN。未做 arm64（该账户无 arm64 规格）。",
    "- **目标可达性**：02:43 计划单点复核时 Clash `127.0.0.1:7897` 连接被拒，未直连、0 请求；上一轮 02:19 复核 HTTP 502 / HTTPS 000。",
    "- **产物**：`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux.sh、lab/×4）。",
    "",
])
save(p, s)

# 2) long HANDOVER_BBR.md
p = os.path.join(RECON, "HANDOVER_BBR.md")
s, nl = load(p)
row = ("| **阶段三十八A** | `phase38a/` | Node2Shell 同版本同路径隔离验证——Linux x64 运行时（DO 一次性 droplet `wb-r147`，仅回环，目标 0 请求） | "
       "官方 Node 20.19.5 linux-x64（sha256 对 SHASUMS256；ET_EXEC 非 PIE；brotli 1.1.0；BLOCK_SWITCH ABSENT）+ node-fetch 2.6.7（同 sha256）+ caiji/xianyu 同构流式 br 服务；对照 22.23.4（-17）："
       "合法 br 200、伪 br 500、8B/13B 短流无差分（Z_BUF_ERROR，无自旋）、**drain23m 20.19.5 3/3 接受（200/66B）vs 22.23.4 3/3 -17**，与 phase37a win-x64 逐项一致；未观察到 crash/OOB/代码执行；"
       "droplet 已删除（GET 404、同名计数 0）；02:43 Clash 未运行未复核目标，0 请求 |")
s = insert_after(s, "| **阶段三十七A** | `phase37a/`", row, nl)
save(p, s)

# 3) HANDOVER_BBR_20261219.md
p = os.path.join(WS, "HANDOVER_BBR_20261219.md")
s, nl = load(p)
s = rep_line(s, "- 文档日期：", "- 文档日期：2026-12-19 02:45（UTC+8；02:45 更新 phase38a Linux x64 运行时复现结果与 droplet 清理）", nl)
s = rep_line(s, "- 一句话状态：",
    "- 一句话状态：**未拿到 root，未拿到 shell；最强立足点是匿名管理员会话（BBR-25）+ 盲 SSRF（BBR-27）；唯一活跃 root 链卡在「目标路径代码执行未验证 + 运行态/内核快照缺失」；同版本同库同流式路径的隔离验证已在 win-x64 与 linux-x64 官方构建完成到「补丁行为差分」（phase37a/38a，drain23m：20.19.5 接受 / 22.23.4 -17，未复现 crash/OOB/代码执行）；目标自 2026-12-19 00:09 起经 Clash 不可达（02:19 复核 502/000；02:43 Clash 未运行，未复核）。**", nl)
s = rep_line(s, "| 同版本 + 同库 + 同流式路径隔离复现 |",
    "| 同版本 + 同库 + 同流式路径隔离复现 | **已完成到「补丁行为差分」：win-x64（phase37a）+ linux-x64（phase38a）**（仅本机回环） | 官方 Node **20.19.5**（win-x64 与 linux-x64 均 sha256 对官方 SHASUMS256；linux-x64 `ET_EXEC` 非 PIE；brotli 1.1.0；常量 ABSENT）+ **node-fetch 2.6.7** + `caiji/xianyu` 同构服务：合法 br 200（2816B）、伪 br 500、8B/13B 短流均 `Z_BUF_ERROR` 无差分无自旋；**drain23m（23,068,764B）20.19.5 3/3 接受（200/66B），22.23.4 3/3 `-17` 拒绝**（两平台逐项一致）；**未观察到 crash/OOB/代码执行**；目标架构/构建类型仍 UNKNOWN，未做 arm64。详见 `phase37a/REPORT.md`、`phase38a/REPORT.md` |", nl)
s = rep_line(s, "| P0 | 目标可达性 |",
    "| P0 | 目标可达性 | 自 2026-12-19 00:09 起经 Clash 不可达（HTTP :80 → 代理 502 ~10–12s；HTTPS :443 → CONNECT 200 后 TLS EOF）；无法区分目标侧 IP 封禁 vs 香港线路故障；最近成功复核 02:19 仍 HTTP 502（11.65s）/ HTTPS 000（10.32s）；02:43 计划复核时 Clash `127.0.0.1:7897` 连接被拒，未直连 | 每轮最多一次单点复核；恢复后先跑只读 oracle |", nl)
s = rep_line(s, "| P1 | 同版本同路径隔离复现（win-x64 已完成；linux-x64 运行时未做） |",
    "| P1 | 同版本同路径隔离复现（win-x64 + linux-x64 均已到补丁行为差分；代码执行层未做） | 无公开 20.x 内存破坏原语/偏移；需授权环境与操作者明确批准；arm64 未做（DO 账户无 arm64 规格） | 两平台结果见 phase37a/38a；下一步若继续：内存破坏原语/偏移研究（仅隔离环境，禁止对生产发 drain23m 或任何触发流） |", nl)
s = rep_line(s, "- 最新 phase 产物：",
    "- 最新 phase 产物：`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux.sh、lab/×4）、`phase37a/`（REPORT.md、findings.json、evidence/lab_results.json、evidence/environment.json、lab/×4、syncfix_docs.py、update_docs.py）、`phase36a/`（REPORT.md、findings.json、applicability_matrix.json、evidence/×2）、`phase36b/`（REPORT.md、findings.json、kernel_candidate_audit.json、evidence/×9）、`phase35a/`（版本指纹矩阵 + `p35a_version_oracle.py`）、`phase34a/`（`p34a_client_fingerprint.py`）、`phase33a/`（结论 C + 隔离复现设计）、`phase33b/`、`phase32a/`、`phase28/`、`phase17/`。", nl)
s = rep_line(s, "- **隔离复现（2026-12-19 02:35 更新",
    "- **隔离复现（2026-12-19 02:45 更新：win-x64 与 linux-x64 均已完成到补丁行为差分，见 phase37a/38a）**：官方 Node 20.19.5（win-x64、linux-x64）+ node-fetch 2.6.7 + `caiji/xianyu` 同构流式服务：drain23m（23,068,764B）在 20.19.5 被静默接受（200/66B）、22.23.4 以 `-17` 拒绝（各 3/3），合法/伪 br 与 phase28 目标行为一致；8B/13B 短流无差分且无自旋；**未复现 crash/OOB/代码执行**。**仍未做**：arm64；内存破坏原语/偏移/ROP（需授权环境与操作者明确批准）。禁止对生产目标执行任何触发流。", nl)
save(p, s)
print("ALL OK")

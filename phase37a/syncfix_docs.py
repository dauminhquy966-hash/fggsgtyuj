# -*- coding: utf-8 -*-
"""phase37a sync-fix: revise stale conclusions in chain docs and phase33b/34b artifacts in place.
Preserves CRLF for CRLF files and LF for LF files. Fails loudly if an anchor is missing/duplicated."""
import json, os, sys

RECON = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = os.path.abspath(os.path.join(RECON, "..", "..", "..", "..", "2026-12-17-18-25-37"))
WS = "C:/Users/austin/WorkBuddy/2026-12-17-18-25-37"

def load(p):
    b = open(p, "rb").read()
    crlf = b"\r\n" in b
    return b.decode("utf-8"), ("\r\n" if crlf else "\n")

def save(p, s, nl):
    open(p, "wb").write(s.encode("utf-8"))
    print("WROTE", p, len(s))

def rep(s, old, new, nl, count=1):
    if s.count(old) != count:
        raise SystemExit("ANCHOR FAIL (%d hits, want %d): %r" % (s.count(old), count, old[:80]))
    return s.replace(old, new, count)

def rep_line(s, prefix, new_line, nl):
    """Replace the single line starting with prefix."""
    lines = s.split(nl)
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit("LINE FAIL (%d hits): %r" % (len(hits), prefix[:80]))
    lines[hits[0]] = new_line
    return nl.join(lines)

# ---------------------------------------------------------------- 1) ROOT_CHAIN_INVENTORY_BBR.md
p = os.path.join(WS, "ROOT_CHAIN_INVENTORY_BBR.md")
s, nl = load(p)
s = rep_line(s, "# bbr 线 root 链清单（截至 2026-12-18，phase26 后）",
    "# bbr 线 root 链清单（初版 2026-12-18 phase26 后；就地修订至 2026-12-19 phase37a）", nl)
s = rep_line(s, "- 结论：**候选 root 链 14 条，打通 0 条。**",
    "- 结论：**候选 root 链 14 条，打通 0 条**（2026-12-19 仍为 0 条；新增候选链 BBR-25 → `caiji/xianyu` → node-fetch v2 流式 br → CVE-2026-111497 三档结论见 §6.15：①内存损坏成立（未在目标执行）②代码执行 UNVERIFIED ③稳定执行不成立；同版本隔离验证见 §6.16）。\n"
    "- 文档状态（2026-12-19 修订）：第一至五节保留 phase26 时点基线；当前结论以 §6.14（Node 锁定 20.19.5–20.20.2）与 §6.15（Node2Shell 三档 + 内核 root 边界源码复核）为准。§6.3/§6.4/§6.8/§6.9/§6.10/§七 中与 §6.14/§6.15 冲突的旧表述已就地改写并标【已修订】。", nl)
s = rep_line(s, "| 9 | OpenSSH 8.4p1 / Debian 11 / nginx 组件 CVE",
    "| 9 | OpenSSH 8.4p1 / Debian 11 / nginx 组件 CVE | SSHole CVE-2026-123158 实测 `AUTH_REJECTED`（glibc 不符）；CVE-2024-6387 不适用；Debian 11 LTS 2026-08-31 结束；内核版本未知；nginx 版本隐藏（推断 1.20.1）。**后续（§6.9/§6.10/§七）**：CVE-2026-123007 需 AVX-512 EVEX memcpy + 单连接 ~128GB + ≥300Mbps 且无公开 PoC → 不可执行；CVE-2026-123633 仅 DoS + 版本未知；OpenSSH 无服务端未认证 RCE | 精确版本 + 可用未认证 RCE（当前没有） |", nl)
s = rep_line(s, "| 13 | 内核提权（Dirty Pipe / PwnKit / overlayfs）",
    "| 13 | 内核提权（Dirty Pipe / PwnKit / overlayfs） | 内核版本未知（Debian 11 推断 5.10）。**2026-12-19 源码级复核（§6.15）**：Dirty Wrap（CVE-2026-145930）在 bullseye 5.10.275-1 未修（需 tls 模块）；SCTPhantom（CVE-2026-64564）自 Debian 5.10.272-1 起已修（仅 < 5.10.272-1 适用）；其余 2026 公开 LPE 在 bullseye 均已修 | 先有 shell + `uname -r` / 内核包版本 |", nl)
s = rep_line(s, "- 14 条全部汇聚到同一个缺失环节",
    "- 14 条全部汇聚到同一个缺失环节：**一个\"外部可控 → 服务端代码/命令执行\"的原语**（2026-12-19：该原语候选 = CVE-2026-111497，版本门槛已过、代码执行 UNVERIFIED，见 §6.14/§6.15/§6.16）。", nl)
s = rep_line(s, "> 结论先说：**#9 不再是\"无可用 CVE\"。**",
    "> 结论先说（2026-12-19 修订，旧文\"后渗透内核 LPE 有 4 条已核实\"作废）：**#9 不再是\"无可用 CVE\"**，nginx 两条未认证 RCE（CVE-2026-123007 / CVE-2026-123633）覆盖目标版本区间且 bullseye 无修复，但 phase31 复核（§6.10/§七）判定 123007 需 AVX-512 + 单连接 ~128GB + ≥300Mbps 且无公开 PoC → 不可执行。入口侧 Node.js Brotli 解码 RCE（CVE-2026-111497）：phase35a 已将目标 Node 锁定为 **20.19.5–20.20.2**（EOL，无修复），版本门槛已过（§6.14）；三档结论见 §6.15。后渗透内核 LPE 经 phase36b 源码级复核：bullseye 5.10 仅 **Dirty Wrap（CVE-2026-145930）** 确认未修；**SCTPhantom（CVE-2026-64564）自 Debian 5.10.272-1 起已修**；2026 年其余公开 LPE 在 bullseye 均已修复（§6.15）。", nl)
s = rep_line(s, "| **CVE-2026-64564** | SCTPhantom",
    "| **CVE-2026-64564** | SCTPhantom，SCTP ASCONF UAF LPE + 容器逃逸 | 本地普通用户 + SCTP 模块（多数发行版默认可用） | **自 5.10.272-1 起已修**（5.10.y 回移 `a9ce31be4cb1` 2026-08-19；Debian `5.10.272-1` changelog 2026-10-16 已列入）；仅内核包 **< 5.10.272-1** 适用。ELTS tracker 仍标 5.10.275-1 vulnerable 属 EOL 默认标记（§6.15 源码+changelog 核实）。其它分支：bookworm 6.1.187-1 / trixie 6.12.101-1 / bullseye linux-6.1 6.1.187-1~deb11u1 | NGINX2Root 提权环节用的就是它，但仅对停在 5.10.272-1 之前的主机成立 |", nl)
s = rep_line(s, "| **CVE-2026-145930** | Dirty Wrap",
    "| **CVE-2026-145930** | Dirty Wrap，kTLS splice UAF LPE + 条件性容器逃逸 | 本地普通用户 + `tls` 模块 + kTLS + `splice()` + seccomp 允许 | **5.10.275-1 未修（源码核实：v5.10.275/v5.10.276 `tls_sw.c` 无修复，Debian 5.10.275-1 changelog 无）**；修复只在 bullseye `linux-6.1` 6.1.195-1~deb11u1（ELA-1946-1）/ bookworm 6.1.195-1（DLA-4991-1）/ trixie 6.12.122-1 / sid 7.3.9-1 | 2026-12 中旬披露；**bullseye 5.10 唯一源码级确认未修的公开 LPE 候选**；缓解 `blacklist tls` |", nl)
s = rep_line(s, "| CVE-2026-98432 | IPv4 TCP",
    "| CVE-2026-98432 | IPv4 TCP `inet_opt` UAF | 远程触发有争议（内核团队 9.8 / Red Hat 5.9） | **已修**（phase36b ELTS 全量审计列为 fixed） | 不再列为候选 |", nl)
s = rep_line(s, "**结论**：拿到任意本地执行权（例如 nginx worker）后，有多条公开 LPE 可冲 root",
    "**结论（2026-12-19 修订）**：拿到任意本地执行权后，bullseye 5.10 上经源码核实的可用公开 LPE 只剩 Dirty Wrap（CVE-2026-145930，需 `tls` 模块）；SCTPhantom 仅当内核包 < 5.10.272-1 时适用；2026 年其它公开 LPE 在 bullseye 均已修复（§6.15）。Debian 11 自 2026-09-01 起无免费安全更新；ELTS 仍把 5.10 的 6,374 条 CVE 标为 vulnerable，但 tracker 标记 ≠ 代码缺失，必须源码级核对。", nl)
s = rep_line(s, "### 6.4 Node.js / Express",
    "### 6.4 Node.js / Express（phase35a 已锁定 **Node 20.19.5–20.20.2**，§6.14；代码执行 UNVERIFIED，§6.15；`Server`/`X-Powered-By` 无泄露）", nl)
s = rep_line(s, "| **CVE-2026-111497**（Node2Shell / Broccoli2Shell",
    "| **CVE-2026-111497**（Node2Shell / Broccoli2Shell，CVSS 4.0 9.2） | Brotli 解码器越界写 → 未认证 RCE | Node 22.x <22.23.4、24.x <24.22.1、26.x <26.12.1；**18.x / 20.x / 25.x 已 EOL，无修复** | 服务端对攻击者可控数据做 Brotli 解码：Imperva 验证了 `fetch()` 消费恶意 Brotli 响应与 Express 5 + body-parser 解码传入 `Content-Encoding: br` 请求体 | **版本已锁定 20.19.5–20.20.2（EOL Node 20，无修复；官方构建常量探测 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 全部 ABSENT）→ 版本条件已满足**。入站 br 请求体 415 排除（Express 4 + body-parser 1.x）；出站 node-fetch v2 流式 `createBrotliDecompress()` 可达（phase28/36a）。三档：①内存损坏成立（未在目标执行）②代码执行 UNVERIFIED（公开复现仅 24.22.0 其它宿主/路径，不覆盖 node-fetch v2）③稳定执行不成立（§6.15）；同版本隔离验证见 §6.16 |", nl)
s = rep_line(s, "| #11–#14 后渗透 | 需先有 shell",
    "| #11–#14 后渗透 | 需先有 shell | phase36b 审计后：bullseye 5.10 仅 Dirty Wrap（145930）源码级确认未修；SCTPhantom 自 5.10.272-1 已修；其余 2026 公开 LPE（31431/43499/43503/46300/46331/98432/99999/99362/23209）在 bullseye 均 fixed；Docker 3 类 CVE 仍需先有执行权 |", nl)
s = rep_line(s, "| 入口侧 #1–#8 | 缺执行原语",
    "| 入口侧 #1–#8 | 缺执行原语 | 新增候选：Node CVE-2026-111497 —— 版本已锁定 20.19.5–20.20.2（命中未修区间，§6.14），路径 node-fetch v2 流式 br 可达；代码执行 UNVERIFIED（§6.15） |", nl)
s = rep(s, "**CVE-2026-111497 的 fetch 路径功能可达**，但利用取决于目标 Node 版本（未知：18/20/25 EOL 或 22<22.23.4 / 24<24.22.1 / 26<26.12.1），且需自控恶意 Brotli 服务；未发恶意流。",
    "**CVE-2026-111497 的 fetch 路径功能可达**，但利用取决于目标 Node 版本（未知：18/20/25 EOL 或 22<22.23.4 / 24<24.22.1 / 26<26.12.1），且需自控恶意 Brotli 服务；未发恶意流。【已修订：Node 已锁定 20.19.5–20.20.2（§6.14）；三档结论见 §6.15】", nl)
s = rep(s, "→ **phase31 复核后下调为「仅 DoS/crash，不是 root」**（见 §6.10）。",
    "→ phase31 复核后曾下调为「仅 DoS/crash，不是 root」（见 §6.10）【已修订：§6.12/§6.15 反证——流式响应解压同样可 RCE（Imperva/ELLIO），BBR 路径三档 = 内存损坏成立 / 代码执行 UNVERIFIED / 稳定执行不成立；入站 415 仍排除】。", nl)
s = rep_line(s, "### 6.10 phase31 复核：Node2Shell 原理与适用性",
    "### 6.10 phase31 复核：Node2Shell 原理与适用性（2026-12-18 18:18–18:35）【历史结论，部分已被 §6.12/§6.14/§6.15 取代】", nl)
s = rep(s, "所有 HTTP 客户端解压场景（fetch/Undici/Axios/node-fetch/Got/SuperAgent/decompress-response/Next.js）与 stock async zlib 在 v20.19.5/22.23.3/24.9.0/24.22.0/26.12.0 上**只到 crash/DoS**。",
    "所有 HTTP 客户端解压场景（fetch/Undici/Axios/node-fetch/Got/SuperAgent/decompress-response/Next.js）与 stock async zlib 在 v20.19.5/22.23.3/24.9.0/24.22.0/26.12.0 上**只到 crash/DoS**。【已修订（§6.12/§6.15）：该\"只到 crash/DoS\"作废——流式响应解压同样可 RCE（Imperva 24.22.0 arm64 fetch；ELLIO 24.22.0 x86-64 fetch/axios/got/SuperAgent），但均不覆盖 node-fetch v2；BBR 路径代码执行 UNVERIFIED】", nl)
s = rep(s, "- 版本：V8 ≥ 11.3 JSON 报错消息集 → **Node ≥ 20**；精确小版本不可远程锁定；命中未修区间也只到 DoS。",
    "- 版本：V8 ≥ 11.3 JSON 报错消息集 → **Node ≥ 20**；精确小版本不可远程锁定；命中未修区间也只到 DoS。【已修订：phase35a 已锁定 20.19.5–20.20.2（§6.14）；\"只到 DoS\"作废（§6.15）】", nl)
s = rep_line(s, "## 七、逐链缺口 → CVE → 前提可造性总表（phase31，2026-12-18）",
    "## 七、逐链缺口 → CVE → 前提可造性总表（phase31，2026-12-18）【历史表，phase31 时点；#3b/#9/#13 的结论已被 §6.14/§6.15 修订】", nl)
s = rep_line(s, "| #3b SSRF 客户端 br 解压",
    "| #3b SSRF 客户端 br 解压 | 交付宿主 + RCE 固定条件 | **CVE-2026-111497** | 功能可达（版本已锁定 20.19.5–20.20.2，§6.14）；交付宿主 ✗；公开 RCE 前提不覆盖 node-fetch v2 | 否（交付宿主不可造；同版本隔离验证见 §6.16） | phase31：仅 DoS（已修订）→ §6.15 三档：内存损坏成立 / 代码执行 UNVERIFIED / 稳定执行不成立；不是 root |", nl)
s = rep_line(s, "| #13 内核 LPE | 先有本地执行",
    "| #13 内核 LPE | 先有本地执行 | 31431/43499/98432 等均已在 bullseye 修复；SCTPhantom 64564 自 5.10.272-1 已修；仅 Dirty Wrap 145930 在 5.10.275-1 未修（需 tls 模块）（§6.15） | 无本地执行权 | 否（循环） | 关（条件候选：Dirty Wrap） |", nl)
s = rep(s, "**总判定**：14 条链 0 条可在当前黑盒面推进到 root；",
    "**总判定（2026-12-19 更新：Node 已锁定 20.19.5–20.20.2，§6.14；Node2Shell 三档与内核审计见 §6.15；14 条链仍 0 条打通；新增候选链 BBR-25→caiji/xianyu→node-fetch v2 br→CVE-2026-111497，未执行、代码执行 UNVERIFIED）**：14 条链 0 条可在当前黑盒面推进到 root；", nl)
# append 6.16 after last line of 6.15 (end of file)
if not s.endswith(nl):
    s += nl
s += nl.join([
    "",
    "### 6.16 phase37a 修订收口 + Node2Shell 同版本隔离验证（2026-12-19）",
    "",
    "- **文档同步修订（就地改写，非追加）**：`ROOT_CHAIN_INVENTORY_BBR.md` §6 导语、§6.3（SCTPhantom 自 5.10.272-1 已修；Dirty Wrap 5.10.275-1 未修；98432 已修）、§6.4（Node 锁定 20.19.5–20.20.2）、§6.8、§6.9/§6.10（标历史）、§七（#3b/#9/#13）；`HANDOVER_BBR.md` 阶段三十三B/三十四A/三十四B 标历史结论并修正 SCTPhantom 表述；`phase34b/kernel_patch_status.json`、`phase34b/REPORT.md`、`phase33b/runtime_snapshot.json` 同步勘误；`phase36a/36b` 的 REPORT/findings 加入「运行态事实声明」（本地 ELF / 发行版源码结论 ≠ 目标运行事实，目标运行态全部 UNKNOWN）。",
    "- **同版本隔离验证（phase37a/lab，仅本机回环，零生产流量）**：官方 Node 20.19.5 x64 构建 + node-fetch 2.6.7 原始源码 + 最小 HTTP 服务 `body.pipe(zlib.createBrotliDecompress())` 流式路径（与目标 `caiji/xianyu` 同构）；本机恶意 Brotli 回环服务只发三类负载：合法 br（对照 200）、伪 br 头 + 明文（流错误 500，与 phase28 目标行为一致）、8 字节触发流（观察自旋/崩溃）。22.23.4 作已修对照。结果与限制见 `phase37a/REPORT.md`：验证的是「同版本 + 同客户端库 + 同流式 API」在官方 x64 构建上的解码器行为；目标架构/构建类型/补丁号/线程池/进程身份仍 UNKNOWN，不把本机结果写成目标成功。",
    "",
])
save(p, s, nl)

# ---------------------------------------------------------------- 2) HANDOVER_BBR.md (recon)
p = os.path.join(RECON, "HANDOVER_BBR.md")
s, nl = load(p)
s = rep(s, "> 整理时间：2026-12-18 03:15 CST（UTC 2026-12-17 19:15）",
    "> 整理时间：2026-12-18 03:15 CST（UTC 2026-12-17 19:15）\n> 2026-12-19 注：最新交接文档见工作区根目录 `HANDOVER_BBR_20261219.md`（最终目标 / 精准进度 / 规则红线 / 踩过的坑）；本文件保留为阶段记录，阶段三十三B/三十四A/三十四B 行已就地标注为历史结论。", nl)
s = rep(s, "| **阶段三十三B** | `phase33b/` | BBR Debian Kernel Post-RCE Boundary Assessment（零生产请求） | 无内核快照",
    "| **阶段三十三B** | `phase33b/` | BBR Debian Kernel Post-RCE Boundary Assessment（零生产请求） | 【历史结论，已被阶段三十六B 修订：SCTPhantom 自 Debian 5.10.272-1 起已修，仅 < 5.10.272-1 适用；Dirty Wrap 在 5.10.275-1 未修（源码核实）；详见阶段三十六B】无内核快照", nl)
s = rep(s, "Node 精确版本/补丁/PIE/UID/容器/重启策略黑盒不可得 → UNKNOWN；00:09–00:16 目标经 Clash 不可达",
    "Node 精确版本/补丁/PIE/UID/容器/重启策略黑盒不可得 → UNKNOWN【历史记录：精确版本已由阶段三十五A 锁定 20.19.5–20.20.2；node-fetch v2 流式 br 路径已由 phase36a 源码确认；详见阶段三十五A/三十六A】；00:09–00:16 目标经 Clash 不可达", nl)
s = rep(s, "bullseye `linux` 5.10.275-1 对 CVE-2026-145930 / CVE-2026-64564 均 **vulnerable**、5.10 分支 `end-of-life` 无修复；",
    "【历史结论，已被阶段三十六B 修订】ELTS tracker 记 bullseye `linux` 5.10.275-1 对 CVE-2026-145930 / CVE-2026-64564 均 **vulnerable**、5.10 分支 `end-of-life` 无修复（源码级复核：Dirty Wrap 确实未修；SCTPhantom 自 Debian 5.10.272-1 已修，仅 < 5.10.272-1 适用）；", nl)
save(p, s, nl)

# ---------------------------------------------------------------- 3) phase34b/kernel_patch_status.json
p = os.path.join(RECON, "phase34b", "kernel_patch_status.json")
d = json.load(open(p, encoding="utf-8"))
d["errata_20261219"] = {
    "source": "phase36b source-level audit",
    "cve_2026_145930": "unchanged: bullseye linux 5.10.275-1 genuinely unfixed (v5.10.275/v5.10.276 tls_sw.c no fix; Debian 5.10.275-1 changelog no entry); fix only in bullseye linux-6.1 6.1.195-1~deb11u1 (ELA-1946-1)",
    "cve_2026_64564": "CORRECTED: fixed for bullseye kernel packages >= 5.10.272-1 (5.10.y backport a9ce31be4cb1 2026-08-19, present in v5.10.275; Debian 5.10.272-1 changelog 2026-10-16 lists the fix). ELTS tracker 'vulnerable' for 5.10.275-1 is an EOL default marker, contradicted by source+changelog. Vulnerable only if kernel package < 5.10.272-1.",
    "runtime_fact_disclaimer": "all target kernel/module/identity fields remain UNKNOWN; distro/source facts are not target runtime facts",
}
d["debian11_lifecycle"]["implication"] = ("no free security updates for bullseye since 2026-09-01; bullseye 5.10 kernel branch is EOL in ELTS tracker; "
    "after phase36b source audit: Dirty Wrap unfixed in 5.10.275-1; SCTPhantom fixed since Debian 5.10.272-1; fixes for both exist in bullseye linux-6.1 backport packages via ELTS")
for c in d["cves"]:
    if c["cve"] == "CVE-2026-145930":
        c["target_assessment"] = ("if kernel is stock bullseye 5.10 (<=5.10.275-1, source-confirmed unfixed in v5.10.275/v5.10.276): conditional candidate provided tls module + kTLS + splice + seccomp allow; "
            "if bullseye linux-6.1 >= 6.1.195-1~deb11u1: fixed; actual kernel UNKNOWN")
        c["source_verified_20261219"] = "v5.10.275 and v5.10.276 tls_sw.c lack the cursor fix; Debian 5.10.275-1 changelog has no entry"
    if c["cve"] == "CVE-2026-64564":
        c["freexian_elts_tracker"]["linux bullseye 5.10"]["tracker_note"] = "EOL default marker; contradicted by source+changelog (phase36b)"
        c["debian_bullseye_5_10_fix"] = {
            "upstream_5_10_backport": "a9ce31be4cb1 (committed 2026-08-19; reachable from v5.10.275; guard at sm_make_chunk.c L3153-3157)",
            "debian_changelog": "5.10.272-1 (2026-10-16): sctp: don't free the ASCONF's own transport in DEL-IP processing; 5.10.275-1 includes ChangeLog-5.10.273/274/275",
            "fixed_since": "5.10.272-1",
            "vulnerable_if": "bullseye kernel package < 5.10.272-1",
        }
        c["target_assessment"] = ("if bullseye kernel package < 5.10.272-1: vulnerable (provided sctp module + SCTP socket); if >= 5.10.272-1: fixed; "
            "if bullseye linux-6.1 >= 6.1.187-1~deb11u1: fixed; actual kernel UNKNOWN")
d["notes"] = [
    "Errata 2026-12-19 (phase36b): SCTPhantom fix status corrected to 'fixed since Debian 5.10.272-1'; Dirty Wrap remains unfixed in 5.10.275-1",
    "No candidate marked applicable or excluded for the target; no production LPE executed; target runtime facts UNKNOWN",
    "Mitigations: upgrade kernel (ELTS 6.1 backport or supported distro); blacklist tls (and sctp if kernel < 5.10.272-1); container seccomp/privileged/docker.sock hardening; disable unprivileged userns",
]
open(p, "w", encoding="utf-8", newline="\n").write(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print("WROTE", p)

# ---------------------------------------------------------------- 4) phase34b/REPORT.md
p = os.path.join(RECON, "phase34b", "REPORT.md")
s, nl = load(p)
s = rep(s, "本报告只做「外部可观测事实 + 发行版补丁状态 + 判定树」，**不写成已适用/已提权**。",
    "本报告只做「外部可观测事实 + 发行版补丁状态 + 判定树」，**不写成已适用/已提权**。\n\n> **勘误（2026-12-19，phase36b 源码级复核）**：① SCTPhantom（CVE-2026-64564）**并非\"无 5.10 修复\"**——5.10.y 回移 `a9ce31be4cb1`（2026-08-19）已在 v5.10.275 中，Debian bullseye-security `5.10.272-1`（2026-10-16）changelog 已列入，**≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用**；本报告引用的 ELTS tracker「5.10.275-1 vulnerable」是 5.10 分支 EOL 后的默认标记，不等于代码缺失。② Dirty Wrap（CVE-2026-145930）结论不变：v5.10.275/v5.10.276 `tls_sw.c` 无修复、Debian 5.10.275-1 changelog 无 → 5.10 确实未修。③ 本报告结论均为发行版/源码层面，**不是目标运行事实**，目标内核版本/模块/身份全部 UNKNOWN。以 `phase36b/REPORT.md` 与 `phase37a/REPORT.md` 为准。", nl)
s = rep_line(s, "   - **CVE-2026-64564（SCTPhantom，SCTP ASCONF UAF）**",
    "   - **CVE-2026-64564（SCTPhantom，SCTP ASCONF UAF）**：`linux` 源码包 bullseye 5.10.275-1 = vulnerable（ELTS 记录）——**【已勘误，见顶部与 phase36b】5.10.y 回移 `a9ce31be4cb1` 在 v5.10.275 中、Debian `5.10.272-1` changelog 已列入 → ≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用**；bullseye `linux-6.1` 回移包 `6.1.187-1~deb11u1` 已修（ELA-1821-1）。", nl)
s = rep_line(s, "4. **因此两条候选仍是「条件候选」**",
    "4. **因此两条候选仍是「条件候选」**（2026-12-19 修订）：Dirty Wrap —— 若目标跑默认 bullseye 5.10（≤ 5.10.275-1，源码确认未修）且 `tls` 模块可用 → 条件候选；SCTPhantom —— 仅当内核包 **< 5.10.272-1** 且 `sctp` 模块可用 → 条件候选；若装了 bullseye `linux-6.1` 回移包并已升级到固定版本（需付费 ELTS 订阅）则均已修。**在拿到 `uname -r` + 内核包版本前不下「适用/不适用」结论。**", nl)
s = rep_line(s, "| Freexian ELTS | bullseye `linux` (5.10) | 5.10.275-1 | **vulnerable**（fixed version 栏：`bullseye (unfixed) end-of-life`） |\n".replace("\n", ""), None, nl) if False else s
# 2.2 table row: the second occurrence of the ELTS 5.10 row (first belongs to 2.1). Replace 2nd only.
row = "| Freexian ELTS | bullseye `linux` (5.10) | 5.10.275-1 | **vulnerable**（fixed version 栏：`bullseye (unfixed) end-of-life`） |"
if s.count(row) != 2:
    raise SystemExit("ELTS row count %d" % s.count(row))
i1 = s.index(row); i2 = s.index(row, i1 + 1)
s = s[:i2] + "| Freexian ELTS | bullseye `linux` (5.10) | 5.10.275-1 | 页面标 vulnerable（`bullseye (unfixed) end-of-life`）——**EOL 默认标记，已由源码/changelog 反证**：5.10.y 回移 `a9ce31be4cb1` 在 v5.10.275、Debian `5.10.272-1` changelog 已列入 → **≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用** |" + s[i2 + len(row):]
s = rep_line(s, "- 推论：**没有 ELTS 订阅的 Debian 11 主机，内核停在 5.10.275-1 或更早",
    "- 推论（2026-12-19 修订）：**没有 ELTS 订阅的 Debian 11 主机，内核停在 5.10.275-1 或更早** → Dirty Wrap 仍 vulnerable（5.10.275-1 未修，源码确认）；SCTPhantom 仅当内核包 < 5.10.272-1 时 vulnerable，≥ 5.10.272-1 已修。", nl)
s = rep_line(s, " ├─ 5.10.x（bullseye 默认，≤ 5.10.275-1，5.10 分支 EOL 无修复）",
    " ├─ 5.10.x（bullseye 默认，≤ 5.10.275-1，5.10 分支 EOL）", nl)
s = rep_line(s, " │    → CVE-2026-145930 vulnerable；CVE-2026-64564 vulnerable（按 ELTS tracker 2026-12-19）",
    " │    → CVE-2026-145930 vulnerable（源码确认 5.10.275-1 未修）；CVE-2026-64564：包版本 < 5.10.272-1 → vulnerable，≥ 5.10.272-1 → fixed（phase36b）", nl)
s = rep_line(s, "| 两候选在目标上是否适用？ |",
    "| 两候选在目标上是否适用？ | **待定**（无内核快照，目标运行态 UNKNOWN）。发行版层面（phase36b）：Dirty Wrap 在 bullseye 5.10 ≤ 5.10.275-1 未修（需 tls 模块）；SCTPhantom 仅内核包 < 5.10.272-1 适用（≥ 5.10.272-1 已修）；bullseye `linux-6.1` ≥ 6.1.195-1~deb11u1（145930）/ ≥ 6.1.187-1~deb11u1（64564）已修 |", nl)
s = rep(s, "并同步更新 `phase33b/kernel_matrix.json`、`phase33b/runtime_snapshot.json`。",
    "并同步更新 `phase33b/kernel_matrix.json`、`phase33b/runtime_snapshot.json`。2026-12-19 勘误同步：本报告顶部勘误块、§0/§2.2/§2.3/§3/§6、`kernel_patch_status.json`。", nl)
save(p, s, nl)

# ---------------------------------------------------------------- 5) phase33b/runtime_snapshot.json
p = os.path.join(RECON, "phase33b", "runtime_snapshot.json")
d = json.load(open(p, encoding="utf-8"))
d["errata_20261219"] = {
    "source": "phase36b",
    "changes": [
        "CVE-2026-64564 SCTPhantom: fixed for bullseye kernel packages >= 5.10.272-1 (5.10.y backport a9ce31be4cb1; Debian 5.10.272-1 changelog 2026-10-16); vulnerable only if < 5.10.272-1; ELTS tracker vulnerable flag is EOL default marker",
        "CVE-2026-145930 Dirty Wrap: unfixed in bullseye 5.10.275-1 (v5.10.275/v5.10.276 tls_sw.c source-confirmed); fix only in bullseye linux-6.1 6.1.195-1~deb11u1",
        "all snapshot fields remain UNKNOWN - no authorized snapshot provided",
    ],
}
d["updated_at"] = "2026-12-19T02:30:00+08:00"
open(p, "w", encoding="utf-8", newline="\n").write(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print("WROTE", p)
print("ALL OK")

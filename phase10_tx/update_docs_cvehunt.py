# -*- coding: utf-8 -*-
import json, io, os

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)

# 1) REPORT.md append 3.27
rep = os.path.join(BASE, 'REPORT.md')
s = io.open(rep, encoding='utf-8').read()
sec = u"""

## 3.27 CVE 缺口逐服务排查（PH10-CVEHUNT-01/02/03，2026-12-18 09:33–09:55 UTC，公开情报研究，目标零请求）

承接“root 链统计”一轮：按每条链「还差什么」逐个服务检索 2025–2026 新公告。完整逐条表见 `phase10_tx/CVE_GAP_HUNT_20261218.md`；本节只记结论。

- **PH10-CVEHUNT-01（nginx 1.20.1 / OpenSSL / OpenSSH）**：nginx 2026-12-10 批（1.31.11/1.30.9）中 1.20.1 新增命中 5 项——137663（丢弃请求体+子请求 UAF，需 ssi/mirror/auth_request/add_before_body）、141128（TLS1.3 keepalive 段错误，仅 DoS）、141133（`$document_root` 内存泄露，需动态 root/alias 含 NUL 变量且回显）、123634（resolver UAF）、118899（TLS1.3 死循环，DoS）；141132/141135/141138/132779 不命中（1.20.1 低于引入版本或无 h3）。均非默认面预认证 RCE，且 141133/60005 等泄露原语前提（动态 root、slice/缓存）目标不成立 → 未补上任何远程缺口。OpenSSL 1.1.1（TLS1.3 推断；最新 1.1.1zk）2024–2026 全部条目中无 TLS 服务端可达 RCE，唯一可达项 CVE-2026-35189（需 mTLS，仅 DoS）；DTLS/CMS/PKCS7 条目不适用。OpenSSH 7.4p1：SSHole CVE-2026-123158 需 musl+无 PAM（不适用）；regreSSHion 8.5p1+/26466 9.5p1+ 不在区间；DisableForwarding 逻辑错需已认证会话；仍无补口令缺口条目。
- **PH10-CVEHUNT-02（PocketBase / Go stdlib）**：OSV 全量模块公告仅 3 条——CVE-2026-82410（worker goroutine panic → 整进程终止，8.7 High，影响 <0.22.48 与 0.23.0–0.39.6，修复 0.22.48/0.39.7）仅 DoS、无公开触发路径；CVE-2026-44166（OAuth2 预劫持，修复 0.37.4）因 OAuth2 全关不适用；CVE-2024-38351 修复于 0.22.14（目标 ≥0.27 不受影响）。无 RCE/认证绕过/SQLi/穿越公告。Go 1.27.5/1.26.12 批 6 个 CVE（97044/97047/97048/97049/97050/97053）与 2026 其他 Go 公告均为 DoS/客户端/解析类，无 RCE；且无 `go version -m` 不可匹配版本。
- **PH10-CVEHUNT-03（阶段 II：3.10/CentOS 7 新 LPE）**：Dirty Wrap CVE-2026-145930（4.20+，3.10 无 kTLS）、Dirty Frag CVE-2026-43284/43500（引入 4.10）、Fragnesia 46300（4.10+）、Copy Fail 31431（4.14+）、GhostLock 43499（el7 需 root-in-namespace）均不适用 3.10；sudo 1.9.14–1.9.17 两 CVE 不命中 1.8.23。**新增 1 个阶段 II 待验证候选：CVE-2026-41651 PackageKit "Pack2TheRoot"（TOCTOU，PackageKit 0.8.1–1.3.4，修复 1.3.5，CVSS 8.8，公开 PoC）**——CentOS 7 出厂 PackageKit 1.1.x 版本命中，但需包已安装且 D-Bus 可达；VPS 上最小化 centos:7 容器实测未安装（c7nginx/c7rpm/c7old `rpm -q PackageKit` → not installed），完整 ISO VM 是否安装待起 VM 核对。CVE-2026-104619 为 Zypp 后端（SUSE）不适用；CVE-2025-6019 需 libblockdev+活动会话，CentOS 7 基础 udisks2 2.7.3 不依赖 libblockdev，大概率不适用。
- **判定**：补上远程缺口的 CVE = 0；阶段 II 候选 9 → 10（可用仍只有 PwnKit 实证 + sudo 版本命中，均需先有 shell）；root 链计数不变（0 成功，4 条端到端候选全未闭环）。本轮对目标零请求、零写入。
"""
if '## 3.27 CVE 缺口逐服务排查' not in s:
    s = s.rstrip() + sec
    io.open(rep, 'w', encoding='utf-8', newline='\n').write(s + '\n')

# artifact list additions in section 4 (insert before "- `phase10_tx/REMEDIATION_TX.md`")
anchor = u"- `phase10_tx/REMEDIATION_TX.md`"
art = u"- `phase10_tx/CVE_GAP_HUNT_20261218.md`：CVE 缺口逐服务排查全文（nginx 1.20.1 全公告逐条 / OpenSSL 1.1.1 / OpenSSH 7.4p1 / PocketBase / Go stdlib / 3.10 LPE / PackageKit 候选；2026-12-18，目标零请求）。\n"
s = io.open(rep, encoding='utf-8').read()
if 'CVE_GAP_HUNT_20261218.md`：' not in s.split('## 4. 产物清单')[1][:2000]:
    s = s.replace(anchor, art + anchor, 1)
    io.open(rep, 'w', encoding='utf-8', newline='\n').write(s)

# 2) findings json
fj = os.path.join(BASE, 'findings_phase10.json')
d = json.load(io.open(fj, encoding='utf-8'))
ids = {f['id'] for f in d['findings']}
new = [
 {"id":"PH10-CVEHUNT-01","title":"CVE gap hunt (nginx/OpenSSL/OpenSSH): nginx 2026-12-10 batch adds 5 hits on 1.20.1 (137663 subrequest+discard-body UAF config-dependent; 141128 TLS1.3 keepalive segfault DoS; 141133 $document_root info leak needs dynamic root/alias with NUL var + echo; 123634 resolver UAF; 118899 TLS1.3 infinite loop DoS) - none default-config pre-auth RCE, no usable ASLR leak for Rift; OpenSSL 1.1.1 (2024-2026) no TLS-server RCE (CVE-2026-35189 mTLS-only DoS); OpenSSH SSHole CVE-2026-123158 musl+no-PAM only -> not applicable","ts_utc":"2026-12-18T09:45Z","target_requests":"0 (public CVE research only)","evidence":["phase10_tx/CVE_GAP_HUNT_20261218.md","phase10_tx/REPORT.md#3.27"]},
 {"id":"PH10-CVEHUNT-02","title":"CVE gap hunt (PocketBase/Go): OSV pocketbase module has only CVE-2026-82410 (worker goroutine panic -> process DoS, <0.22.48 & 0.23.0-0.39.6, fixed 0.22.48/0.39.7; no RCE), CVE-2026-44166 (OAuth2 pre-hijack, fixed 0.37.4; OAuth2 disabled -> n/a), CVE-2024-38351 (fixed 0.22.14); no RCE/auth-bypass/SQLi/traversal. Go 1.27.5/1.26.12 six CVEs (97044/97047/97048/97049/97050/97053) are DoS/client-side only; Go version not disclosed","ts_utc":"2026-12-18T09:48Z","target_requests":"0 (public CVE research only)","evidence":["phase10_tx/CVE_GAP_HUNT_20261218.md","phase10_tx/REPORT.md#3.27"]},
 {"id":"PH10-CVEHUNT-03","title":"CVE gap hunt (Stage II / kernel 3.10 + CentOS 7 userland): Dirty Wrap CVE-2026-145930 (4.20+), Dirty Frag CVE-2026-43284/43500 (introduced 4.10), Fragnesia 46300 (4.10+), Copy Fail 31431 (4.14+), GhostLock 43499 (el7 needs root-in-namespace) all NOT applicable to 3.10; sudo 1.9.14-1.9.17 CVEs not 1.8.23; NEW candidate CVE-2026-41651 PackageKit Pack2TheRoot TOCTOU (PackageKit 0.8.1-1.3.4, fixed 1.3.5, CVSS 8.8, public PoC) - version-vulnerable on CentOS 7 (1.1.x) IF PackageKit installed + D-Bus reachable; minimal centos:7 containers c7nginx/c7rpm/c7old do NOT have PackageKit installed; full ISO VM check pending; CVE-2026-104619 Zypp-only; CVE-2025-6019 needs libblockdev + active session (unlikely)","ts_utc":"2026-12-18T09:52Z","target_requests":"0 (public CVE research + local VPS docker rpm -q only)","evidence":["phase10_tx/CVE_GAP_HUNT_20261218.md","phase10_tx/REPORT.md#3.27"]},
]
for f in new:
    if f['id'] not in ids:
        d['findings'].append(f)
d['generated_at_utc'] = '2026-12-18T09:55:00Z'
json.dump(d, io.open(fj, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print('findings now', len(d['findings']))

# 3) README insert before "## 21. 阶段十四（bbr 专线）"
rd = os.path.join(ROOT, 'README.md')
r = io.open(rd, encoding='utf-8').read()
marker = u"\n## 21. 阶段十四（bbr 专线）"
bullet = u"\n- **PH10-CVEHUNT-01/02/03（CVE 缺口逐服务排查，2026-12-18 09:33–09:55 UTC，公开情报，目标零请求）**：nginx 2026-12-10 批新增命中 1.20.1 五项（137663/141128/141133/123634/118899）全为配置依赖崩溃/泄露，无默认面预认证 RCE、无可用 ASLR 泄露；OpenSSL 1.1.1 无 TLS 服务端 RCE（35189 仅 mTLS DoS）；SSHole 123158 需 musl+无 PAM 不适用；PocketBase 仅 82410（DoS）与 44166（OAuth2 关）且无 RCE/越权公告；Go 1.27.5 批 6 CVE 全 DoS/客户端；3.10 对新 LPE（Dirty Wrap 4.20+/Dirty Frag 4.10+/Fragnesia/Copy Fail 4.14+）全不适用；**新增阶段 II 待验证候选 CVE-2026-41651 PackageKit Pack2TheRoot（0.8.1–1.3.4，CentOS 7 1.1.x 版本命中，需已安装+D-Bus；最小化容器未安装，待 VM 核对）**。详见 `phase10_tx/CVE_GAP_HUNT_20261218.md`、REPORT §3.27。\n"
if 'PH10-CVEHUNT-01/02/03' not in r:
    i = r.find(marker)
    if i < 0:
        raise SystemExit('README marker not found')
    r = r[:i] + bullet + r[i:]
    io.open(rd, 'w', encoding='utf-8', newline='\n').write(r)

# 4) HANDOVER rows
hd = os.path.join(ROOT, 'HANDOVER.md')
h = io.open(hd, encoding='utf-8').read()
row1 = u"\n| PH10-CVEHUNT-01/02/03 | 信息（阴性/1 本地候选） | 按缺口逐服务查 2025–2026 CVE：nginx 1.20.1 新增 5 命中全配置依赖（无默认面 RCE/无可用泄露）；OpenSSL 1.1.1 无服务端 RCE；SSHole 需 musl 不适用；PocketBase 仅 DoS/OAuth2；Go 仅 DoS；3.10 对新 LPE 全不适用；**新候选 CVE-2026-41651 PackageKit Pack2TheRoot（0.8.1–1.3.4，需已安装+D-Bus，待 VM 验证）** | 公开情报，目标零请求；VPS 本地容器 `rpm -q` 只读 | `phase10_tx/CVE_GAP_HUNT_20261218.md`、REPORT §3.27 |"
anchor_row = u"`REPORT §3.26.4`、`evidence/apk_probe/`、`evidence/app_token_probe_20261218.txt` |"
if 'PH10-CVEHUNT-01/02/03' not in h:
    if anchor_row in h:
        h = h.replace(anchor_row, anchor_row + row1, 1)
    else:
        raise SystemExit('HANDOVER row anchor not found')
row8 = u"\n| tx CVE 缺口逐服务排查（PH10-CVEHUNT-01/02/03） | **已做（公开情报，目标零请求）**：nginx 1.20.1 2026-12 批 5 项全配置依赖；OpenSSL/OpenSSH/PB/Go 无补缺口条目；3.10 新 LPE 全不适用；新阶段 II 候选 CVE-2026-41651 PackageKit（待本地 VM 核对安装与 PoC） | 本地起 3.10 VM 核对 `rpm -q PackageKit libblockdev udisks2` 并跑 PoC（可选，目标零请求）；无线上动作 |"
anchor8 = u"| tx 同构靶与线上触发窗口 | 仅本地；线上需另批准 | 先本地证明 worker `system()`，再谈线上 |"
if 'PH10-CVEHUNT-01/02/03' not in h.split('## 8.')[1]:
    if anchor8 in h:
        h = h.replace(anchor8, anchor8 + row8, 1)
    else:
        raise SystemExit('HANDOVER §8 anchor not found')
io.open(hd, 'w', encoding='utf-8', newline='\n').write(h)

# 5) memory log
mem = u"C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/.workbuddy/memory/2026-12-17.md"
block = u"""

## 2026-12-18 17:33–17:55 CST CVE 缺口逐服务排查（PH10-CVEHUNT-01/02/03，公开情报，目标零请求）
- 按 root 链缺口逐个服务查 2025–2026 新公告：nginx 1.20.1（2026-12-10 批 1.31.11/1.30.9）新增命中 137663（子请求+丢弃 body UAF，需 ssi/mirror/auth_request/add_before_body）、141128（TLS1.3 keepalive 段错误 DoS）、141133（$document_root 泄露，需动态 root/alias 含 NUL 变量+回显）、123634（resolver UAF）、118899（TLS1.3 死循环 DoS）；141132/141135/141138/132779 不命中。均非默认面预认证 RCE，无可用 ASLR 泄露（141133/60005 前提不成立）。
- OpenSSL 1.1.1（TLS1.3 推断；最新 1.1.1zk）：2024–2026 无 TLS 服务端 RCE；仅 CVE-2026-35189（需 mTLS，DoS）；DTLS High 84782 不适用。
- OpenSSH 7.4p1：SSHole CVE-2026-123158 需 musl+无 PAM → 不适用；regreSSHion/26466 不在 7.4 区间；无补缺口条目。
- PocketBase（OSV）：仅 CVE-2026-82410（worker panic→DoS，<0.22.48 & 0.23.0–0.39.6，修复 0.39.7）、CVE-2026-44166（OAuth2 关不适用）、CVE-2024-38351（已修复）；无 RCE/越权公告。Go 1.27.5/1.26.12 六 CVE（97044/97047/97048/97049/97050/97053）全 DoS/客户端。
- 阶段 II：Dirty Wrap 145930（4.20+）、Dirty Frag 43284/43500（4.10+）、Fragnesia 46300、Copy Fail 31431（4.14+）、GhostLock 43499 均不适用 3.10；**新候选 CVE-2026-41651 PackageKit Pack2TheRoot（0.8.1–1.3.4→1.3.5，CVSS 8.8，公开 PoC；CentOS 7 1.1.x 版本命中，需已安装+D-Bus）**；VPS 本地 c7nginx/c7rpm/c7old `rpm -q PackageKit` → not installed（最小化镜像），完整 VM 待核对。CVE-2025-6019 需 libblockdev+活动会话（大概率不适用）。
- 文档：`phase10_tx/CVE_GAP_HUNT_20261218.md`、REPORT §3.27 + §4、findings 新增 3 条（共 34）、README §21、HANDOVER §3.1.1/§8、memory。目标零请求、零写入。
"""
m = io.open(mem, encoding='utf-8').read()
if 'PH10-CVEHUNT-01/02/03' not in m:
    io.open(mem, 'a', encoding='utf-8', newline='\n').write(block)
print('done')

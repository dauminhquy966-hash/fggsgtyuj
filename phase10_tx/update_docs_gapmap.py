# -*- coding: utf-8 -*-
"""Append PH10-GAPMAP-01 / PH10-VM310-HTTPD-01 records to REPORT / findings / README / HANDOVER / memory."""
import io, json, os

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)                     # recon_20261217
WS = os.path.dirname(ROOT)                       # workspace

def read(p):
    with io.open(p, 'r', encoding='utf-8') as f:
        return f.read()

def write(p, s):
    with io.open(p, 'w', encoding='utf-8', newline='\n') as f:
        f.write(s)

# 1) REPORT.md
rp = os.path.join(BASE, 'REPORT.md')
s = read(rp)
if '## 3.29' not in s:
    sec = u"""

## 3.29 root 链缺口逐条对照 +「前提能否创造」评估（PH10-GAPMAP-01 / PH10-VM310-HTTPD-01，2026-12-18 10:20–10:50 UTC，仅 VPS 本地 VM，目标零请求）

完整文档：`phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`。本节只记结论与新增实测。

- **PH10-GAPMAP-01**：把 4 条端到端候选 + 10 个阶段 II 候选 + 全部 nginx 1.20.1 命中 CVE 逐条拆成「缺什么 → 类型 → 去 CVE 库找的结果 → 能否由远程请求创造」。缺口分 5 类：T1 协议/算术下界、T2 nginx.conf 指令、T3 运行期状态（**唯一可创造**）、T4 主机环境状态（SELinux 域/boolean、包版本、内核模块、启动方式、构建类型）、T5 需攻击者可控上游/DNS。**补缺口的 CVE = 0**：A1（123007）缺 2^33 帧 = 104 GiB 单连接回绕流量（T1，不可造）+ 目标构建堆布局（T4）；A2（PoolSlip×Rift）缺 4 种 nginx.conf 指令形态（T2，不可造；线上 4 触发全不命中 + 386 路径扫描）；B1（PwnKit）缺 shell + polkit 未修 + unconfined 域（T4）；B2（sudo）缺 shell + sudo < 1.8.23-10.el7_9.1（全更新 7.9 为 _9.3 已修）+ 域。可造的 T3 状态只有：h2 连接槽压力 → 123633 UAF（仅崩溃；利用需 nginx 向攻击者可控上游建 TCP，T5 不可造，目标上游固定本机 Go）、TLS1.3 长连接 → 141128/118899（仅 DoS）、123007 超发 oracle（已证，回绕仍受 T1）。逐条原理：123633 = 半截 HEADERS 使连接留在 reusable 列表却被 drain 关闭；123634 = resolver+变量 proxy_pass+SSI/mirror 同解析；125283 = alias+try_files+map 捕获致 len-alias 下溢；137663 = 丢弃 body 期间建子请求；141133 = $document_root 未初始化内存；42533 = regex map 捕获先于输出变量引用 + ≥16 KB 头缓冲（目标 16,396 B 头 400 ⇒ 单缓冲 <16 KB）；15176 = alias+改 URI rewrite+$request_filename；40701 = 需 ssl_verify_client on/optional + OCSP/resolver（mTLS，仅崩溃级）；60005 = 未命名正则捕获 + slice/后台缓存更新（未初始化内存泄露）。
- **PH10-VM310-HTTPD-01（本轮新实测，本地 VM，目标零请求）**：起 PH10-VM310 VM，用 §3.22 的 systemd wrapper 手法让进程以 `system_u:system_r:httpd_t:s0` + uid 1000 运行（真实 worker 域），`evidence/vm310_httpd_reach_20261218.txt`、脚本 `c7lab/scripts/vm310/vm310_httpd_reach.sh`：
  - **PackageKit CVE-2026-41651 从 worker 域不可达**：`CreateTransaction` 返回 `org.freedesktop.DBus.Error.AccessDenied: An SELinux policy prevents this sender from sending this message to this recipient, 0 matched rules ... destination=":1.28" (uid=0 ... packagekitd)`；`sesearch` 显示 `allow httpd_t system_dbusd_t : unix_stream_socket connectto`（仅总线连接）、`allow httpd_t rpm_script_tmp_t` 无 `execute`、`allow httpd_t shadow_t` 无 `read`。→ 上一轮「unconfined 2/2 成功」只在非 worker 域成立。
  - **sudo CVE-2021-3156 双不成立**：VM `sudo-1.8.23-10.el7_9.3`（changelog 含 CVE-2021-3156；`sudoedit -s /` 直接 usage）已修；且 `httpd_t` 下 sudo 可执行（`allow httpd_t application_exec_type ... execute execute_no_trans`，`sesearch -T` 无 type_transition）但报 `unable to open /run/sudo/ts/labuser: Permission denied` / `unable to open audit system` / `a password is required` → 即便未修也只能在 `httpd_t` 内拿受限 root。
  - **内核模块**：`algif_aead ABSENT`、`algif_skcipher ABSENT`、`espintcp ABSENT`、`tls ABSENT`；`esp4/esp6/sctp` 存在；`CONFIG_XFRM_USER=y`、`CONFIG_CRYPTO_USER_API=y`、无 `CONFIG_CRYPTO_USER_API_AEAD` → Copy Fail / Fragnesia / Dirty Wrap 在 3.10 连子系统都不存在；Dirty Frag 引入 4.10、SCTP 原语 4.15+ 不在 3.10 代码路径。
  - **阶段 II 判定更新**：RPM 默认 systemd 启动 + SELinux Enforcing + `httpd_tmp_exec=off` + 全更新 7.9 形态下，worker 域内无可用 LPE（PwnKit 阻断、PackageKit D-Bus 拒、sudo 已修且受限、内核路径缺模块/版本）；唯一可用分支是 nginx 以 `unconfined_t` 启动（面板/手工/rc.local）或 SELinux Permissive——T4，远程不可创造。
  - 清理：恢复 `/usr/sbin/nginx` 并 `restorecon`，nginx `active`、2 worker `httpd_t`，`httpd_tmp_exec` 仍 off；删 `/tmp/wrap_out`、`/usr/sbin/nginx.real`；VM `poweroff`（qemu 0）。本轮未装/未删包；目标零请求。
- **判定**：远程 root 链 0 条；每条缺口都属 T1/T2/T4/T5 或仅到 DoS 级。剩余不确定性只能由主机内只读命令清零（见 `ROOT_CHAIN_GAP_ANALYSIS_20261218.md` §6，需操作者授权）。
"""
    s = s.rstrip('\n') + sec + '\n'
    write(rp, s)
    print('REPORT updated')

# 2) findings json
fp = os.path.join(BASE, 'findings_phase10.json')
d = json.load(io.open(fp, 'r', encoding='utf-8'))
ids = {f.get('id') for f in d['findings']}
new = [
    {
        "id": "PH10-GAPMAP-01",
        "title": "Root-chain gap map + 'can the precondition be created' assessment: 4 end-to-end candidates / 10 stage-II candidates / all nginx 1.20.1 CVEs classified into T1 arithmetic bound, T2 nginx.conf directive, T3 runtime state (only remotely creatable), T4 host state (SELinux domain/boolean, pkg versions, kernel modules, start mode, build), T5 attacker-controlled upstream/DNS. Zero CVEs fill any gap. Only creatable T3 states: h2 connection-slot pressure -> CVE-2026-123633 UAF (crash only; weaponization needs attacker-controlled upstream, T5), TLS1.3 -> 141128/118899 DoS, 123007 over-credit oracle (already proven; wrap still needs 104 GiB T1). Corrected: sudo Baron Samedit fix is 1.8.23-10.el7_9.1 (7.9.3 patched); CVE-2026-40701 needs ssl_verify_client on/optional (mTLS)",
        "ts_utc": "2026-12-18T10:50Z",
        "target_requests": "0 (analysis + VPS-local VM only)",
        "evidence": [
            "phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md",
            "phase10_tx/REPORT.md#3.29",
            "phase10_tx/CVE_GAP_HUNT_20261218.md"
        ]
    },
    {
        "id": "PH10-VM310-HTTPD-01",
        "title": "Stage-II reachability from real nginx worker SELinux domain (httpd_t, uid 1000) on CentOS 7.9 / 3.10.0-1160 VM via systemd wrapper: PackageKit CVE-2026-41651 D-Bus CreateTransaction DENIED by SELinux (AccessDenied, 0 matched rules, destination packagekitd; httpd_t->rpm_script_tmp_t has no execute); sudo 1.8.23-10.el7_9.3 patched (sudoedit usage) and runs in httpd_t with no type_transition (only confined root at best); kernel modules algif_aead/algif_skcipher/espintcp/tls ABSENT. Default systemd+Enforcing+httpd_tmp_exec=off shape has no worker-domain LPE. VM restored and powered off; target zero requests",
        "ts_utc": "2026-12-18T10:45Z",
        "target_requests": "0 (VPS-local KVM VM only; nginx binary temporarily replaced and restored; no packages installed/removed this round; VM powered off)",
        "evidence": [
            "phase10_tx/evidence/vm310_httpd_reach_20261218.txt",
            "phase10_tx/c7lab/scripts/vm310/vm310_httpd_reach.sh",
            "phase10_tx/REPORT.md#3.29",
            "phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md"
        ]
    }
]
for f in new:
    if f['id'] not in ids:
        d['findings'].append(f)
d['generated_at_utc'] = '2026-12-18T10:50:00Z'
with io.open(fp, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
    f.write('\n')
print('findings:', len(d['findings']))

# 3) README.md
mp = os.path.join(ROOT, 'README.md')
s = read(mp)
anchor = u'## 21. 阶段十四（bbr 专线）'
if 'PH10-GAPMAP-01' not in s and anchor in s:
    bullets = u"""- **PH10-GAPMAP-01（root 链缺口逐条对照 + 前提能否创造，2026-12-18 10:20–10:50 UTC，目标零请求）**：4 条端到端候选 + 10 个阶段 II 候选 + 全部 nginx 1.20.1 命中 CVE 逐条拆「缺口→类型(T1 算术下界/T2 nginx.conf 指令/T3 运行期状态/T4 主机环境/T5 可控上游或 DNS)→CVE 检索→能否创造」；**补缺口的 CVE = 0**；唯一可造的 T3 状态（h2 连接槽压力→123633 UAF 仅崩溃且利用需可控上游；TLS1.3→141128/118899 DoS；123007 超发 oracle）都到不了 root。更正：sudo Baron Samedit 修复版 `1.8.23-10.el7_9.1`（全更新 7.9 为 `_9.3` 已修）；40701 需 mTLS。文档 `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、REPORT §3.29。

- **PH10-VM310-HTTPD-01（worker 域 `httpd_t` 阶段 II 可达性实测，2026-12-18 10:29–10:45 UTC，仅 VPS 本地 VM，目标零请求）**：systemd wrapper 以 `httpd_t`+uid 1000 运行：PackageKit `CreateTransaction` 被 SELinux 拒（`AccessDenied ... 0 matched rules ... packagekitd`；`httpd_t` 对 `rpm_script_tmp_t` 无 execute）；sudo `1.8.23-10.el7_9.3` 已修（`sudoedit -s /` usage）且 `httpd_t` 下无域转换（仅可能受限 root）；内核模块 `algif_aead`/`algif_skcipher`/`espintcp`/`tls` 全 ABSENT。默认 systemd+Enforcing+`httpd_tmp_exec=off` 形态下 worker 域无可用 LPE。证据 `phase10_tx/evidence/vm310_httpd_reach_20261218.txt`。

"""
    s = s.replace(anchor, bullets + anchor, 1)
    write(mp, s)
    print('README updated')

# 4) HANDOVER.md
hp = os.path.join(ROOT, 'HANDOVER.md')
s = read(hp)
row_anchor = u'| PH10-VM310-PKGKIT-01 |'
if 'PH10-GAPMAP-01' not in s and row_anchor in s:
    lines = s.split('\n')
    out = []
    for ln in lines:
        out.append(ln)
        if ln.startswith(row_anchor):
            out.append(u'| PH10-GAPMAP-01 | 分析（阴性） | 逐链精确缺口 + CVE 检索 + 前提分类（T1 算术下界/T2 nginx.conf 指令/T3 运行期状态/T4 主机环境/T5 可控上游或 DNS）：补缺口的 CVE = 0；仅 T3 可远程创造且只到 DoS/崩溃（123633 连接槽压力、141128/118899 TLS1.3、123007 oracle）；更正 sudo 修复版为 1.8.23-10.el7_9.1（7.9.3 已修）、40701 需 mTLS | 目标零请求；仅 VPS 本地 VM 实测 | `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、REPORT §3.29 |')
            out.append(u'| PH10-VM310-HTTPD-01 | 能力验证（本地，阶段 II 闭环阴性） | worker 域 `httpd_t`(uid 1000) 实测：PackageKit D-Bus `CreateTransaction` 被 SELinux 拒（0 matched rules，destination packagekitd），`httpd_t` 对 `rpm_script_tmp_t` 无 execute；sudo 7.9.3 已修且 `httpd_t` 下无 type_transition（仅受限 root）；内核 `algif_aead/algif_skcipher/espintcp/tls` 全 ABSENT → 默认 systemd+Enforcing+`httpd_tmp_exec=off` 下 worker 域无可用 LPE | 本地 VM 实证，目标零请求；nginx 二进制已恢复、VM poweroff | `phase10_tx/REPORT.md §3.29`、`phase10_tx/evidence/vm310_httpd_reach_20261218.txt`、`phase10_tx/c7lab/scripts/vm310/vm310_httpd_reach.sh` |')
    s = '\n'.join(out)
    # §8 rows
    a8 = u'| tx 阶段 II PackageKit 候选（PH10-VM310-PKGKIT-01） |'
    lines = s.split('\n')
    out = []
    for ln in lines:
        out.append(ln)
        if ln.startswith(a8):
            out.append(u'| tx root 链缺口对照 + 前提能否创造（PH10-GAPMAP-01） | **已做（分析，目标零请求）**：4 条端到端候选 + 10 阶段 II 候选 + 全部 nginx 1.20.1 CVE 的缺口分类（T1–T5）；补缺口 CVE = 0；可造的只有 T3 状态且仅 DoS/崩溃级 | 无线上动作；剩余不确定性需主机内只读命令（`nginx -T`、`ps -eo label`、`rpm -q`、`getsebool`），需操作者授权 |')
            out.append(u'| tx worker 域阶段 II 可达性（PH10-VM310-HTTPD-01） | **已做（本地 VM 阴性，闭环）**：`httpd_t` 下 PackageKit D-Bus 被 SELinux 拒；sudo 已修且无域转换；3.10 无 `algif_aead/espintcp/tls` 模块 → 默认 systemd+Enforcing 形态 worker 域无 LPE；仅 unconfined 启动（面板/手工）可用 | 无需线上动作；如运营确认 nginx 非 systemd 启动且 polkit 未升级，则阶段 II 在「已有 shell」前提下成立（shell 仍为 0） |')
    s = '\n'.join(out)
    write(hp, s)
    print('HANDOVER updated')

# 5) memory log
mlog = os.path.join(WS, '.workbuddy', 'memory', '2026-12-17.md')
s = read(mlog)
if 'PH10-GAPMAP-01' not in s:
    s = s.rstrip('\n') + u"""


## 2026-12-18 18:20–18:50 CST root 链缺口逐条对照 + 前提能否创造（PH10-GAPMAP-01 / PH10-VM310-HTTPD-01，目标零请求）
- 逐链拆缺口并分类：T1 协议/算术下界（123007 回绕 2^33 帧 = 104 GiB 单连接，不可造）、T2 nginx.conf 指令（42945/9256/42533/15176/125283/137663/141133/60005/56434/42055/48142 等，不可造）、T3 运行期状态（唯一可造：h2 连接槽压力→123633 UAF 仅崩溃且利用需可控上游；TLS1.3→141128/118899 DoS；123007 oracle 已证）、T4 主机环境（SELinux 域/boolean、polkit/sudo/PackageKit、内核模块、启动方式）、T5 可控上游/DNS。补缺口 CVE = 0。
- 更正：sudo CVE-2021-3156 RHEL7 修复版为 `1.8.23-10.el7_9.1`（全更新 7.9 为 `_9.3` 已修）；CVE-2026-40701 需 `ssl_verify_client on/optional`（mTLS）+ OCSP/resolver；123633 原理=半截 HEADERS 使连接留 reusable 列表却被 drain 关闭，利用需 nginx 向攻击者可控上游建 TCP。
- VM 实测 `httpd_t`(uid 1000，systemd wrapper)：`id -Z`=httpd_t；pkexec 可执行（PwnKit 仍被 httpd_tmp_exec=off 卡）；sudo 可执行但 `unable to open /run/sudo/ts/labuser: Permission denied`、`a password is required`，`sudoedit -s /` 直接 usage；PackageKit `CreateTransaction` → `AccessDenied: SELinux policy prevents ... 0 matched rules ... destination packagekitd`；`sesearch`: httpd_t→system_dbusd_t connectto 允许、httpd_t→rpm_script_tmp_t 无 execute、httpd_t→shadow_t 无 read；内核 `algif_aead/algif_skcipher/espintcp/tls` 全 ABSENT，esp4/esp6/sctp 存在，CONFIG_XFRM_USER=y、无 CONFIG_CRYPTO_USER_API_AEAD。→ 默认 systemd+Enforcing+httpd_tmp_exec=off 形态 worker 域无可用 LPE。
- 清理：nginx 二进制恢复 + restorecon（active，2 worker httpd_t），删 /tmp/wrap_out、/usr/sbin/nginx.real，VM poweroff；本轮未装/删包。
- 文档：`phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、REPORT §3.29、findings 新增 2 条（共 37）、README §21、HANDOVER、memory；证据 `phase10_tx/evidence/vm310_httpd_reach_20261218.txt`、脚本 `c7lab/scripts/vm310/vm310_httpd_reach.sh`。
"""
    write(mlog, s)
    print('memory updated')

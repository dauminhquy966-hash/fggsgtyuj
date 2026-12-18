#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io, os

ROOT = r"C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34"
REC = os.path.join(ROOT, "recon_20261217")
P33 = os.path.join(REC, "phase33_tx_b")


def rw(path, fn):
    with io.open(path, "r", encoding="utf-8") as f:
        s = f.read()
    s2 = fn(s)
    if s2 != s:
        with io.open(path, "w", encoding="utf-8", newline="") as f:
            f.write(s2)
        print("updated", path)
    else:
        print("nochange", path)


readme_bullet = (
    "- **PHASE33-TX-B2（UNKNOWN→KNOWN 自动化 + 只读采集脚本 v2 + lab VM 端到端验证，2026-12-19 00:03–00:12 CST，目标零请求）**："
    "穷尽工作区/VPS 的凭据与快照材料（无目标 SSH key/口令/快照；VPS known_hosts 无 38.55.99.8）→ **目标 12 项仍为 UNKNOWN**，公网不可观测、不编造。"
    "新增 `phase33_tx_b/apply_host_snapshot.py`：采集输出 → known 值 + A–E 判定（支持 `--label TARGET --update-target` 自动回填 `runtime_snapshot.json`）；"
    "`phase32b/collect_host_snapshot.sh` 扩展 pkexec setuid、PackageKit changelog、worker cgroup/ns/容器探测（sha256 `69c9036e…ca0b799`，`bash -n` 通过）。"
    "在 VPS 本地 lab VM310（LAB_VM310_NOT_TARGET，非目标）上端到端验证：9 段全解析 → A=`httpd_t`、B=`Enforcing`、C=`YES`(PackageKit 1.1.10)、D=`NONE_IN_WORKER_DOMAIN`；"
    "3 组合成自测（unconfined_t→`CANDIDATES:pwnkit,packagekit`；httpd_t+`tmp_exec=on`→`CONFINED_ROOT_ONLY`；Permissive→`UNKNOWN`）全部符合预期；VM 已关机。"
    "目标侧获得快照后一条命令：`python phase33_tx_b/apply_host_snapshot.py <host_snapshot.txt> --label TARGET --update-target`。\n"
)

handover_row = (
    "| PHASE33B-02 | 已做（自动化+lab 验证，目标零请求） | UNKNOWN→KNOWN 通道：无目标凭据/快照（穷尽核查），目标 12 项仍 UNKNOWN；"
    "新增 `apply_host_snapshot.py`（快照→known+A–E，`--update-target` 回填）；collector v2 增 pkexec setuid/PackageKit changelog/cgroup-ns-容器探测；"
    "VPS 本地 lab VM310 端到端验证 9/9 段、A=httpd_t/B=Enforcing/C=YES/D=NONE_IN_WORKER_DOMAIN，3 组合成自测通过 | "
    "主机管理员在目标上只读运行 `phase32b/collect_host_snapshot.sh` 回传输出，然后 `python phase33_tx_b/apply_host_snapshot.py <file> --label TARGET --update-target` | "
    "`phase33_tx_b/apply_host_snapshot.py`、`phase33_tx_b/lab_validation/*`、`phase33_tx_b/selftest/*` |\n"
)

memory_block = (
    "\n## 2026-12-19 00:03–00:12 CST 同步 GitHub + UNKNOWN→KNOWN 自动化（PHASE33B-02，目标零请求）\n"
    "- 同步：sync_to_github.py → 回滚 jwt.secrets.list 脱敏 → commit a69088a（phase33_tx_a + phase33_tx_b + PackageKit 区间修正）推送 45a3d10..a69088a 到 origin/main。\n"
    "- UNKNOWN→KNOWN：穷尽工作区/VPS 凭据与快照（无目标 SSH key/口令/快照；VPS known_hosts 无目标）→ 目标 12 项仍 UNKNOWN，不编造。"
    "新增 `phase33_tx_b/apply_host_snapshot.py`（采集输出→known 值+A–E，`--update-target` 回填）；collector 扩展 pkexec setuid / PackageKit changelog / cgroup·ns·容器（sha256 69c9036e…）。"
    "VPS 本地 lab VM310 端到端验证：9/9 段解析，A=httpd_t B=Enforcing C=YES D=NONE_IN_WORKER_DOMAIN；合成自测 unconfined→pwnkit+packagekit、tmp_exec=on→CONFINED_ROOT_ONLY、Permissive→UNKNOWN；VM 已 poweroff。\n"
)

report_add = (
    "\n## 9. UNKNOWN→KNOWN 自动化与验证（PHASE33B-02，2026-12-19 00:03–00:12 CST，目标零请求）\n\n"
    "### 9.1 目标侧结论：仍为 UNKNOWN（原因）\n\n"
    "- 穷尽核查目标访问材料：工作区无目标 SSH key/口令/快照（`~/.ssh/config`、`known_hosts`、`recon_20261217/**`）；VPS `/root`、`/root/.ssh`、`/tmp` 无目标凭据或快照；VPS `known_hosts` 不含 `38.55.99.8`。\n"
    "- 12 项主机字段（SELinux 模式、worker 域、`httpd_tmp_exec`、polkit/sudo/PackageKit/kernel/glibc 版本、worker caps、启动方式、容器）在无主机访问时**无法从公网观测**；SSH banner / nginx 版本 / 端口 / 证书 / 应用响应均不能推出，按规则禁止推断。\n"
    "- 因此目标侧不填任何伪造值；以下自动化保证“拿到快照即全部 known”。\n\n"
    "### 9.2 自动化链路\n\n"
    "1. `phase32b/collect_host_snapshot.sh`（v2，sha256 `69c9036e5c8867f919fc282409a8411521d858fb393973b3827727daaca0b799`）：只读 9 段；新增 `ls -l /usr/bin/pkexec`（setuid 判定）、`rpm -q --changelog PackageKit | grep -c CVE-2026-41651`（回补判定）、worker `cgroup`/`ns`、`systemd-detect-virt`、`/proc/1/cgroup`（容器/命名空间判定）；无写、无服务/包/SELinux 变更、无网络。\n"
    "2. `phase33_tx_b/apply_host_snapshot.py`：解析 9 段 → 结构化 known 值；按判定树输出 A–E；`--label TARGET --update-target` 时回填 `phase33_tx_b/runtime_snapshot.json`（`snapshot.status=PROVIDED`、写 sha256/时间/来源、清掉对应 `unknowns`）。\n"
    "   输出：`snapshot_parsed.json`、`decision_result.json`、`decision_result.md`。\n"
    "3. 用法：`python phase33_tx_b/apply_host_snapshot.py <host_snapshot.txt> --label TARGET --update-target`\n\n"
    "### 9.3 端到端验证（VPS 本地 lab VM310，LAB_VM310_NOT_TARGET，非目标）\n\n"
    "在 VPS 上启动 PH10 的 CentOS 7.9 / 3.10.0-1160 VM310（SELinux Enforcing），把 v2 采集脚本拷入以 root 运行，输出 `phase33_tx_b/lab_validation/lab310_host_snapshot_20261219.txt`（sha256 `8609cc8697da15a8…`），再由 `apply_host_snapshot.py` 解析：\n\n"
    "| 字段 | 解析结果（lab，非目标） |\n|---|---|\n"
    "| 段完整性 | 1–9 全部命中，missing=[] |\n"
    "| OS / 内核 | `CentOS Linux release 7.9.2009 (Core)` / `3.10.0-1160.el7.x86_64` |\n"
    "| SELinux | `Enforcing`（getenforce + sysfs + sestatus 三处一致） |\n"
    "| master/worker 域 | master `system_u:system_r:httpd_t:s0`；worker×2 同；父进程 `systemd`（`init_t`） |\n"
    "| 启动 | `FragmentPath=/usr/lib/systemd/system/nginx.service`，`UnitFileState=enabled`，`pm2_present=false`，无面板路径，rc.local 无 nginx |\n"
    "| 组件 | polkit `0.112-26.el7`（pkexec setuid=True，vulnerable=True）、sudo `1.8.23-10.el7_9.3`（fixed）、PackageKit `1.1.10-2.el7.centos`（in_range=True，changelog CVE-2026-41651=0）、glibc `2.17-326.el7_9.3`、nginx `1.20.1-1.el7.ngx` |\n"
    "| `httpd_tmp_exec` | `off` |\n"
    "| worker 运行时 | uid/gid 997/995，`CapEff=0`，NoNewPrivs=0，Seccomp=0，in_container=false，virt=kvm |\n"
    "| PackageKit 服务 | enabled=`static`，active=`unknown`（inactive/dead），daemon 与 D-Bus 策略文件存在 |\n"
    "| **判定** | **A=httpd_t，B=Enforcing，C=YES(1.1.10 命中区间)，D=NONE_IN_WORKER_DOMAIN**（PwnKit `BLOCKED_AVC`、PackageKit `BLOCKED_SELINUX_DBUS`、sudo `NOT_APPLICABLE_HTTPD_T`） |\n\n"
    "与 lab 实证（PH10-VM310-03/04、PH10-VM310-HTTPD-01）逐条一致，证明“采集→解析→判定”链路可用。\n\n"
    "### 9.4 合成自测（验证未走到的分支）\n\n"
    "以 lab 快照为底稿构造 3 个合成快照（`phase33_tx_b/selftest/`，明确标 `SYNTHETIC_NOT_TARGET`）：\n\n"
    "| 合成条件 | 预期 | 实际 |\n|---|---|---|\n"
    "| worker=`unconfined_t` + 其余同 lab | PwnKit/PackageKit 候选 | `CANDIDATES:pwnkit,packagekit` |\n"
    "| `httpd_t` + `httpd_tmp_exec=on` | 仅受限 root | `CONFINED_ROOT_ONLY` |\n"
    "| `Permissive` | 不按 unconfined 分支，UNKNOWN | `UNKNOWN` |\n\n"
    "全部符合预期。lab VM 验证后已 `poweroff`，qemu 进程退出。\n\n"
    "### 9.5 下一步（唯一能让目标 UNKNOWN→KNOWN 的动作）\n\n"
    "主机管理员在目标主机只读运行 `bash collect_host_snapshot.sh > host_snapshot_$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1`（回传前人工去除配置 token），回传后在本地执行 `python phase33_tx_b/apply_host_snapshot.py host_snapshot_*.txt --label TARGET --update-target`。\n"
)

decision_add = (
    "\n## 7. UNKNOWN→KNOWN 自动化（PHASE33B-02，2026-12-19）\n\n"
    "- 目标 12 项仍为 `UNKNOWN`：工作区/VPS 无目标凭据或快照（已穷尽核查），公网不可观测。\n"
    "- 新增 `apply_host_snapshot.py`：`python apply_host_snapshot.py <host_snapshot.txt> --label TARGET --update-target` 会把本文件的 A–E 由 UNKNOWN 变为快照实测值并回填 `runtime_snapshot.json`。\n"
    "- 采集脚本 v2（sha256 `69c9036e…ca0b799`）新增 pkexec setuid、PackageKit changelog、worker cgroup/ns/容器探测。\n"
    "- 已在 VPS 本地 lab VM310 上端到端验证：9/9 段解析 → A=`httpd_t`、B=`Enforcing`、C=`YES`(1.1.10)、D=`NONE_IN_WORKER_DOMAIN`；合成自测 unconfined_t→`CANDIDATES:pwnkit,packagekit`、httpd_t+`tmp_exec=on`→`CONFINED_ROOT_ONLY`、Permissive→`UNKNOWN`（见 `lab_validation/`、`selftest/`，均标 LAB/SYNTHETIC，非目标）。\n"
)


def upd_readme(s):
    if "PHASE33-TX-B2" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if i > 300 and ln.startswith("## 21. "):
            idx = i
            break
    if idx is None:
        raise SystemExit("README anchor not found")
    j = idx
    while j > 0 and lines[j - 1].strip() == "":
        j -= 1
    lines.insert(j, readme_bullet)
    return "".join(lines)


def upd_handover(s):
    if "PHASE33B-02" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if ln.startswith("| PHASE33B-01 |"):
            idx = i
            break
    if idx is None:
        raise SystemExit("HANDOVER anchor not found")
    lines.insert(idx + 1, handover_row)
    return "".join(lines)


def upd_memory(s):
    if "PHASE33B-02" in s:
        return s
    return s + memory_block


def upd_report(s):
    if "PHASE33B-02" in s:
        return s
    return s + report_add


def upd_decision(s):
    if "PHASE33B-02" in s:
        return s
    return s + decision_add


rw(os.path.join(REC, "README.md"), upd_readme)
rw(os.path.join(REC, "HANDOVER.md"), upd_handover)
rw(os.path.join(ROOT, ".workbuddy", "memory", "2026-12-17.md"), upd_memory)
rw(os.path.join(P33, "REPORT.md"), upd_report)
rw(os.path.join(P33, "root_boundary_decision.md"), upd_decision)

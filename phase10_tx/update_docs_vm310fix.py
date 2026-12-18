#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-VM310-02 (remediation verification in the real CentOS 7.9 kernel-3.10 VM) to REPORT/README/HANDOVER/memory/findings and REMEDIATION_TX 3.3."""
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))          # phase10_tx
RECON = os.path.dirname(ROOT)
WS = os.path.dirname(RECON)
REPORT = os.path.join(ROOT, "REPORT.md")
FINDINGS = os.path.join(ROOT, "findings_phase10.json")
REMED = os.path.join(ROOT, "REMEDIATION_TX.md")
README = os.path.join(RECON, "README.md")
HANDOVER = os.path.join(RECON, "HANDOVER.md")
MEMORY = os.path.join(WS, ".workbuddy", "memory", "2026-12-17.md")
EV = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_remediation_verify.txt")


def read(p):
    with io.open(p, "r", encoding="utf-8") as f:
        return f.read()


def write(p, s):
    with io.open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)


def must(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


ev_bytes = os.path.getsize(EV)
print("remediation verify evidence bytes:", ev_bytes)

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.21 阶段 II-E（PH10-VM310-02）：真实 CentOS 7.9 / 3.10 VM 上修复验证——polkit/sudo 升级后 PwnKit 关闭 + 硬化 sysctl 生效（2026-12-18 03:48 UTC，目标零请求）

承接 §3.20（PH10-VM310-01：2009 ISO 默认安装 PwnKit 实测 root），本轮在同一台真实 3.10.0-1160 VM 上验证 `REMEDIATION_TX.md §3.3` 第 3/4 条修复是否真正关闭路径：脚本 `c7lab/scripts/vm310/vm310_remediation_verify.sh`，证据 `c7lab/evidence/vm310_centos7_remediation_verify.txt`（%d B）。

- **补丁升级（VM 内 `yum update -y polkit sudo`，vault-updates 源）**：`polkit-0.112-26.el7` → **`polkit-0.112-26.el7_9.1`**（`/usr/bin/pkexec` 重建于 2022-01-25，27672 B，仍为 setuid `-rwsr-xr-x root:root`）；`sudo-1.8.23-10.el7` → **`sudo-1.8.23-10.el7_9.3`**（重建于 2023-01-25，151424 B，含 CVE-2021-3156 修复及后续累积补丁）。SELinux 仍 `Enforcing`。
- **PwnKit 复测（同一 PoC、同一 labuser uid 1000、同一目录 `/tmp/pk`）**：`exploit_rc=1`，pkexec 仅输出用法帮助（argc=0 → argv/envp 错位不再触发 gconv 模块加载），`/tmp/pwnkit_root.txt` **不存在**（`PROOF_FILE_ABSENT`）→ 修复版关闭该提权路径。
- **硬化 sysctl（`/etc/sysctl.d/99-hardening.conf`：`kernel.dmesg_restrict=1`、`kernel.yama.ptrace_scope=1`、`kernel.perf_event_paranoid=3`，`sysctl -p` 生效）**：live 值 `kptr_restrict=1`、`dmesg_restrict=1`、`perf_event_paranoid=3`、`yama ptrace_scope=1`、`user.max_user_namespaces=0`；labuser 复测：`dmesg` → `read kernel buffer failed: Operation not permitted`；`bpf(MAP_CREATE/PROG_LOAD)` 仍 `EPERM`；`perf_event_open(self)` 仍 `EACCES`；`unshare -U` 仍 `EINVAL`；`/proc/kallsyms` 地址仍全 0。
- **判定**：`REMEDIATION_TX.md §3.3` 第 3 条（polkit ≥ 0.112-26.el7_9.1 / sudo ≥ 1.8.23-10.el7_9.1，或去 pkexec setuid）与第 4 条（显式 `dmesg_restrict=1`、`yama ptrace_scope=1`、`perf_event_paranoid=3`）在真实 3.10 内核上**验证有效**；升级后默认面不再存在已证本地 root 路径（阶段 II 在已打补丁的 7.9 上重新为阴性）。VM 状态保留（qcow2 已含补丁与 hardening 配置），可 `vm310_boot.sh` 复查。

""" % ev_bytes
if "PH10-VM310-02" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/vm310/vm310_remediation_verify.sh`、`phase10_tx/c7lab/evidence/vm310_centos7_remediation_verify.txt`：阶段 II-E "
              "真实 3.10 VM 修复验证（polkit-0.112-26.el7_9.1 / sudo-1.8.23-10.el7_9.3 后 PwnKit 复测失败、硬化 sysctl 生效；2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-VM310-02" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-VM310-02" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-VM310-02",
        "title": "Stage II-E: remediation verified on real CentOS 7.9 kernel-3.10 VM - after yum update polkit-0.112-26.el7_9.1 + sudo-1.8.23-10.el7_9.3, PwnKit PoC as labuser fails (rc=1, pkexec usage only, no root proof file); explicit sysctls dmesg_restrict=1, yama.ptrace_scope=1, perf_event_paranoid=3 take effect (dmesg EPERM, perf_event_open EACCES, bpf EPERM, unshare -U EINVAL, kallsyms zeroed)",
        "ts_utc": "2026-12-18T03:48Z",
        "target_requests": 0,
        "writes": "local VM only (yum update polkit sudo from vault-updates; /etc/sysctl.d/99-hardening.conf)",
        "lab": "same QEMU/KVM CentOS 7.9.2009 VM as PH10-VM310-01 (kernel 3.10.0-1160.el7.x86_64, SELinux Enforcing)",
        "before": {"polkit": "0.112-26.el7", "sudo": "1.8.23-10.el7", "pkexec": "23576 B 2020-04-01", "sudo_bin": "147336 B 2020-09-30"},
        "after": {"polkit": "0.112-26.el7_9.1", "sudo": "1.8.23-10.el7_9.3", "pkexec": "27672 B 2022-01-25 setuid root", "sudo_bin": "151424 B 2023-01-25 setuid root"},
        "pwnkit_rerun": {"exploit_rc": 1, "output": "pkexec usage/help text only", "proof_file": "absent"},
        "hardening_sysctl": {"kernel.dmesg_restrict": 1, "kernel.yama.ptrace_scope": 1, "kernel.perf_event_paranoid": 3, "kernel.kptr_restrict": 1, "user.max_user_namespaces": 0},
        "nonroot_after": {"dmesg": "Operation not permitted", "bpf_map_create": "EPERM", "bpf_prog_load": "EPERM", "perf_event_open_self_sw": "EACCES", "unshare_U": "EINVAL", "kallsyms": "addresses 0"},
        "conclusion": "REMEDIATION_TX 3.3 items 3/4 verified effective on real kernel 3.10: updating polkit/sudo closes the PwnKit root path; explicit dmesg_restrict=1/yama.ptrace_scope=1/perf_event_paranoid=3 removes the remaining hardening gaps; patched CentOS 7.9 default surface returns to negative for local root",
        "evidence": ["phase10_tx/c7lab/evidence/vm310_centos7_remediation_verify.txt"],
        "scripts": ["phase10_tx/c7lab/scripts/vm310/vm310_remediation_verify.sh"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-VM310-02" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-VM310-02（阶段 II-E：真实 3.10 VM 修复验证，2026-12-18 03:48 UTC，目标零请求）**：同一台 CentOS 7.9 3.10.0-1160 VM 内 `yum update -y polkit sudo` → `polkit-0.112-26.el7_9.1`（pkexec 2022-01-25 重建）+ `sudo-1.8.23-10.el7_9.3`；"
          "PwnKit PoC 以 labuser 复测 `exploit_rc=1`、pkexec 仅打印用法、无 `/tmp/pwnkit_root.txt` → 路径关闭；写 `/etc/sysctl.d/99-hardening.conf`（`dmesg_restrict=1`、`yama.ptrace_scope=1`、`perf_event_paranoid=3`）后非 root `dmesg` EPERM、`perf_event_open` EACCES、`bpf()` EPERM、`unshare -U` EINVAL、kallsyms 全 0 → `REMEDIATION_TX §3.3` 第 3/4 条实测有效，打补丁后阶段 II 回归阴性。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-VM310-02" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-VM310-02" not in hd:
    anchor_row = "| PH10-VM310-01 | 能力证明（本地，阶段 II 闭合） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-VM310-02 | 阴性（修复验证，本地） | 阶段 II-E：真实 3.10 VM 内升级 `polkit-0.112-26.el7_9.1` + `sudo-1.8.23-10.el7_9.3` 后 PwnKit PoC 复测 `exploit_rc=1`、无 root 证明文件；"
           "`/etc/sysctl.d/99-hardening.conf` 设 `dmesg_restrict=1`/`yama.ptrace_scope=1`/`perf_event_paranoid=3` 后非 root `dmesg` EPERM、`perf_event_open` EACCES、`bpf()` EPERM、`unshare -U` EINVAL → REMEDIATION_TX §3.3 第 3/4 条实测有效 | 本地 VM 验证，目标零请求；线上按 REMEDIATION_TX §3.3 执行升级与 sysctl | `phase10_tx/REPORT.md §3.21`、`c7lab/evidence/vm310_centos7_remediation_verify.txt` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx 真实 CentOS 7 / 3.10 内核默认面（阶段 II-D） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx 修复验证（阶段 II-E） | **已做（本地，修复有效）**：VM 内升级 polkit-0.112-26.el7_9.1 + sudo-1.8.23-10.el7_9.3 后 PwnKit 复测失败；dmesg_restrict=1/yama ptrace_scope=1/perf_event_paranoid=3 生效（PH10-VM310-02，REPORT §3.21） | 线上按 REMEDIATION_TX §3.3 第 3/4 条执行升级与 sysctl |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-VM310-02" in read(HANDOVER))

# ---------- REMEDIATION_TX.md ----------
rm = read(REMED)
if "PH10-VM310-02" not in rm:
    old3 = "最终随 CentOS 7 EOL 迁移离 3.10 内核。"
    new3 = ("最终随 CentOS 7 EOL 迁移离 3.10 内核。**已在真实 3.10 VM 验证（PH10-VM310-02，REPORT §3.21）**：升级到 `polkit-0.112-26.el7_9.1` + `sudo-1.8.23-10.el7_9.3` 后同一 PwnKit PoC 以 labuser 复测 `exploit_rc=1`、pkexec 仅打印用法、无 root 证明文件。")
    must(old3 in rm, "REMEDIATION item3 tail")
    rm = rm.replace(old3, new3, 1)
    old4 = "（保留 kptr_restrict=1、protected_*、userns=0 默认）；"
    new4 = ("（保留 kptr_restrict=1、protected_*、userns=0 默认）；**已在真实 3.10 VM 验证生效（PH10-VM310-02）**：写入 `/etc/sysctl.d/99-hardening.conf` 后非 root `dmesg` 返回 `Operation not permitted`、`perf_event_open` 仍 `EACCES`、`bpf()` `EPERM`、`unshare -U` `EINVAL`、kallsyms 全 0；")
    must(old4 in rm, "REMEDIATION item4 tail")
    rm = rm.replace(old4, new4, 1)
    write(REMED, rm)
print("REMEDIATION updated:", "PH10-VM310-02" in read(REMED))

# ---------- memory ----------
m = read(MEMORY)
if "PH10-VM310-02" not in m:
    nfind = len(json.loads(read(FINDINGS))["findings"])
    entry = ("\n## 2026-12-18 11:49 CST 阶段 II-E：真实 3.10 VM 修复验证（PH10-VM310-02，目标零请求）\n"
             "- 重启同一台 VM（`vm310_boot.sh`）；`yum update -y polkit sudo`（vault-updates）→ `polkit-0.112-26.el7_9.1`（pkexec 2022-01-25，27672 B，仍 setuid）+ `sudo-1.8.23-10.el7_9.3`（151424 B，2023-01-25）。\n"
             "- PwnKit PoC（同 `/tmp/pk`、labuser 1000）复测：`exploit_rc=1`，pkexec 只打印用法，`/tmp/pwnkit_root.txt` 不存在 → 修复版关闭路径。\n"
             "- 写 `/etc/sysctl.d/99-hardening.conf`：`kernel.dmesg_restrict=1`、`kernel.yama.ptrace_scope=1`、`kernel.perf_event_paranoid=3`；`sysctl -p` 后 live 值 1/1/3（kptr_restrict=1、userns=0 不变）；labuser：`dmesg` → Operation not permitted，`perf_event_open` EACCES，`bpf()` EPERM，`unshare -U` EINVAL，kallsyms 全 0。\n"
             "- 证据 `c7lab/evidence/vm310_centos7_remediation_verify.txt`（%d B）、脚本 `c7lab/scripts/vm310/vm310_remediation_verify.sh`；REPORT §3.21 + §4、findings PH10-VM310-02（共 %d 条）、README §21、HANDOVER §3.1.1/§8、REMEDIATION §3.3 第 3/4 条补验证注记；同步 GitHub。\n"
             ) % (ev_bytes, nfind)
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-VM310-02" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY), ("REMEDIATION", REMED)]:
    hit = "PH10-VM310-02" in read(p)
    print("verify %-11s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)

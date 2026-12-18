#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-VM310-04 (manually started nginx -> unconfined_t -> PwnKit full root in real CentOS 7.9 VM) to REPORT/README/HANDOVER/memory/findings and REMEDIATION_TX 3.3/7."""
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
EV = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_selinux_nginx_manual.txt")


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


b = os.path.getsize(EV)
print("manual evidence bytes:", b)

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.23 阶段 II-G（PH10-VM310-04）：非 systemd 启动 nginx（面板/脚本形态）→ unconfined_t → PwnKit 完全 root 实测（2026-12-18 04:00 UTC，目标零请求）

承接 §3.22（PH10-VM310-03 三分支），本轮在同一台真实 CentOS 7.9 / 3.10.0-1160 VM 上实证分支 ②：nginx 若未经 systemd unit 启动（面板/init 脚本/rc.local/root shell 手工拉起），进程不进入 `httpd_t`，SELinux 不构成阻断。脚本 `c7lab/scripts/vm310/vm310_selinux_probe4.sh`，证据 `c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt`（%d B，shadow hash 已脱敏）。

- **启动方式对域的影响（实测）**：`systemctl stop nginx` 后在 root SSH shell（`id -Z` = `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`）手工执行 `/usr/sbin/nginx -c /etc/nginx/nginx.conf` → master（root）与 2 个 worker（nginx uid 997）全部为 **`unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`**，无任何域转换（`httpd_exec_t` 的自动转换只对 init_t/systemd 生效），监听 `*:80`。
- **该上下文下的 worker→PwnKit（同 §3.22 的 uid-997 wrapper 手法，手工启动）**：`/tmp/pk_httpd/root_proof.txt` = **`uid=0(root) gid=0(root) groups=0(root) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`**，并成功读取 `/etc/shadow` 首行（hash 已脱敏）→ **完全 root**（对照 §3.22：`httpd_t` 域内即使 `httpd_tmp_exec=on` 也读不了 `shadow_t`）。
- **恢复**：`restorecon /usr/sbin/nginx` 换回真实二进制并 `systemctl start nginx` → `active`，master/worker 回到 `system_u:system_r:httpd_t:s0`；`httpd_tmp_exec` 仍 `off`；SELinux 全程 `Enforcing`。
- **判定**：阶段 II 在真实 7.9 上的结论完全取决于 **SELinux 状态 + nginx 启动方式**：
  - `Enforcing` + systemd unit（RPM 自带）→ `httpd_t`，默认 `httpd_tmp_exec=off` 阻断 worker→PwnKit（§3.22，阴性）；
  - `Enforcing` + 手工/面板/脚本启动 → `unconfined_t`，worker→PwnKit → **完全 root**（本节，实证）；`Permissive/Disabled` 同此结果；
  - `Enforcing` + systemd + 误开 `httpd_tmp_exec=on` → `httpd_t` 受限 root（§3.22）。
- **线上核对（需操作者授权，目标零请求）**：`getenforce; getsebool httpd_tmp_exec; ps -eo user,pid,label,args | grep nginx` —— 若 worker 标签为 `unconfined_u:unconfined_r:unconfined_t`（面板/脚本拉起常见），且 `polkit` 未升级，则 worker→root 闭合；若为 `system_u:system_r:httpd_t` 且 `httpd_tmp_exec=off`，则默认形态下 PwnKit 路径被 SELinux 阻断，但仍应按 `REMEDIATION_TX.md §3.3` 升级 polkit/sudo 并保持 systemd 启动。
- **加固更新（已写入 `REMEDIATION_TX.md §3.3` 第 4 条与 §7）**：不要用面板/rc.local/手工方式拉起 nginx（会落入 `unconfined_t`）；必须由 systemd unit 启动并核对 worker 标签为 `system_u:system_r:httpd_t:s0`；保持 SELinux `Enforcing`、`httpd_tmp_exec=off`；同时升级 `polkit ≥ 0.112-26.el7_9.1`、`sudo ≥ 1.8.23-10.el7_9.1`。

""" % b
if "PH10-VM310-04" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/vm310/vm310_selinux_probe4.sh`、`phase10_tx/c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt`：阶段 II-G "
              "非 systemd 启动 nginx（unconfined_t）→ PwnKit 完全 root 实测（2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-VM310-04" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-VM310-04" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-VM310-04",
        "title": "Stage II-G: nginx started manually from root shell (panel/init-script style, not via systemd) runs in unconfined_u:unconfined_r:unconfined_t on CentOS 7.9 Enforcing; worker-domain (uid 997 unconfined_t) PwnKit yields full root uid=0 and reads /etc/shadow, unlike systemd httpd_t branch where default httpd_tmp_exec=off blocks it",
        "ts_utc": "2026-12-18T04:00Z",
        "target_requests": 0,
        "writes": "local VM only (nginx stopped/started manually, temporary /usr/sbin/nginx wrapper during emulation, restored real binary via restorecon and systemctl start nginx; httpd_tmp_exec stays off; polkit already downgraded to 0.112-26.el7 in PH10-VM310-03)",
        "lab": "same QEMU/KVM CentOS 7.9.2009 VM (kernel 3.10.0-1160.el7.x86_64, selinux-policy-3.13.1-268.el7, SELinux Enforcing)",
        "shell_context": "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 (root SSH login)",
        "manual_start": {"cmd": "/usr/sbin/nginx -c /etc/nginx/nginx.conf from root shell after systemctl stop nginx", "master": "root unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", "worker": "nginx uid=997 unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", "listen": "*:80"},
        "pwnkit_from_manual_worker": {"result": "root_proof.txt: uid=0(root) gid=0(root) groups=0(root) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023; /etc/shadow first line readable (hash redacted)", "vs_httpd_t": "in httpd_t (PH10-VM310-03) even with httpd_tmp_exec=on reading /etc/shadow is denied (shadow_t AVC)"},
        "restore": "restorecon /usr/sbin/nginx + systemctl start nginx -> active, master/worker system_u:system_r:httpd_t:s0; httpd_tmp_exec off; SELinux Enforcing",
        "conclusion": "branch (2) of PH10-VM310-03 confirmed empirically: Enforcing only helps if nginx is launched by the systemd unit (httpd_t) and httpd_tmp_exec stays off; panel/rc.local/manual start -> unconfined_t -> PwnKit full root. Hardening: launch nginx via systemd unit and verify worker label system_u:system_r:httpd_t:s0; keep SELinux Enforcing and httpd_tmp_exec=off; still upgrade polkit/sudo",
        "evidence": ["phase10_tx/c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt"],
        "scripts": ["phase10_tx/c7lab/scripts/vm310/vm310_selinux_probe4.sh"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-VM310-04" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-VM310-04（阶段 II-G：非 systemd 启动 nginx → unconfined_t → PwnKit 完全 root，2026-12-18 04:00 UTC，目标零请求）**：同一真实 3.10 VM 内 `systemctl stop nginx` 后从 root shell（`unconfined_t`）手工 `/usr/sbin/nginx -c /etc/nginx/nginx.conf` → master/worker 全部 `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`（无域转换，监听 *:80）；"
          "以 uid 997 wrapper 模拟该上下文 worker RCE → PwnKit 得 `uid=0(root) ... unconfined_t` 并成功读 `/etc/shadow`（hash 脱敏）→ 完全 root（对比 §3.22 httpd_t 域受限 root 读 shadow 被拒）；已 `restorecon` 换回真二进制并 `systemctl start nginx`（worker 回到 `httpd_t`，`httpd_tmp_exec=off`）。"
          "→ 阶段 II 三分支分支 ② 实证：SELinux 仅在 nginx 由 systemd unit 启动（httpd_t）+ 默认布尔时阻断 worker→PwnKit；面板/rc.local/手工启动即落入 unconfined_t → 完全 root。加固写入 `REMEDIATION_TX.md §3.3/§7`（必须 systemd 启动并核对 worker 标签 `system_u:system_r:httpd_t:s0`、保持 Enforcing 与 `httpd_tmp_exec=off`、升级 polkit/sudo）。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-VM310-04" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-VM310-04" not in hd:
    anchor_row = "| PH10-VM310-03 | 阴性（SELinux 阻断，本地实测） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-VM310-04 | 能力证明（本地，分支 ② 实证） | 阶段 II-G：真实 3.10 VM 内手工从 root shell 启动 nginx（非 systemd）→ master/worker 全为 `unconfined_u:unconfined_r:unconfined_t:s0`；"
           "uid 997 unconfined_t 的 worker 域 PwnKit → `uid=0(root) ... unconfined_t` 并读 `/etc/shadow`（完全 root）；恢复 systemd 启动后 worker 回到 `httpd_t`、`httpd_tmp_exec=off` | 本地 VM 实证，目标零请求；线上需核对 `ps -eo user,pid,label,args | grep nginx` 是否 `httpd_t`（面板/脚本启动常为 unconfined_t）；加固见 REMEDIATION_TX §3.3/§7 | `phase10_tx/REPORT.md §3.23`、`c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx SELinux worker 域 PwnKit 可达性（阶段 II-F） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx 非 systemd 启动 nginx 的 SELinux 域（阶段 II-G） | **已做（本地，完全 root 实证）**：手工从 root shell 启动 nginx → unconfined_t，worker 域 PwnKit 得完全 root 并读 /etc/shadow；systemd 启动则 httpd_t 被默认布尔阻断（PH10-VM310-04，REPORT §3.23） | 线上核对 worker 标签须为 `system_u:system_r:httpd_t:s0`（需批准）；不要用面板/rc.local 手工启动 nginx |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-VM310-04" in read(HANDOVER))

# ---------- REMEDIATION_TX.md ----------
rm = read(REMED)
ch = 0
old4 = "unconfined_t 启动时得完全 root（PH10-VM310-03，REPORT §3.22）。"
new4 = ("unconfined_t 启动时得完全 root（PH10-VM310-03，REPORT §3.22）；**已实证（PH10-VM310-04，REPORT §3.23）**：从 root shell 手工执行 `/usr/sbin/nginx -c /etc/nginx/nginx.conf`（面板/rc.local/init 脚本同形态）→ master/worker 全部 `unconfined_u:unconfined_r:unconfined_t:s0`，worker 域 PwnKit 得 `uid=0(root)` 并读 `/etc/shadow`（完全 root）——因此**禁止**用面板/rc.local/手工方式拉起 nginx，必须 `systemctl start nginx` 并核对 `ps -eo user,pid,label,args | grep nginx` 显示 `system_u:system_r:httpd_t:s0`。")
if old4 in rm:
    rm = rm.replace(old4, new4, 1); ch += 1
old7 = "但 SELinux 非强制或 nginx 以 unconfined_t 启动时仍闭合，开启 `httpd_tmp_exec` 时可得 httpd_t 域受限 root；"
new7 = "但 SELinux 非强制或 nginx 以 unconfined_t 启动时仍闭合（本地 VM 实证：手工从 root shell 启动 nginx → master/worker 均 unconfined_t，worker 域 PwnKit 得完全 root 并读 `/etc/shadow`，PH10-VM310-04，REPORT §3.23），开启 `httpd_tmp_exec` 时可得 httpd_t 域受限 root；"
if old7 in rm:
    rm = rm.replace(old7, new7, 1); ch += 1
if ch:
    write(REMED, rm)
print("REMEDIATION fields changed:", ch)

# ---------- memory ----------
m = read(MEMORY)
if "PH10-VM310-04" not in m:
    nfind = len(json.loads(read(FINDINGS))["findings"])
    entry = ("\n## 2026-12-18 12:01 CST 阶段 II-G：非 systemd 启动 nginx → unconfined_t → PwnKit 完全 root（PH10-VM310-04，目标零请求）\n"
             "- VM 内 `systemctl stop nginx` 后在 root SSH shell（`id -Z` unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023）手工 `/usr/sbin/nginx -c /etc/nginx/nginx.conf` → master root + 2 worker nginx(uid 997) 全部 `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`（无域转换），监听 *:80。\n"
             "- 同前 wrapper（setgid 995/setuid 997 → exec PoC）手工运行：`/tmp/pk_httpd/root_proof.txt` = `uid=0(root) gid=0(root) groups=0(root) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023` + `/etc/shadow` 首行可读（hash 已脱敏）→ 完全 root（对比 httpd_t 受限 root 读 shadow 被拒）。\n"
             "- 恢复：`restorecon /usr/sbin/nginx` + `systemctl start nginx` → active、workers 回 `httpd_t`、`httpd_tmp_exec=off`、SELinux Enforcing。\n"
             "- 结论：SELinux 只在 nginx 由 systemd unit 启动（httpd_t）+ 默认 `httpd_tmp_exec=off` 时阻断 worker→PwnKit；面板/rc.local/手工启动 → unconfined_t → PwnKit 完全 root（分支 ② 实证）。加固：必须 systemd 启动并核对 worker 标签 `system_u:system_r:httpd_t:s0`，保持 Enforcing 与布尔 off，仍升级 polkit/sudo。\n"
             "- 证据 `c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt`（%d B）、脚本 `c7lab/scripts/vm310/vm310_selinux_probe4.sh`；REPORT §3.23 + §4、findings PH10-VM310-04（共 %d 条）、README §21、HANDOVER §3.1.1/§8、REMEDIATION §3.3 第 4 条与 §7 更新；同步 GitHub。\n"
             ) % (b, nfind)
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-VM310-04" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY), ("REMEDIATION", REMED)]:
    hit = "PH10-VM310-04" in read(p)
    print("verify %-11s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)

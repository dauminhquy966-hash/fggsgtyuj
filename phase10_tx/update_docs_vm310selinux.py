#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-VM310-03 (SELinux Enforcing httpd_t worker -> PwnKit reachability in real CentOS 7.9 VM) to REPORT/README/HANDOVER/memory/findings and REMEDIATION_TX 3.3/7."""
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
EV1 = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_selinux_nginx.txt")
EV2 = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_selinux_nginx_e1c.txt")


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


b1 = os.path.getsize(EV1)
b2 = os.path.getsize(EV2)
print("selinux evidence bytes: probe1=%d e1c=%d" % (b1, b2))

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.22 阶段 II-F（PH10-VM310-03）：SELinux Enforcing 下 nginx worker（httpd_t）→ PwnKit 可达性实测（2026-12-18 03:53–03:56 UTC，目标零请求）

承接 §3.20/§3.21（真实 CentOS 7.9 / 3.10.0-1160 VM 上 2009 ISO 默认 PwnKit 实测 root、升级 polkit/sudo 后关闭）。本轮在 VM 内装上 nginx.org EL7 RPM（`yum install /root/nginx-1.20.1-1.el7.ngx.x86_64.rpm`，依赖由 vault 补齐），把 polkit 降回漏洞版 `0.112-26.el7`（`yum downgrade polkit`，pkexec 23576 B）复现 2009 ISO 默认，考察真实 `Enforcing` + systemd 启动形态下 nginx worker 域能否走通 PwnKit。脚本 `c7lab/scripts/vm310/{vm310_selinux_probe.sh,vm310_selinux_probe2.sh,vm310_selinux_probe3.sh}`，证据 `c7lab/evidence/vm310_centos7_selinux_nginx.txt`（%d B）与 `vm310_centos7_selinux_nginx_e1c.txt`（%d B）。

- **真实 RPM + systemd 形态（实测）**：`systemctl enable --now nginx` 后 master 为 `root system_u:system_r:httpd_t:s0`，2 个 worker 为 `nginx`（uid **997** / gid 995）`system_u:system_r:httpd_t:s0`（CentOS 7.9 targeted 策略下 nginx.org RPM 域为 **httpd_t**，非 nginx_t），监听 `*:80`；`/var/cache/nginx/*` 700 nginx:root `httpd_cache_t`，`/var/log/nginx/*` 640 nginx:adm `httpd_log_t`；`/usr/bin/pkexec` 标签 `bin_t`，`/usr/bin/sudo` `sudo_exec_t`，`/usr/lib/polkit-1/polkit-agent-helper-1` `policykit_auth_exec_t`；`type_transition httpd_t user_tmp_t : dir httpd_tmp_t`（worker 在 /tmp 新建目录自动得 `httpd_tmp_t`）。
- **策略查询（setools-console 3.3.8，`sesearch`）**：`allow httpd_t bin_t : file { ... execute execute_no_trans ... }` → worker 可执行 pkexec；`allow httpd_t httpd_tmp_t : file { ... execute execute_no_trans ... }` **受 boolean `httpd_tmp_exec` 控制且默认 `off`**（`sesearch -A -b httpd_tmp_exec` 两条 allow：httpd_t / httpd_sys_script_t → httpd_tmp_t）；httpd_t 对 worker 可写的 `httpd_cache_t`、`httpd_log_t`、`httpd_var_run_t` 均**无** execute 规则；httpd_t 具备 `capability setuid/setgid`。
- **对照（unconfined_t，polkit 已降回漏洞版）**：`runuser -u labuser -- sh -c 'cd /tmp/pk && ./cve-2021-4034'` 再次得到 `uid=0(root) ... context=unconfined_u:unconfined_r:unconfined_t:s0`（`CONTROL_PROOF`）→ 测试环境有效。
- **worker 域模拟（uid 997 + httpd_t，经 systemd 真实进入域）**：临时把 `/usr/sbin/nginx`（`httpd_exec_t`）换成 wrapper（`setgid(995); setuid(997); chdir("/tmp/pk_httpd"); execv("./cve-2021-4034")`），`systemctl start nginx` 使进程以 `system_u:system_r:httpd_t:s0` 运行（journal 记录 `nginx[1724]: execv: Permission denied`）：
  - 文件标签 `unconfined_u:object_r:httpd_tmp_t:s0` → AVC `denied { execute } ... scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:httpd_tmp_t:s0`（SELinux user 约束，因测试文件是 root unconfined_u 创建）；
  - 全量 `chcon -R system_u:object_r:httpd_tmp_t:s0 /tmp/pk_httpd` 后仍 AVC `denied { execute } ... scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:httpd_tmp_t:s0` → 根因是 boolean **`httpd_tmp_exec=off`**；无 root 证明文件。
  - `setsebool httpd_tmp_exec on`（仅运行时，未 `-P`）后同一路径成功：`/tmp/pk_httpd/root_proof.txt` = **`uid=0(root) gid=0(root) groups=0(root) context=system_u:system_r:httpd_t:s0`**；但随后 SELinux 仍拒绝读 `/etc/shadow`（AVC `denied { read } ... scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0`）→ 得到的是 **httpd_t 域内受限 root**（uid 0，不能直接读 shadow_t），非 unconfined root。测试后已恢复真实 nginx 二进制（`restorecon`）、`setsebool httpd_tmp_exec off`，nginx `active`、workers 仍 `httpd_t`。
- **判定（阶段 II 在真实 CentOS 7.9 上的三分支）**：
  1. **SELinux Enforcing + nginx 由 RPM systemd unit 启动（httpd_t）+ 默认 `httpd_tmp_exec=off`** → worker 无法执行/加载自己在 /tmp 创建的文件（`httpd_tmp_t`），PwnKit 的 gconv 模块加载（dlopen 需 file execute）被 SELinux 阻断（AVC `denied { execute }`）→ **默认安装形态下 worker→root 为阴性**（比容器审计更贴近真实）。
  2. **SELinux Permissive/Disabled，或 nginx 未经 systemd 启动（例如面板/init 脚本以 unconfined_t 启动）** → worker 域 unconfined_t → PwnKit → 完全 root（§3.20 实测，可读 `/etc/shadow`）。
  3. **Enforcing + 管理员误开 `httpd_tmp_exec=on`** → PwnKit 得 httpd_t 域 uid 0（受限 root；能否进一步逃逸出 httpd_t 未评估，不在本轮结论内）。
- **加固（写入 `REMEDIATION_TX.md §3.3` 第 4 条与 §7）**：保持 SELinux `Enforcing`（`/etc/selinux/config` `SELINUX=enforcing`）；**保持 `httpd_tmp_exec=off`（默认），不要开启**；nginx 必须由 systemd unit 启动（`ps -eo user,pid,label,args | grep nginx` 应见 `system_u:system_r:httpd_t:s0`，避免用面板/rc.local/shell 以 unconfined_t 启动）；同时仍按 §3.3 第 3 条升级 `polkit ≥ 0.112-26.el7_9.1`、`sudo ≥ 1.8.23-10.el7_9.1`（封死分支 2/3 的前提）。
- **线上主机 `38.55.99.8` 状态未知（目标零请求）**：只读核对命令 `getenforce; ps -eo user,pid,label,args | grep nginx; getsebool httpd_tmp_exec`（需操作者授权）。

""" % (b1, b2)
if "PH10-VM310-03" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/vm310/{vm310_selinux_probe.sh,vm310_selinux_probe2.sh,vm310_selinux_probe3.sh}`、"
              "`phase10_tx/c7lab/evidence/{vm310_centos7_selinux_nginx.txt,vm310_centos7_selinux_nginx_e1b.txt,vm310_centos7_selinux_nginx_e1c.txt}`：阶段 II-F "
              "SELinux Enforcing 下 nginx worker（httpd_t）→ PwnKit 可达性实测（2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-VM310-03" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-VM310-03" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-VM310-03",
        "title": "Stage II-F: SELinux Enforcing on real CentOS 7.9 blocks nginx worker (httpd_t, uid 997) -> PwnKit: with default boolean httpd_tmp_exec=off, httpd_t cannot execute worker-created /tmp files (httpd_tmp_t) -> AVC denied execute, no root; with setsebool httpd_tmp_exec on, PwnKit yields uid=0 in httpd_t (confined root, /etc/shadow still denied); unconfined_t control (labuser) gives full root; nginx.org RPM under systemd runs in httpd_t (not nginx_t)",
        "ts_utc": "2026-12-18T03:56Z",
        "target_requests": 0,
        "writes": "local VM only (installed nginx-1.20.1-1.el7.ngx from vault deps, downgraded polkit to 0.112-26.el7 for the test, temporary /usr/sbin/nginx wrapper during emulation, restored afterwards; setsebool httpd_tmp_exec toggled runtime-only and restored off)",
        "lab": "same QEMU/KVM CentOS 7.9.2009 VM as PH10-VM310-01/02 (kernel 3.10.0-1160.el7.x86_64, selinux-policy-3.13.1-268.el7, SELinux Enforcing)",
        "nginx_rpm": {"package": "nginx-1.20.1-1.el7.ngx.x86_64", "master": "root system_u:system_r:httpd_t:s0", "worker": "nginx uid=997 gid=995 system_u:system_r:httpd_t:s0", "listen": "*:80", "cache_dirs": "700 nginx:root httpd_cache_t", "log_files": "640 nginx:adm httpd_log_t"},
        "labels": {"/usr/bin/pkexec": "bin_t", "/usr/bin/sudo": "sudo_exec_t", "/usr/lib/polkit-1/polkit-agent-helper-1": "policykit_auth_exec_t", "worker_tmp_files": "system_u:object_r:httpd_tmp_t:s0 (type_transition httpd_t user_tmp_t:dir httpd_tmp_t)"},
        "selinux_rules": {"httpd_t_exec_bin_t": "allow (pkexec executable)", "httpd_t_exec_httpd_tmp_t": "allow conditional on boolean httpd_tmp_exec (default off)", "httpd_t_exec_httpd_cache_t": "none", "httpd_t_exec_httpd_log_t": "none", "httpd_t_exec_httpd_var_run_t": "none", "httpd_t_caps": "setuid setgid among capability rules"},
        "control_unconfined": {"user": "labuser uid 1000", "polkit": "0.112-26.el7 (downgraded)", "result": "uid=0(root) unconfined_u:unconfined_r:unconfined_t:s0 (full root, shadow readable)"},
        "emulation_httpd_t": {"method": "temporarily replace /usr/sbin/nginx (httpd_exec_t) with wrapper: setgid(995), setuid(997), chdir /tmp/pk_httpd, execv cve-2021-4034; start via systemd", "default_boolean_off": {"result": "AVC denied { execute } scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:httpd_tmp_t:s0; execv Permission denied; no proof file", "first_attempt_note": "with unconfined_u:object_r:httpd_tmp_t files also denied execute (SELinux user mismatch)"}, "boolean_on": {"setsebool": "httpd_tmp_exec on (runtime only)", "result": "root_proof.txt = uid=0(root) gid=0(root) groups=0(root) context=system_u:system_r:httpd_t:s0; AVC denied { read } shadow_t when reading /etc/shadow -> confined root"}},
        "conclusion": "three branches on real CentOS 7.9: (1) Enforcing + systemd httpd_t + default httpd_tmp_exec=off -> SELinux blocks worker->PwnKit (negative); (2) SELinux permissive/disabled or nginx started unconfined (panel/init script) -> PwnKit full root (PH10-VM310-01); (3) Enforcing + httpd_tmp_exec=on -> PwnKit gives confined uid 0 in httpd_t. Hardening: keep SELinux Enforcing, keep httpd_tmp_exec off, launch nginx via systemd unit (httpd_t), still upgrade polkit/sudo",
        "evidence": ["phase10_tx/c7lab/evidence/vm310_centos7_selinux_nginx.txt", "phase10_tx/c7lab/evidence/vm310_centos7_selinux_nginx_e1b.txt", "phase10_tx/c7lab/evidence/vm310_centos7_selinux_nginx_e1c.txt"],
        "scripts": ["phase10_tx/c7lab/scripts/vm310/vm310_selinux_probe.sh", "phase10_tx/c7lab/scripts/vm310/vm310_selinux_probe2.sh", "phase10_tx/c7lab/scripts/vm310/vm310_selinux_probe3.sh"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-VM310-03" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-VM310-03（阶段 II-F：SELinux Enforcing 下 nginx worker → PwnKit 可达性，2026-12-18 03:56 UTC，目标零请求）**：真实 3.10 VM 内装 nginx.org RPM 并以 systemd 启动（master root / worker nginx uid 997，域均为 `system_u:system_r:httpd_t:s0`，非 nginx_t），polkit 降回漏洞版 0.112-26.el7；"
          "策略：httpd_t 可执行 bin_t（pkexec），但对 `httpd_tmp_t` 的 execute 受 boolean `httpd_tmp_exec` 控制且默认 **off**，对 `httpd_cache_t`/`httpd_log_t`/`httpd_var_run_t` 无 execute；以 uid 997+httpd_t 经 systemd 模拟 worker 运行 PwnKit PoC：默认布尔下 AVC `denied { execute } httpd_t→httpd_tmp_t`、无 root；`setsebool httpd_tmp_exec on`（仅运行时）后得 `uid=0(root) context=system_u:system_r:httpd_t:s0` 但读 `/etc/shadow` 仍被拒（受限 root）；unconfined_t 对照（labuser）得完全 root。"
          "→ 三分支：Enforcing+systemd(httpd_t)+默认布尔 = worker→PwnKit 被 SELinux 阻断（阴性）；SELinux 非强制或 nginx 以 unconfined 启动（面板/脚本）= 完全 root；Enforcing+`httpd_tmp_exec=on` = 受限 root。加固写入 `REMEDIATION_TX.md §3.3/§7`（保持 Enforcing、保持 `httpd_tmp_exec=off`、nginx 走 systemd unit、仍升级 polkit/sudo）。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-VM310-03" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-VM310-03" not in hd:
    anchor_row = "| PH10-VM310-02 | 阴性（修复验证，本地） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-VM310-03 | 阴性（SELinux 阻断，本地实测） | 阶段 II-F：真实 3.10 VM 装 nginx.org RPM + systemd 启动（master root / worker nginx uid 997，域 `httpd_t`，非 nginx_t），polkit 降回 0.112-26.el7；"
           "默认 `httpd_tmp_exec=off` 下 httpd_t 不能执行 /tmp 中自建文件（`httpd_tmp_t`）→ AVC `denied { execute }`，worker→PwnKit 被 SELinux 阻断；`setsebool httpd_tmp_exec on` 后得 `uid=0(root) context=httpd_t`（受限 root，读 `/etc/shadow` 仍拒）；unconfined_t 对照得完全 root | 本地 VM 实测，目标零请求；线上补丁/SELinux 状态未知；加固：保持 Enforcing、保持 `httpd_tmp_exec=off`、nginx 走 systemd unit、仍升级 polkit/sudo（REMEDIATION_TX §3.3/§7） | `phase10_tx/REPORT.md §3.22`、`c7lab/evidence/vm310_centos7_selinux_nginx*.txt` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx 修复验证（阶段 II-E） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx SELinux worker 域 PwnKit 可达性（阶段 II-F） | **已做（本地，默认配置阴性）**：Enforcing + systemd（httpd_t）+ `httpd_tmp_exec=off` → AVC 阻断 worker→PwnKit；`httpd_tmp_exec=on` → 受限 root（httpd_t uid 0）；unconfined 启动/非强制 → 完全 root（PH10-VM310-03，REPORT §3.22） | 线上只读核对 `getenforce; ps -eo label,args | grep nginx; getsebool httpd_tmp_exec`（需批准）；保持 Enforcing/布尔 off/systemd 启动 |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-VM310-03" in read(HANDOVER))

# ---------- REMEDIATION_TX.md ----------
rm = read(REMED)
ch = 0
old3 = "（本地 3.10 VM 实测 uid 1000 → `uid=0(root)` 并读 `/etc/shadow`，SELinux Enforcing 下成功）"
new3 = "（本地 3.10 VM 实测 uid 1000 → `uid=0(root)` 并读 `/etc/shadow`；该实测进程域为 unconfined_t——SELinux Enforcing 下经 systemd 启动的 nginx worker 域 httpd_t 默认被 `httpd_tmp_exec=off` 阻断，见 PH10-VM310-03）"
if old3 in rm:
    rm = rm.replace(old3, new3, 1); ch += 1
old4 = "`/tmp`、`/var/tmp` 保持 sticky 位。"
new4 = ("`/tmp`、`/var/tmp` 保持 sticky 位；**SELinux 保持 `Enforcing` 且 `getsebool httpd_tmp_exec` 保持 `off`（默认）**，nginx 必须由 systemd unit 启动使 worker 落入 `httpd_t` 域（`ps -eo user,pid,label,args | grep nginx` 应见 `system_u:system_r:httpd_t:s0`，不要用面板/rc.local/shell 以 `unconfined_t` 启动；不得开启 `httpd_tmp_exec`）——真实 3.10 VM 实测：Enforcing + httpd_t + 默认布尔下 worker 无法执行 /tmp 自建文件（`httpd_tmp_t`），PwnKit 被 SELinux 阻断（AVC `denied { execute }`）；`httpd_tmp_exec=on` 时可得 httpd_t 域受限 root（读 `/etc/shadow` 仍拒），unconfined_t 启动时得完全 root（PH10-VM310-03，REPORT §3.22）。")
if old4 in rm:
    rm = rm.replace(old4, new4, 1); ch += 1
old7 = "前提是主机未升级 polkit（≥0.112-26.el7_9.1 修复）/sudo（≥1.8.23-10.el7_9.1）；"
new7 = "前提是主机未升级 polkit（≥0.112-26.el7_9.1 修复）/sudo（≥1.8.23-10.el7_9.1）且 worker 不在受限域；**SELinux Enforcing + nginx 由 systemd unit 启动（域 httpd_t）+ 默认 `httpd_tmp_exec=off` 时该路径被 SELinux 阻断（AVC `denied { execute }` httpd_t→httpd_tmp_t，PH10-VM310-03）**，但 SELinux 非强制或 nginx 以 unconfined_t 启动时仍闭合，开启 `httpd_tmp_exec` 时可得 httpd_t 域受限 root；"
if old7 in rm:
    rm = rm.replace(old7, new7, 1); ch += 1
if ch:
    write(REMED, rm)
print("REMEDIATION fields changed:", ch)

# ---------- memory ----------
m = read(MEMORY)
if "PH10-VM310-03" not in m:
    nfind = len(json.loads(read(FINDINGS))["findings"])
    entry = ("\n## 2026-12-18 11:57 CST 阶段 II-F：SELinux Enforcing 下 nginx worker→PwnKit 可达性（PH10-VM310-03，目标零请求）\n"
             "- VM 内 `yum install /root/nginx-1.20.1-1.el7.ngx.x86_64.rpm`（依赖 vault 补齐），`yum downgrade polkit` 回 `0.112-26.el7`（pkexec 23576 B）；`systemctl enable --now nginx`：master `root httpd_t`、worker `nginx`(uid 997/gid 995) `system_u:system_r:httpd_t:s0`（域 httpd_t 非 nginx_t），监听 *:80；cache 700 nginx:root httpd_cache_t、logs 640 nginx:adm httpd_log_t；pkexec 标签 bin_t、sudo sudo_exec_t、polkit-agent-helper-1 policykit_auth_exec_t。\n"
             "- setools-console 3.3.8：httpd_t 可 execute bin_t；httpd_t→httpd_tmp_t 的 execute 由 boolean `httpd_tmp_exec` 控制（默认 off）；httpd_cache_t/httpd_log_t/httpd_var_run_t 无 execute 规则；type_transition httpd_t user_tmp_t:dir → httpd_tmp_t；httpd_t 有 setuid/setgid cap。\n"
             "- unconfined 对照（labuser + 漏洞版 polkit）：再次 `uid=0(root) unconfined_t`（CONTROL_PROOF）。\n"
             "- worker 域模拟：临时把 /usr/sbin/nginx（httpd_exec_t）换成 wrapper（setgid 995/setuid 997 → exec /tmp/pk_httpd/cve-2021-4034），systemd 启动 → 真 `httpd_t` 域；文件先 unconfined_u:httpd_tmp_t 被 AVC execute 拒（user 约束），改 `system_u:object_r:httpd_tmp_t:s0` 仍 AVC `denied { execute } httpd_t→httpd_tmp_t`（journal `execv: Permission denied`）→ 根因 boolean `httpd_tmp_exec=off`；`setsebool httpd_tmp_exec on`（仅运行时）后成功：`root_proof.txt` = `uid=0(root) ... context=system_u:system_r:httpd_t:s0`，读 /etc/shadow 仍被 AVC 拒（shadow_t）→ httpd_t 域受限 root。已恢复真 nginx（restorecon）+ `setsebool httpd_tmp_exec off`，nginx active。\n"
             "- 三分支结论：① Enforcing+systemd(httpd_t)+默认布尔 → worker→PwnKit 被 SELinux 阻断（默认形态阴性）；② SELinux 非强制或 nginx 以 unconfined_t 启动（面板/init 脚本）→ 完全 root；③ Enforcing+`httpd_tmp_exec=on` → 受限 root。\n"
             "- 证据 `c7lab/evidence/vm310_centos7_selinux_nginx.txt`（%d B）、`vm310_centos7_selinux_nginx_e1b.txt`、`vm310_centos7_selinux_nginx_e1c.txt`（%d B）；脚本 `c7lab/scripts/vm310/vm310_selinux_probe{,2,3}.sh`；REPORT §3.22 + §4、findings PH10-VM310-03（共 %d 条）、README §21、HANDOVER §3.1.1/§8、REMEDIATION §3.3 第 3/4 条与 §7 更新；同步 GitHub。\n"
             ) % (b1, b2, nfind)
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-VM310-03" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY), ("REMEDIATION", REMED)]:
    hit = "PH10-VM310-03" in read(p)
    print("verify %-11s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)

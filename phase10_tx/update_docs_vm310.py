#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-VM310-01 (real CentOS 7.9 kernel-3.10 KVM VM default surface + PwnKit root proof) to REPORT/README/HANDOVER/memory/findings, and update REMEDIATION_TX 3.3/7."""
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
EV_DEF = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_defaults.txt")
EV_PRIV = os.path.join(ROOT, "c7lab", "evidence", "vm310_centos7_privesc.txt")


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


ev_def_bytes = os.path.getsize(EV_DEF)
ev_priv_bytes = os.path.getsize(EV_PRIV)
print("vm310 evidence bytes: defaults=%d privesc=%d" % (ev_def_bytes, ev_priv_bytes))

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.20 阶段 II-D（PH10-VM310-01）：真实 CentOS 7.9 / 内核 3.10.0-1160 KVM 虚拟机默认安全面实测 + PwnKit 本地 root 实证（2026-12-18 03:37–03:42 UTC，目标零请求）

承接 §3.17（阶段 II-B，容器 `c7nginx` 共享宿主 6.8 内核）与 §3.19（阶段 II-C，RPM 靶容器 `c7rpm`），本轮在 VPS `104.248.156.75` 上用 QEMU/KVM 装出**真实 CentOS 7.9.2009（Minimal，`@core`，295 包，内核 `3.10.0-1160.el7.x86_64`，SELinux Enforcing，firewalld 开启）**虚拟机，核验默认 sysctl / 服务面 / SUID 权限，并在真实 3.10 内核上复核 worker→root（阶段 II）结论，闭合“容器共享宿主 6.8 内核”偏差。

- **构建流程（全部脚本落盘 `c7lab/scripts/vm310/`）**：`CentOS-7-x86_64-Minimal-2009.iso`（vault.centos.org，sha256 `07b94e6b1a0b0260b94c83d6bb76b26bf7a310dc78d7a9c7432809fb9bc6194a` 与官方 `sha256sum.txt` 一致）；`vm310_install.sh` 用 `-kernel/-initrd`（ISO 内 `isolinux/vmlinuz`+`initrd.img`）+ `inst.ks=http://10.0.2.2:8000/ks.cfg`（`ks.cfg`：@core、xfs `/boot` 512M + `/` 9.5G、`selinux --enforcing`、`firewall --enabled`、`poweroff`）非交互安装；安装后 `vm310_boot.sh` 经 `qemu-nbd` + `kpartx` 挂载 qcow2（p1=`/boot`、p2=`/`），提取 `vmlinuz-3.10.0-1160.el7.x86_64` + `initramfs-3.10.0-1160.el7.x86_64.img`，追加 lab 公钥后以 `-kernel` 从磁盘引导（`root=/dev/vda2 ro console=ttyS0,115200 selinux=1 enforcing=1`，`hostfwd tcp:127.0.0.1:2222-:22`）。坑：`-kernel` 引导下 anaconda `reboot` 会重新执行 fw_cfg 内核再次进入安装器（`reboot --eject` 循环重装两次），改 `poweroff` 收尾；`/boot` 为独立分区需单独挂载。
- **身份与内核**：`Linux lab310 3.10.0-1160.el7.x86_64 #1 SMP Mon Oct 19 16:18:59 UTC 2020`；`glibc-2.17-317.el7`（安装 gcc 时随 `glibc-devel` 依赖更新为 `2.17-326.el7_9.3`，`polkit`/`sudo` 保持 2009 ISO 原版）；`openssl-1.0.2k-19.el7`、`systemd-219-78.el7`、`openssh-7.4p1-21.el7`、`kernel-3.10.0-1160.el7`。
- **真实 3.10 默认 sysctl（实测，`c7lab/evidence/vm310_centos7_defaults.txt`）**：

| sysctl | 真实 CentOS 7.9 3.10 默认 | 说明 |
|---|---|---|
| `kernel.kptr_restrict` | **1** | 由 `/usr/lib/sysctl.d/50-default.conf` 设置（非内核默认）；非 root `/proc/kallsyms` 地址全 0 |
| `kernel.dmesg_restrict` | **0** | 非 root `dmesg` 可读 |
| `kernel.perf_event_paranoid` | **2** | labuser `perf_event_open(sw cpu-clock, self)` → `EACCES` |
| `kernel.yama.ptrace_scope` | **0** | `/usr/lib/sysctl.d/10-default-yama-scope.conf`；`CONFIG_SECURITY_YAMA=y` 但 scope=0 |
| `user.max_user_namespaces` | **0** | `CONFIG_USER_NS=y` 但 RHEL7 默认禁用；`unshare -U`/`-Ur` → `EINVAL`，`unshare -m`/`-n` → `EPERM` |
| `kernel.unprivileged_bpf_disabled` | **不存在** | 3.10 无该 knob；`CONFIG_BPF_SYSCALL=y`，但非 root `bpf(BPF_MAP_CREATE)`/`bpf(BPF_PROG_LOAD)` 均 `EPERM` |
| `kernel.unprivileged_userns_clone` | **不存在** | 非 Debian 补丁 |
| `fs.protected_hardlinks` / `fs.protected_symlinks` | **1 / 1** | 50-default.conf；`protected_fifos`/`protected_regular` 不存在 |
| `fs.suid_dumpable` | 0 | |
| `kernel.randomize_va_space` | 2 | |
| `kernel.sysrq` / `panic_on_oops` / `vm.mmap_min_addr` / `pid_max` | 16 / 1 / 4096 / 32768 | 50-default.conf 置 `sysrq=16` |
| `net.ipv4.ip_forward` / `all.rp_filter` / `all.accept_redirects` | 0 / 1 / 1 | 50-default.conf 置 rp_filter=1、accept_source_route=0 |

- **内核配置（`/boot/config-3.10.0-1160.el7.x86_64`）**：`CONFIG_USER_NS=y`、`SECURITY_YAMA=y`、`BPF_SYSCALL=y`、`PERF_EVENTS=y`、`HARDENED_USERCOPY=y`、`SLUB=y`、`CC_STACKPROTECTOR_STRONG=y`、`RANDOMIZE_BASE=y`、`X86_SMAP=y`、`PAGE_TABLE_ISOLATION=y`、`RETPOLINE=y`、`MODULE_SIG=y`（`MODULE_SIG_FORCE` 未设）、`SECCOMP_FILTER=y`、`STRICT_DEVMEM=y`、`PROC_KCORE=y`、`KALLSYMS_ALL=y`、`KEXEC=y`、`SECURITY_SELINUX=y`、`DEFAULT_SECURITY="selinux"`；无 `SLAB_FREELIST_RANDOM`。
- **默认服务面（`systemctl`/`ss`）**：运行中 `auditd`、`chronyd`、`crond`、`dbus`、`firewalld`、`irqbalance`、`NetworkManager`、`polkit`、`postfix`、`rsyslog`、`sshd`、`tuned`、`systemd-journald/logind/udevd`；enabled 另含 `kdump`、`microcode` 等。监听：`tcp *:22`（sshd）、`tcp 127.0.0.1:25` + `[::1]:25`（postfix）、`udp 127.0.0.1:323`/`[::1]:323`（chronyd）、`udp *:68`（dhclient）。SELinux `Enforcing`（targeted）；firewalld `public` zone 仅 `dhcpv6-client ssh`。
- **账户与本地权限面**：`/etc/shadow`、`/etc/gshadow` 均 `0000`，`/etc/sudoers` `0440`，`/etc/ld.so.preload` 不存在；`/proc/kcore`、`/dev/mem`、`/dev/port` 仅 root；非 root 写 `/proc/sysrq-trigger`、`/etc/ld.so.preload`、`/proc/sys/kernel/kptr_restrict` 均拒绝；全盘（xdev，排除 /tmp 等）**无 world-writable 文件/目录**。`/etc/subuid`、`/etc/subgid` 由 `useradd` 自动写入 `labuser:100000:65536`（root 未列入，`newuidmap` 路径仍被 `newuidmap 1 0 0 1` 拒绝）。**SUID/SGID 共 27 项**：`pkexec` 4755 root、`sudo` 4111 root、`polkit-agent-helper-1` 4755 root、`crontab` 4755、`usernetctl` 4755、`mount/umount` 4755、`chfn/chsh` 4711、`chage/gpasswd/newgrp/passwd/su` 4755、`pam_timestamp_check`/`unix_chkpwd` 4755、`wall` 2555、`write` 2755 root:tty、`postdrop/postqueue` 2755 root:postdrop、`dbus-daemon-launch-helper` 4750 root:dbus、`utempter` 2711、`ssh-keysign` 2111 root:ssh_keys、`ssh-agent` 2111 root:nobody、`netreport` 2755。
- **关键反转——真实默认安装含本地 root 提权（PwnKit，CVE-2021-4034）**：2009 ISO 自带 `polkit-0.112-26.el7`（PwnKit 修复版为 `0.112-26.el7_9.1`）与 setuid `/usr/bin/pkexec`（`-rwsr-xr-x root:root`，23576 B，2020-04-01）。在 VM 内以 `labuser`（uid 1000）编译并运行公开 PoC（`c7lab/scripts/vm310/privesc/{exploit_main.c,pwnkit_proof.c}`，`vm310_privesc.sh`），SELinux `Enforcing` 下 `exploit_rc=0`，`/tmp/pwnkit_root.txt` 得到 `uid=0(root) gid=0(root) ... context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023` 并成功读取 `/etc/shadow` 首行（证据 `c7lab/evidence/vm310_centos7_privesc.txt`）。另 `sudo-1.8.23-10.el7`（CVE-2021-3156 修复版 `1.8.23-10.el7_9.1`）同为 2009 ISO 原版（仅版本判定，未实弹）。
- **与阶段 II-B 容器审计（§3.17）的偏差对照**：

| 项 | 容器 `c7nginx`（宿主 Ubuntu 6.8 内核） | 真实 CentOS 7.9 3.10 VM |
|---|---|---|
| 用户命名空间 | `unprivileged_userns_clone=1`、`max_user_namespaces=15510`（开放） | `max_user_namespaces=0`，`unshare -U` EINVAL（**默认关闭**） |
| `kernel.dmesg_restrict` | 1（宿主） | **0**（默认可读） |
| `kernel.perf_event_paranoid` | 4（宿主） | 2（实测 `perf_event_open` EACCES） |
| `kernel.yama.ptrace_scope` | 1（宿主） | **0** |
| `kernel.kptr_restrict` | 1（宿主） | 1（由 50-default.conf 设置） |
| `fs.protected_hardlinks/symlinks` | 1/1（宿主） | 1/1（默认已设） |
| 非特权 bpf | `unprivileged_bpf_disabled=2`（宿主） | 无 knob；`bpf()` 实测 EPERM |
| polkit / sudo / pkexec | 镜像内**不存在**（阶段 II-B 阴性） | `polkit-0.112-26.el7` + `sudo-1.8.23-10.el7` + setuid `pkexec` → **PwnKit 实测 root** |
| 默认服务面 | 无 init/服务 | sshd:22、postfix 127.0.0.1:25、polkitd、firewalld、auditd、tuned、kdump、chronyd、irqbalance |

- **判定（阶段 II 在真实 3.10 默认安装上闭合）**：① 未升级的 CentOS 7.9 2009 ISO 默认安装：任意本地 uid（含 nginx worker）→ setuid `pkexec` PwnKit → `uid=0(root)`（本地 VM 实证）；`sudo-1.8.23-10.el7` 亦在 CVE-2021-3156 影响版本内。② 若主机已 `yum update` 到 2021 之后（`polkit ≥ 0.112-26.el7_9.1` 且 `sudo ≥ 1.8.23-10.el7_9.1`，或移除 pkexec setuid），该路径关闭，默认面回归：userns=0、bpf EPERM、kptr_restrict=1、protected_*=1，仅剩 `dmesg_restrict=0`、`yama ptrace_scope=0`、`perf_event_paranoid=2` 等硬化缺口（无已证本地 LPE）。③ 线上主机 `38.55.99.8` 的 `rpm -q polkit sudo` 版本未知（目标零请求），需操作者授权后只读核对或直接按 `REMEDIATION_TX.md §3.3` 升级/去 setuid。
- **加固更新（已写入 `REMEDIATION_TX.md §3.3` 第 3/4 条与 §7）**：`polkit ≥ 0.112-26.el7_9.1`、`sudo ≥ 1.8.23-10.el7_9.1`（或 `chmod 0755 /usr/bin/pkexec` / 卸载 polkit）；显式设 `kernel.dmesg_restrict=1`、`kernel.yama.ptrace_scope=1`、`kernel.perf_event_paranoid=3`（保留 `kptr_restrict=1`、`fs.protected_*`、`user.max_user_namespaces=0` 默认）；保持 SELinux Enforcing 与 firewalld 默认 zone（仅 ssh/dhcpv6-client）。

"""
if "PH10-VM310-01" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/vm310/{ks.cfg,vm310_install.sh,vm310_boot.sh,vm310_probe.sh,vm310_privesc.sh,privesc/{exploit_main.c,pwnkit_proof.c,bpf_probe.c}}`、"
              "`phase10_tx/c7lab/evidence/{vm310_centos7_defaults.txt,vm310_centos7_privesc.txt,vm310_install_serial.log,vm310_boot_serial.log}`：阶段 II-D "
              "真实 CentOS 7.9 / 3.10.0-1160 KVM 虚拟机默认安全面实测与 PwnKit 本地 root 实证（2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-VM310-01" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-VM310-01" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-VM310-01",
        "title": "Stage II-D: real CentOS 7.9.2009 (2009 ISO) kernel-3.10.0-1160 KVM VM default security surface measured; default install ships polkit-0.112-26.el7 setuid pkexec -> CVE-2021-4034 PwnKit yields uid=0(root) from uid 1000 under SELinux Enforcing; sudo-1.8.23-10.el7 also pre-CVE-2021-3156; userns disabled by default (user.max_user_namespaces=0), unprivileged bpf EPERM, kptr_restrict=1, protected_hardlinks/symlinks=1, dmesg_restrict=0, yama ptrace_scope=0, perf_event_paranoid=2",
        "ts_utc": "2026-12-18T03:42Z",
        "target_requests": 0,
        "writes": "none on target; local QEMU/KVM VM on VPS 104.248.156.75 (qcow2 /root/phase10_tx/vm310/centos7_310.qcow2)",
        "lab": "QEMU 8.2.2 + KVM, CentOS-7-x86_64-Minimal-2009.iso (sha256 07b94e6b1a0b0260b94c83d6bb76b26bf7a310dc78d7a9c7432809fb9bc6194a), @core 295 pkgs, kernel 3.10.0-1160.el7.x86_64, glibc 2.17-317 -> 2.17-326.el7_9.3 (after gcc install), SELinux enforcing, firewalld public zone (dhcpv6-client, ssh)",
        "default_sysctl": {"kernel.kptr_restrict": 1, "kernel.dmesg_restrict": 0, "kernel.perf_event_paranoid": 2, "kernel.yama.ptrace_scope": 0, "kernel.unprivileged_bpf_disabled": "absent", "kernel.unprivileged_userns_clone": "absent", "user.max_user_namespaces": 0, "fs.protected_hardlinks": 1, "fs.protected_symlinks": 1, "fs.protected_fifos": "absent", "fs.protected_regular": "absent", "fs.suid_dumpable": 0, "kernel.randomize_va_space": 2, "kernel.sysrq": 16, "kernel.panic_on_oops": 1, "vm.mmap_min_addr": 4096, "kernel.pid_max": 32768, "net.ipv4.ip_forward": 0, "net.ipv4.conf.all.rp_filter": 1, "net.ipv4.conf.all.accept_redirects": 1},
        "sysctl_source": "/usr/lib/sysctl.d/50-default.conf (kptr_restrict=1, sysrq=16, rp_filter=1, accept_source_route=0, protected_hardlinks/symlinks=1), /usr/lib/sysctl.d/10-default-yama-scope.conf (ptrace_scope=0), /usr/lib/sysctl.d/00-system.conf (bridge-nf-call-*)",
        "kernel_config": {"CONFIG_USER_NS": "y", "CONFIG_SECURITY_YAMA": "y", "CONFIG_BPF_SYSCALL": "y", "CONFIG_PERF_EVENTS": "y", "CONFIG_HARDENED_USERCOPY": "y", "CONFIG_SLUB": "y", "CONFIG_CC_STACKPROTECTOR_STRONG": "y", "CONFIG_RANDOMIZE_BASE": "y", "CONFIG_X86_SMAP": "y", "CONFIG_PAGE_TABLE_ISOLATION": "y", "CONFIG_RETPOLINE": "y", "CONFIG_MODULE_SIG": "y", "CONFIG_MODULE_SIG_FORCE": "not set", "CONFIG_SECCOMP_FILTER": "y", "CONFIG_STRICT_DEVMEM": "y", "CONFIG_PROC_KCORE": "y", "CONFIG_KALLSYMS_ALL": "y", "CONFIG_SECURITY_SELINUX": "y", "CONFIG_DEFAULT_SECURITY": "selinux", "CONFIG_SLAB_FREELIST_RANDOM": "absent"},
        "services_running": ["auditd", "chronyd", "crond", "dbus", "firewalld", "irqbalance", "NetworkManager", "polkit", "postfix", "rsyslog", "sshd", "tuned", "systemd-journald", "systemd-logind", "systemd-udevd"],
        "listening": ["tcp *:22 sshd", "tcp 127.0.0.1:25 postfix", "tcp [::1]:25 postfix", "udp 127.0.0.1:323 chronyd", "udp [::1]:323 chronyd", "udp *:68 dhclient"],
        "suid_sgid_count": 27,
        "suid_key": ["/usr/bin/pkexec 4755 root:root", "/usr/bin/sudo 4111 root:root", "/usr/lib/polkit-1/polkit-agent-helper-1 4755 root:root", "/usr/bin/crontab 4755 root:root", "/usr/bin/usernetctl 4755 root:root", "/usr/bin/mount 4755", "/usr/bin/umount 4755", "/usr/bin/wall 2555 root:tty", "/usr/bin/write 2755 root:tty", "/usr/sbin/postdrop 2755 root:postdrop", "/usr/sbin/postqueue 2755 root:postdrop", "/usr/libexec/openssh/ssh-keysign 2111 root:ssh_keys", "/usr/bin/ssh-agent 2111 root:nobody", "/usr/sbin/netreport 2755 root:root", "/usr/libexec/utempter/utempter 2711 root:utmp", "/usr/libexec/dbus-1/dbus-daemon-launch-helper 4750 root:dbus", "/usr/sbin/pam_timestamp_check 4755", "/usr/sbin/unix_chkpwd 4755", "/usr/bin/chfn 4711", "/usr/bin/chsh 4711", "/usr/bin/chage 4755", "/usr/bin/gpasswd 4755", "/usr/bin/newgrp 4755", "/usr/bin/passwd 4755", "/usr/bin/su 4755"],
        "world_writable": "none (xdev, excluding /tmp /var/tmp /dev /proc /sys /run)",
        "subuid_subgid": "auto-created by useradd: labuser:100000:65536 (root not listed)",
        "nonroot_probes": {"kallsyms": "addresses all 0 (kptr_restrict=1)", "dmesg": "readable", "proc_kcore": "root-only, unreadable", "dev_mem": "root-only, unreadable", "sysrq_trigger": "permission denied", "etc_shadow": "permission denied", "ld_so_preload_write": "permission denied", "unshare_U": "EINVAL", "unshare_m": "EPERM", "unshare_n": "EPERM", "bpf_map_create": "EPERM", "bpf_prog_load": "EPERM", "perf_event_open_self_sw": "EACCES"},
        "pwnkit": {"pkg": "polkit-0.112-26.el7 (fixed version 0.112-26.el7_9.1)", "pkexec": "-rwsr-xr-x root:root 23576 bytes 2020-04-01", "poc": "berdav/CVE-2021-4034 exploit_main.c + lab pwnkit_proof.c", "run_as": "uid=1000(labuser)", "result": "exploit_rc=0; /tmp/pwnkit_root.txt -> uid=0(root) gid=0(root) groups=0(root),1000(labuser) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023; /etc/shadow first line readable (hash redacted in evidence)", "selinux": "Enforcing"},
        "sudo": {"pkg": "sudo-1.8.23-10.el7 (CVE-2021-3156 fixed version 1.8.23-10.el7_9.1)", "executed": False},
        "delta_vs_stage2b_container": {"userns": "container on host 6.8: unprivileged_userns_clone=1, max_user_namespaces=15510; real CentOS 7 3.10: max_user_namespaces=0 (disabled, unshare -U EINVAL)", "dmesg_restrict": "1 (host) vs 0 (real default)", "perf_event_paranoid": "4 (host) vs 2 (real default)", "yama_ptrace_scope": "1 (host) vs 0 (real default)", "bpf": "unprivileged_bpf_disabled=2 (host) vs knob absent + bpf() EPERM (real)", "polkit_sudo": "absent in docker centos:7 image (stage II-B negative) vs present on real install (polkit-0.112-26.el7 + sudo-1.8.23-10.el7) -> PwnKit root"},
        "conclusion": "stage II (worker->root) closes on an un-updated CentOS 7.9.2009 default install: any local uid (incl. nginx worker) -> setuid pkexec PwnKit -> uid=0(root), proven in real kernel-3.10 VM under SELinux Enforcing; on hosts updated to polkit >= 0.112-26.el7_9.1 and sudo >= 1.8.23-10.el7_9.1 the path is closed and defaults are userns=0, bpf EPERM, kptr_restrict=1, protected_*=1 with gaps dmesg_restrict=0, yama ptrace_scope=0, perf_event_paranoid=2; live host patch level unknown (zero target requests)",
        "evidence": ["phase10_tx/c7lab/evidence/vm310_centos7_defaults.txt", "phase10_tx/c7lab/evidence/vm310_centos7_privesc.txt", "phase10_tx/c7lab/evidence/vm310_install_serial.log", "phase10_tx/c7lab/evidence/vm310_boot_serial.log"],
        "scripts": ["phase10_tx/c7lab/scripts/vm310/ks.cfg", "phase10_tx/c7lab/scripts/vm310/vm310_install.sh", "phase10_tx/c7lab/scripts/vm310/vm310_boot.sh", "phase10_tx/c7lab/scripts/vm310/vm310_probe.sh", "phase10_tx/c7lab/scripts/vm310/vm310_privesc.sh", "phase10_tx/c7lab/scripts/vm310/privesc/exploit_main.c", "phase10_tx/c7lab/scripts/vm310/privesc/pwnkit_proof.c", "phase10_tx/c7lab/scripts/vm310/privesc/bpf_probe.c"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-VM310-01" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-VM310-01（阶段 II-D：真实 CentOS 7.9 / 内核 3.10.0-1160 KVM 虚拟机默认面实测 + PwnKit 本地 root，2026-12-18 03:42 UTC，目标零请求）**：VPS 上 QEMU/KVM 以 `CentOS-7-x86_64-Minimal-2009.iso`（sha256 校验通过）+ kickstart 装出真 3.10 内核 VM（`@core` 295 包，SELinux Enforcing，firewalld 开）；"
          "默认 sysctl 实测：`kernel.kptr_restrict=1`（50-default.conf）、`kernel.dmesg_restrict=0`、`kernel.perf_event_paranoid=2`、`kernel.yama.ptrace_scope=0`、`user.max_user_namespaces=0`（userns 默认关闭，`unshare -U` EINVAL）、`fs.protected_hardlinks/symlinks=1`、无 `unprivileged_bpf_disabled` knob 但非 root `bpf()` EPERM、`perf_event_open(self)` EACCES；"
          "**默认安装带 `polkit-0.112-26.el7` + setuid `/usr/bin/pkexec` → CVE-2021-4034 PwnKit 在 VM 内以 labuser(1000) 实测 `uid=0(root)` 并读 `/etc/shadow`（SELinux Enforcing 下成功），`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版 `1.8.23-10.el7_9.1` → 未升级的 CentOS 7.9 2009 ISO 上阶段 II（worker→root）闭合**；容器审计中 userns 开放/polkit 缺失系宿主 6.8 与精简镜像偏差，已以真实 VM 为准；"
          "加固更新写入 `REMEDIATION_TX.md §3.3` 第 3/4 条与 §7（升级 polkit/sudo 或去 pkexec setuid；显式设 `dmesg_restrict=1`、`yama ptrace_scope=1`、`perf_event_paranoid=3`）。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-VM310-01" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-VM310-01" not in hd:
    anchor_row = "| PH10-RPM-SURF-01 | 阴性（本地审计） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-VM310-01 | 能力证明（本地，阶段 II 闭合） | 阶段 II-D：VPS QEMU/KVM 真实 CentOS 7.9.2009（内核 3.10.0-1160，SELinux Enforcing，295 包）默认面实测：`kptr_restrict=1`、`dmesg_restrict=0`、`perf_event_paranoid=2`、`yama ptrace_scope=0`、`user.max_user_namespaces=0`（userns 关闭）、`fs.protected_hardlinks/symlinks=1`、非 root `bpf()` EPERM；"
           "**默认 setuid `pkexec`（polkit-0.112-26.el7）→ CVE-2021-4034 PwnKit 以 labuser(1000) 实测 `uid=0(root)` 并读 `/etc/shadow`**（`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版）→ 未升级的 CentOS 7.9 2009 ISO 上 worker→root 闭合；升级 polkit ≥0.112-26.el7_9.1 / sudo ≥1.8.23-10.el7_9.1 或去 pkexec setuid 即关闭 | 本地 VM 证明，目标零请求；线上补丁状态未知，需操作者授权只读核对或按 REMEDIATION_TX §3.3 升级；`phase10_tx/REPORT.md §3.20`、`c7lab/evidence/vm310_*` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx RPM 默认安装面审计（阶段 II-C） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx 真实 CentOS 7 / 3.10 内核默认面（阶段 II-D） | **已做（本地，阶段 II 闭合）**：真实 3.10 VM 实测默认 sysctl 与 27 项 SUID；未升级 2009 ISO 默认带 setuid `pkexec`(polkit-0.112-26.el7) → PwnKit 实测 `uid=0(root)`（PH10-VM310-01，REPORT §3.20） | 线上补丁状态未知（目标零请求）；升级 polkit/sudo 或去 pkexec setuid + 显式 dmesg_restrict=1/yama ptrace_scope=1/perf_event_paranoid=3（REMEDIATION_TX §3.3） |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-VM310-01" in read(HANDOVER))

# ---------- REMEDIATION_TX.md ----------
rm = read(REMED)
changed = 0
old3 = "3. 内核 LPE：当前无已证可用链（阶段 II 阴性，§7），但 3.10 内核 EOL 后无新补丁，迁移即根治。"
new3 = ("3. **本地 LPE（真实 CentOS 7.9 2009 ISO 默认安装已闭合，PH10-VM310-01）**：默认 `polkit-0.112-26.el7` 的 setuid `/usr/bin/pkexec` 可被 CVE-2021-4034（PwnKit）从任意本地 uid 直接提权到 root（本地 3.10 VM 实测 uid 1000 → `uid=0(root)` 并读 `/etc/shadow`，SELinux Enforcing 下成功），`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版 `1.8.23-10.el7_9.1`。修复：`yum update` 至少把 `polkit` 升到 `≥ 0.112-26.el7_9.1`、`sudo` 升到 `≥ 1.8.23-10.el7_9.1`；不用 polkit 则 `chmod 0755 /usr/bin/pkexec`（去 setuid）或卸载 `polkit`；最终随 CentOS 7 EOL 迁移离 3.10 内核。")
if old3 in rm:
    rm = rm.replace(old3, new3, 1); changed += 1
old4 = "如内核支持，设 `kernel.kptr_restrict=1`、`kernel.dmesg_restrict=1`、`kernel.perf_event_paranoid=3`；"
new4 = "真实 CentOS 7.9 3.10 默认已为 `kernel.kptr_restrict=1`、`fs.protected_hardlinks/symlinks=1`、`user.max_user_namespaces=0`（userns 关闭）、非 root `bpf()` 返回 EPERM，但默认 `kernel.dmesg_restrict=0`、`kernel.yama.ptrace_scope=0`、`kernel.perf_event_paranoid=2` → 应显式设 `kernel.dmesg_restrict=1`、`kernel.yama.ptrace_scope=1`、`kernel.perf_event_paranoid=3`（保留 kptr_restrict=1、protected_*、userns=0 默认）；"
if old4 in rm:
    rm = rm.replace(old4, new4, 1); changed += 1
old7 = "容器无 polkit/sudo；"
new7 = "容器无 polkit/sudo（docker centos:7 精简镜像偏差）；**真实 CentOS 7.9 2009 ISO 3.10 VM 上阶段 II 闭合**：默认安装的 setuid `pkexec`（polkit-0.112-26.el7）可被 CVE-2021-4034 PwnKit 从任意本地 uid 提权到 root（VM 实测 `uid=0(root)` 并读 `/etc/shadow`，PH10-VM310-01，REPORT §3.20），前提是主机未升级 polkit（≥0.112-26.el7_9.1 修复）/sudo（≥1.8.23-10.el7_9.1）；"
if old7 in rm:
    rm = rm.replace(old7, new7, 1); changed += 1
if changed:
    write(REMED, rm)
print("REMEDIATION updated fields:", changed)

# ---------- memory ----------
m = read(MEMORY)
if "PH10-VM310-01" not in m:
    nfind = len(json.loads(read(FINDINGS))["findings"])
    entry = ("\n## 2026-12-18 11:50 CST 阶段 II-D：真实 CentOS 7.9 / 3.10.0-1160 KVM 虚拟机默认面 + PwnKit root（PH10-VM310-01，目标零请求）\n"
             "- VPS `104.248.156.75` 上 QEMU 8.2.2/KVM：`CentOS-7-x86_64-Minimal-2009.iso`（sha256 07b94e6b...c6194a 与官方一致）+ kickstart（`@core`，xfs `/boot` 512M + `/` 9.5G，selinux enforcing，firewalld enabled，`poweroff`）非交互安装；`-kernel/-initrd` 引导 ISO 内核 + `inst.ks=http://10.0.2.2:8000/ks.cfg inst.stage2=hd:LABEL=CentOS\\x207\\x20x86_64`。坑：`-kernel` 引导下 anaconda `reboot` 会重跑 fw_cfg 内核循环重装，必须 `poweroff`；`/boot` 独立分区经 qemu-nbd 需单独挂 p1；重启后从 qcow2 提取 `vmlinuz-3.10.0-1160` + initramfs 用 `-kernel` 从盘引导 + hostfwd 2222→22。\n"
             "- 脚本 `c7lab/scripts/vm310/{ks.cfg,vm310_install.sh,vm310_boot.sh,vm310_probe.sh,vm310_privesc.sh,privesc/{exploit_main.c,pwnkit_proof.c,bpf_probe.c}}`；证据 `c7lab/evidence/vm310_centos7_defaults.txt`（%d B）、`vm310_centos7_privesc.txt`（%d B）、`vm310_install_serial.log`、`vm310_boot_serial.log`。\n"
             "- 真实 3.10 默认 sysctl：`kernel.kptr_restrict=1`（/usr/lib/sysctl.d/50-default.conf）、`kernel.dmesg_restrict=0`、`kernel.perf_event_paranoid=2`、`kernel.yama.ptrace_scope=0`（10-default-yama-scope.conf）、`user.max_user_namespaces=0`（userns 关闭，unshare -U EINVAL）、`fs.protected_hardlinks/symlinks=1`、`fs.suid_dumpable=0`、`randomize_va_space=2`、`kernel.sysrq=16`、`panic_on_oops=1`、`mmap_min_addr=4096`；无 `unprivileged_bpf_disabled`/`unprivileged_userns_clone` knob，但非 root `bpf(MAP_CREATE/PROG_LOAD)` EPERM、`perf_event_open(self)` EACCES。内核配置：USER_NS=y、SECURITY_YAMA=y、BPF_SYSCALL=y、HARDENED_USERCOPY=y、STACKPROTECTOR_STRONG、RANDOMIZE_BASE、X86_SMAP、PTI、RETPOLINE、MODULE_SIG(no force)、SECCOMP_FILTER、STRICT_DEVMEM、SELINUX 默认。\n"
             "- 默认服务：auditd/chronyd/crond/dbus/firewalld/irqbalance/NetworkManager/polkit/postfix/rsyslog/sshd/tuned；监听 tcp 22、127.0.0.1:25+[::1]:25、udp 323、udp 68；SELinux Enforcing，firewalld public 仅 dhcpv6-client+ssh。295 包；SUID/SGID 27 项（含 pkexec 4755、sudo 4111、polkit-agent-helper-1 4755、crontab、usernetctl、wall/write、postdrop/postqueue、ssh-keysign、ssh-agent、netreport、utempter、dbus-daemon-launch-helper 等）；world-writable 0；/etc/shadow 0000；/etc/subuid|subgid 由 useradd 写 `labuser:100000:65536`（root 不在内）；/etc/ld.so.preload 不存在。\n"
             "- **PwnKit 实证**：2009 ISO 带 `polkit-0.112-26.el7`（修复版 0.112-26.el7_9.1）+ setuid `/usr/bin/pkexec`；berdav PoC（lab 变体写 /tmp/pwnkit_root.txt）在 VM 内以 labuser(1000) 运行 `exploit_rc=0`，得 `uid=0(root) gid=0(root) ... unconfined_t` 并读 /etc/shadow 首行（hash 已脱敏）；SELinux Enforcing 下成功。`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版 1.8.23-10.el7_9.1（仅版本判定）。→ **未升级的 CentOS 7.9 2009 ISO 默认安装上阶段 II（worker→root）闭合**；若升级到 polkit/sudo 修复版或去 pkexec setuid 则关闭，默认面仅剩 dmesg_restrict=0 / yama ptrace_scope=0 / perf_event_paranoid=2 硬化缺口。\n"
             "- 偏差对照：容器审计（宿主 6.8）的 userns 开放（unprivileged_userns_clone=1、max_user_namespaces=15510）、dmesg_restrict=1、perf_event_paranoid=4、yama=1、bpf disabled=2 来自宿主 Ubuntu 内核；polkit/sudo 缺失来自 docker centos:7 精简镜像。真实 CentOS 7 以本轮 VM 为准。\n"
             "- 文档：REPORT §3.20 + §4、findings PH10-VM310-01（共 %d 条）、README §21、HANDOVER §3.1.1/§8、REMEDIATION_TX §3.3 第 3/4 条与 §7 已更新；`run_v5r.sh` 默认值修正为 0xfc030/0x27680；同步 GitHub。\n"
             ) % (ev_def_bytes, ev_priv_bytes, nfind)
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-VM310-01" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY), ("REMEDIATION", REMED)]:
    hit = "PH10-VM310-01" in read(p)
    print("verify %-11s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)

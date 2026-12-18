#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-STAGE2-03 (stage II-B worker-perspective local audit) to REPORT/README/HANDOVER/memory/findings."""
import io
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))          # phase10_tx
RECON = os.path.dirname(ROOT)                              # recon_20261217
WS = os.path.dirname(RECON)
REPORT = os.path.join(ROOT, "REPORT.md")
FINDINGS = os.path.join(ROOT, "findings_phase10.json")
README = os.path.join(RECON, "README.md")
HANDOVER = os.path.join(RECON, "HANDOVER.md")
MEMORY = os.path.join(WS, ".workbuddy", "memory", "2026-12-17.md")
EV = os.path.join(ROOT, "c7lab", "evidence", "stage2b_worker_audit.txt")

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
print("stage2b evidence bytes:", ev_bytes)

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.17 阶段 II-B：nginx worker 视角本地提权面审计（2026-12-18 02:46 UTC，目标零请求）

承接 §3.16（阶段 II 静态/穷举评估），本轮从「已经拿到 nginx worker shell」的视角，在容器 `c7nginx`（CentOS 7.9.2009、glibc 2.17-326.el7_9.3）做一次只读的本地提权面审计：脚本 `c7lab/scripts/stage2/stage2b_worker_audit.sh`，输出 `c7lab/evidence/stage2b_worker_audit.txt`（7035 B）。

- **文件能力（`getcap -r /`）**：`newuidmap = cap_setuid+ep`、`newgidmap = cap_setgid+ep`、`ping = cap_net_admin,cap_net_raw+p`、`arping/clockdiff = cap_net_raw+p`。
  - `newuidmap/newgidmap` 是 shadow-utils 4.6 自带的 user-namespace 映射助手：以 nginx 调用 `newuidmap 1 0 0 1` 被拒（`Target process 1 is owned by a different user: uid:999 ... st_uid:0`）；`/etc/subuid`、`/etc/subgid` 均为空且 `root:root 0644`（nginx 只读不可写）→ 无可用映射条目，无法借其写入 root 的 uid_map/gid_map。
  - `ping/arping/clockdiff` 仅 `cap_net_raw`（ping 多 `cap_net_admin`），无文件写/提权面。
- **SUID/SGID 清单（14 个，与 §3.16.2 一致）**：`utempter` 2711 root:utmp、`write` 2755 root:tty、`dbus-daemon-launch-helper` 4750 root:dbus、`chfn/chsh` 4711、`chage/gpasswd/mount/newgrp/passwd/su/umount/pam_timestamp_check/unix_chkpwd` 4755。无新增项；行为面已在 §3.16.2 逐项探测为阴性。
- **worker 进程上下文**：以 `runuser -u nginx` 复现 worker 身份：`uid=999(nginx) gid=998(nginx)`，`CapEff=0`、`CapPrm=0`、`CapInh=0`、`CapAmb=0`（`CapBnd=0x00000000a80c25fb`，Docker 默认能力边界）；`NoNewPrivs=0`、`Seccomp=0`（该容器以宽松 seccomp 运行，属靶场设置，生产默认不同）。
- **可写面（nginx 视角）**：
  - 全盘（排除 `/proc /sys /dev /run /tmp /var/tmp /lab`）属于 nginx 或 nginx 组的路径仅 `/var/log/nginx/access.log`、`/var/log/nginx/error.log`；
  - 无 world-writable 常规文件、无无 sticky 位的 world-writable 目录（`/tmp` 除外）；
  - 敏感路径读/写测试：`/etc/passwd` 可读不可写；`/etc/shadow`、`/etc/gshadow` 不可读不可写；`/etc/sudoers` 不存在；`/etc/ld.so.preload` 不存在（`/etc/ld.so.conf.d` 不可写）；`/root` 不可读；`/etc/cron*`、`/var/spool/cron` 不存在；`/etc/ssh` 不存在；`/etc/subuid`、`/etc/subgid`、`/lab/nginx_src.conf`、`/lab/nginx-1.20.1/objs/nginx` 只读；`/proc/1/mem` 不可读；`/proc/sysrq-trigger` 不可写。
  - `/proc/kcore` 在容器内被 Docker 以 tmpfs 遮蔽（挂载行 `tmpfs on /proc/kcore`），`[ -r ]` 命中的是遮蔽挂载点而非真实 kcore，不构成泄露。
- **cron / systemd / 运行时面**：容器内无 cron 与 systemd 用户态（`/etc/cron*` 不存在、`/etc/systemd/system` 仅有默认 target 链接），无 docker.sock（`/var/run/docker.sock`、`/run/docker.sock` 不存在）；`/lab` 是宿主 `/dev/vda1` 的 bind mount（靶场产物，目标机无此目录）。
- **内核 sysctl（宿主机 6.8.0-149-generic 内核，仅参考、不代表目标 3.10 默认值）**：`unprivileged_userns_clone=1`、`user.max_user_namespaces=15510`、`perf_event_paranoid=4`、`unprivileged_bpf_disabled=2`、`dmesg_restrict=1`、`kptr_restrict=1`、`yama.ptrace_scope=1`、`protected_symlinks/hardlinks/fifos=1`、`protected_regular=2`；nginx 读 `/proc/kallsyms` 地址全为 0（`kptr_restrict=1` 生效）。
- **setuid 二进制 iconv 复核**：14 个 setuid 二进制均未 `ldd` 到 `libiconv`（与 §3.16.3 一致，CVE-2024-2961 不可经 setuid 路径触发）。
- **判定**：在 stock CentOS 7.9.2009 的该容器内，以 nginx worker 身份（uid 999、零能力）**不存在可用的本地提权路径**：无可写 root 文件/配置/服务，无 cron/init 可劫持，无容器逃逸面（无 docker.sock），capability 助手被空 subuid 表与目标属主校验拦住，setuid 面已穷举阴性；内核 LPE 受容器共享宿主机内核限制无法在此忠实复现（§3.16.2）。阶段 II（worker→root）本地仍为阴性。
- **对运营方的加固建议（已补入 `REMEDIATION_TX.md §3.3`）**：目标 CentOS 7 主机保持 `/etc/subuid`、`/etc/subgid` 为空且 root-only 不可写；nginx 运行账户不得拥有除日志外的任何可写目录；`/etc/ld.so.preload` 不存在、`/etc/ld.so.conf.d`、nginx 配置与二进制保持 root:root 且非组可写；如内核支持，设 `kernel.kptr_restrict=1`、`kernel.dmesg_restrict=1`、`kernel.perf_event_paranoid=3`。

"""
if "3.17 阶段 II-B" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/stage2/stage2b_worker_audit.sh`、`phase10_tx/c7lab/evidence/stage2b_worker_audit.txt`：阶段 II-B "
              "worker 视角本地提权面审计（CentOS 7.9.2009 / glibc 2.17-326；文件能力、SUID、可写面、敏感路径、cron/systemd、sysctl、newuidmap 助手；2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "3.17 阶段 II-B" in read(REPORT))

# ---------- findings_phase10.json ----------
data = json.loads(read(FINDINGS))
if "PH10-STAGE2-03" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-STAGE2-03",
        "title": "Stage II-B worker-perspective local privesc audit on c7nginx (CentOS 7.9.2009, glibc 2.17-326.el7_9.3): no writable root files/config, no cron/systemd/docker.sock, newuidmap/newgidmap blocked by empty /etc/subuid + ownership check, setuid surface unchanged (14), setuid bins do not import iconv, sysctls are host-6.8 artifacts -> no worker->root path locally",
        "ts_utc": "2026-12-18T02:46Z",
        "target_requests": 0,
        "writes": "none on target; read-only audit inside local container c7nginx on VPS 104.248.156.75",
        "container": "c7nginx (CentOS 7.9.2009, glibc 2.17-326.el7_9.3, host kernel 6.8.0-149-generic)",
        "file_caps": {"newuidmap": "cap_setuid+ep", "newgidmap": "cap_setgid+ep", "ping": "cap_net_admin,cap_net_raw+p", "arping": "cap_net_raw+p", "clockdiff": "cap_net_raw+p"},
        "suid_sgid_count": 14,
        "nginx_user": {"uid": 999, "gid": 998, "CapEff": "0", "CapPrm": "0", "CapInh": "0", "CapBnd": "00000000a80c25fb", "NoNewPrivs": 0, "Seccomp": 0},
        "nginx_writable_paths": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
        "world_writable_outside_tmp": {"files": 0, "dirs_without_sticky": 0},
        "sensitive_paths": {"etc_passwd": "r/-", "etc_shadow": "-/-", "etc_gshadow": "-/-", "etc_sudoers": "absent", "etc_ld_so_preload": "absent", "etc_ld_so_conf_d": "r/-", "root": "-/-", "etc_cron": "absent", "var_spool_cron": "absent", "etc_ssh": "absent", "etc_subuid": "r/-", "etc_subgid": "r/-", "lab_nginx_src_conf": "r/-", "lab_nginx_bin": "r/-", "proc_1_mem": "-/-", "proc_sysrq_trigger": "-/-", "proc_kcore": "docker-masked tmpfs"},
        "newuidmap_probe": {"cmd": "runuser -u nginx -- /usr/bin/newuidmap 1 0 0 1", "result": "refused: Target process 1 is owned by a different user (uid 999 vs st_uid 0); /etc/subuid and /etc/subgid empty root:root 0644"},
        "setuid_iconv_import": 0,
        "kernel_sysctl_caveat": {"unprivileged_userns_clone": 1, "max_user_namespaces": 15510, "perf_event_paranoid": 4, "unprivileged_bpf_disabled": 2, "dmesg_restrict": 1, "kptr_restrict": 1, "yama_ptrace_scope": 1, "note": "host kernel 6.8.0-149-generic values; not representative of target 3.10 defaults"},
        "conclusion": "no usable worker->root local path on stock CentOS 7.9 container; stage II remains negative; hardening notes added to REMEDIATION_TX 3.3",
        "evidence": ["phase10_tx/c7lab/evidence/stage2b_worker_audit.txt"],
        "scripts": ["phase10_tx/c7lab/scripts/stage2/stage2b_worker_audit.sh"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-STAGE2-03" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-STAGE2-03（阶段 II-B：worker 视角本地提权面审计，2026-12-18 02:46 UTC，目标零请求）**：在 `c7nginx`（CentOS 7.9.2009 / glibc 2.17-326）以 nginx 身份（uid 999，`CapEff=0`、`CapBnd=0xa80c25fb`）只读审计："
          "文件能力仅 `newuidmap cap_setuid+ep`/`newgidmap cap_setgid+ep`/`ping(cap_net_admin,cap_net_raw)`/`arping`/`clockdiff`；`newuidmap 1 0 0 1` 被目标属主校验拒，`/etc/subuid`/`subgid` 空且 root:root 0644 不可写；SUID/SGID 14 个同前；"
          "nginx 可写路径仅 `/var/log/nginx/{access,error}.log`，无 world-writable 文件/目录（/tmp 外）；`/etc/shadow` 不可读、`/etc/ld.so.preload` 不存在、`/etc/ld.so.conf.d` 不可写、`/root` 不可读、无 cron/systemd/docker.sock；setuid 均不 import iconv；"
          "内核 sysctl 为宿主 6.8 值（`kptr_restrict=1` 使 kallsyms 归零）不代表目标 3.10 默认 → 本地无 worker→root 路径，阶段 II 维持阴性；加固建议补入 `REMEDIATION_TX.md §3.3`。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-STAGE2-03" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-STAGE2-03" not in hd:
    old = "| PH10-STAGE2-02 | 阴性（本地评估） |"
    must(old in hd, "HANDOVER anchor")
    idx = hd.find(old)
    end = hd.find("\n", idx)
    row = ("\n| PH10-STAGE2-03 | 阴性（本地评估） | 阶段 II-B worker 视角本地提权面审计（`c7nginx`，CentOS 7.9.2009）：nginx uid 999 `CapEff=0`；文件能力仅 `newuidmap/newgidmap`（`newuidmap 1 0 0 1` 被属主校验拒，`/etc/subuid`/`subgid` 空且 root 0644 不可写）与 `ping/arping/clockdiff cap_net_raw`；"
           "可写路径仅 `/var/log/nginx/{access,error}.log`，无 world-writable（/tmp 外）；`/etc/shadow` 不可读、`/etc/ld.so.preload` 不存在、`/etc/ld.so.conf.d` 不可写、`/root` 不可读、无 cron/systemd/docker.sock；SUID 14 个不变、均不 import iconv；sysctl 为宿主 6.8 值仅参考 | 阶段 II 无本地路径；`phase10_tx/REPORT.md §3.17`、`c7lab/evidence/stage2b_worker_audit.txt` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx 136270 写原语 |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx worker→root 本地审计（阶段 II-B） | **已做（本地阴性）**：`c7nginx` 以 nginx 身份只读审计——`CapEff=0`、仅日志可写、无 world-writable（/tmp 外）、无 cron/systemd/docker.sock、`newuidmap/newgidmap` 被空 subuid+属主校验拦、SUID 14 个不变、setuid 不 import iconv；sysctl 为宿主 6.8 值仅参考（PH10-STAGE2-03，REPORT §3.17） | 阶段 II 无本地路径；运营侧加固见 `REMEDIATION_TX.md §3.3` |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-STAGE2-03" in read(HANDOVER))

# ---------- memory ----------
m = read(MEMORY)
if "PH10-STAGE2-03" not in m:
    entry = ("\n## 2026-12-18 10:46 CST 阶段 II-B：nginx worker 视角本地提权面审计（PH10-STAGE2-03，目标零请求）\n"
             "- 脚本 `c7lab/scripts/stage2/stage2b_worker_audit.sh`（本地/`/root/phase10_tx/c7lab/stage2/`，docker cp 到 c7nginx 执行），输出 `c7lab/evidence/stage2b_worker_audit.txt`（%d B）。\n"
             "- 文件能力：newuidmap cap_setuid+ep、newgidmap cap_setgid+ep、ping cap_net_admin,cap_net_raw+p、arping/clockdiff cap_net_raw+p；`newuidmap 1 0 0 1` 以 nginx 被拒（属主校验），/etc/subuid、/etc/subgid 空 root:root 0644。\n"
             "- nginx(999:998) CapEff/CapPrm/CapInh/CapAmb=0，CapBnd=0xa80c25fb，NoNewPrivs=0、Seccomp=0（容器宽松 seccomp，靶场设置）。\n"
             "- 可写面：仅 /var/log/nginx/access.log、error.log；无 world-writable 文件/无 sticky 目录（/tmp 外）；/etc/shadow 不可读、/etc/sudoers 不存在、/etc/ld.so.preload 不存在、/etc/ld.so.conf.d 不可写、/root 不可读、/etc/cron* 与 /var/spool/cron 不存在、/etc/ssh 不存在；/proc/kcore 为 docker tmpfs 遮蔽；/proc/sysrq-trigger 不可写。\n"
             "- 无 cron/systemd/docker.sock；/lab 为宿主 bind mount（靶场产物）；14 个 setuid 均不 import iconv。\n"
             "- sysctl 为宿主 6.8.0-149-generic 值（unprivileged_userns_clone=1、max_user_namespaces=15510、perf_event_paranoid=4、unprivileged_bpf_disabled=2、dmesg_restrict=1、kptr_restrict=1、yama.ptrace_scope=1），不代表目标 3.10 默认。\n"
             "- 判定：stock CentOS 7.9 容器内 worker→root 无本地路径，阶段 II 维持阴性；加固建议补入 REMEDIATION_TX.md §3.3（subuid/subgid root-only、nginx 除日志无可写目录、ld.so.preload/配置/二进制 root-owned、kptr_restrict/dmesg_restrict/perf_event_paranoid）。\n"
             "- 文档：REPORT §3.17 + §4 产物、findings 新增 PH10-STAGE2-03（共 %d 条）、README §21、HANDOVER §3.1.1 行与 §8 行、memory；同步 GitHub 仓库。\n"
             ) % (ev_bytes, len(json.loads(read(FINDINGS))["findings"]))
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-STAGE2-03" in read(MEMORY))

# ---------- verify ----------
ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY)]:
    hit = "PH10-STAGE2-03" in read(p)
    print("verify %-8s: %s" % (name, hit))
    ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)

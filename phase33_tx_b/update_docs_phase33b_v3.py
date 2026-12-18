#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io, os

ROOT = r"C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34"
REC = os.path.join(ROOT, "recon_20261217")
P33 = os.path.join(REC, "phase33_tx_b")
OLD_SHA = "69c9036e5c8867f919fc282409a8411521d858fb393973b3827727daaca0b799"
NEW_SHA = "bc0f603617810a8c693f89d2b0c789ab7027fc224d0f0ec989fce214ab5fc543"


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


def upd_sha(s):
    return s.replace(OLD_SHA, NEW_SHA).replace("69c9036e…ca0b799", "bc0f6036…ab5fc543")


readme_bullet = (
    "- **PHASE33B-03（采集脚本 v3 补缺口 + SCTP 协议 132 外部暴露探测，2026-12-19 00:55–01:20 CST，目标只读 SCTP 探测 1 次）**："
    "`phase32b/collect_host_snapshot.sh` v3（sha256 `bc0f6036…ab5fc543`）新增 6 段："
    "[10] SCTP 加载/端点/关联/`net.sctp.addip_enable` 等 sysctl；[11] 防火墙 proto 132（iptables/ip6tables/nft/firewalld/配置）；"
    "[12] worker `CAP_NET_RAW` 位解码、getcap/getpcaps、SELinux `packet_socket`/`sctp_socket` sesearch、`/proc/net/packet`；"
    "[13] `user.max_user_namespaces` 等 userns 限制；[14] 运行中 master 的 exe（deleted 检测）/sha256/`rpm -qf`/BUILDHOST/BUILDTIME/`rpm -Vf`/changelog CVE 计数/运行二进制 `-V`；"
    "[15] `nginx -T` 过滤（listen/location/proxy_pass）。解析器同步支持 10–15 段并在 lab VM310 验证 15/15 段。"
    "**SCTP 外部探测**（VPS 单出口 `nmap -sY --max-rate 1`，20 个端口）：全部 `filtered`，REASON `host-prohibited ttl 56`（目标 echo ttl=56，高置信目标主机防火墙 REJECT，与 firewalld 默认一致）→ 外部 SCTP 入口当前关闭。"
    "优先级：P1 SCTP（外部已关，主机侧待 v3 快照）→ P2 nginx 回补+/api 代理（待 [14][15]）→ P3 worker SCTP/packet socket（待 [12][13]）→ P4 PwnKit（待 [2][3][5][6]）。root 链仍 0。\n"
)

handover_row = (
    "| PHASE33B-03 | 已做（v3 脚本+lab 验证+SCTP 外部探测，目标只读 1 次） | 采集脚本 v3 增 SCTP 状态/sysctl、防火墙 proto132、worker CAP_NET_RAW+packet/sctp socket SELinux、userns 限制、运行中 nginx 二进制 provenance（exe/sha256/rpm -qf/-Vf/changelog/运行 `-V`）、`nginx -T` 过滤；"
    "lab VM310 15/15 段验证通过；SCTP 外部探测 20/20 filtered host-prohibited ttl 56（目标 echo ttl 56）→ 外部 SCTP 入口关闭 | "
    "主机管理员只读运行 v3 脚本回传；`python phase33_tx_b/apply_host_snapshot.py <file> --label TARGET --update-target` 得 P1–P4 主机侧 known 值 | "
    "`phase32b/collect_host_snapshot.sh`（v3）、`phase33_tx_b/apply_host_snapshot.py`、`phase33_tx_b/evidence/sctp_probe_20261219.txt`、`phase33_tx_b/lab_validation/v3/*` |\n"
)

memory_block = (
    "\n## 2026-12-19 00:55–01:20 CST 采集脚本 v3 补缺口 + SCTP 132 外部暴露探测（PHASE33B-03）\n"
    "- 脚本 v3（sha256 bc0f6036…ab5fc543）新增段 10–15：SCTP 加载/端点/关联/net.sctp sysctl；防火墙 proto132（iptables/ip6tables/nft/firewalld/配置）；"
    "worker CAP_NET_RAW（CapEff bit13）与 packet_socket/sctp_socket sesearch、/proc/net/packet；user.max_user_namespaces 等 userns；"
    "运行中 master exe 的 sha256/rpm -qf/BUILDHOST/BUILDTIME/rpm -Vf/changelog CVE 计数/运行二进制 -V（解决 nginx -v 与 rpm 不对应运行进程问题）；nginx -T 过滤。"
    "解析器支持 10–15 段（修复多位数段号、worker 排除 master、sesearch create 判定）。lab VM310 15/15 段验证：sctp 未加载、firewalld active 无 sctp 规则、worker cap_net_raw_eff=false、packet/sctp RULE_NO_CREATE、userns=0、running binary matches package=true、nginx -T 181 行无 /api proxy；VM poweroff。\n"
    "- SCTP 外部探测（VPS `nmap -sY` 20 端口，--max-rate 1）：20/20 filtered，REASON host-prohibited ttl 56；目标 ICMP echo ttl=56 → 高置信目标主机防火墙 REJECT（firewalld 默认形态）→ 外部 SCTP 入口关闭。证据 `phase33_tx_b/evidence/sctp_probe_20261219.txt`。\n"
)

report_add = (
    "\n## 10. 采集脚本 v3 补缺口 + SCTP 协议 132 外部暴露（PHASE33B-03，2026-12-19 00:55–01:20 CST，目标只读 SCTP 探测 1 次）\n\n"
    "### 10.1 脚本缺口修复（collector v3，sha256 `bc0f603617810a8c693f89d2b0c789ab7027fc224d0f0ec989fce214ab5fc543`）\n\n"
    "| 段 | 新增内容 | 用途 |\n|---|---|---|\n"
    "| [10] sctp_state | `/proc/modules` 中 sctp、`/sys/module/sctp`、`/proc/net/sctp/{eps,assocs,remaddr}`、`/proc/net/protocols`、`ss -A sctp -a`、`sysctl -a \\| grep ^net.sctp.`（含 `addip_enable`、`auth_enable`） | SCTP 是否加载/监听/关联/协议能力 |\n"
    "| [11] firewall_proto132 | `iptables -S`、`ip6tables -S`、`iptables -S \\| grep -iE 'sctp\\|132'`、`nft list ruleset`、`firewall-cmd --state/--list-all`、`ufw status`、`/etc/sysconfig/iptables*`、`/etc/firewalld` 命中 | 外部/主机防火墙是否放行 IP 协议 132 |\n"
    "| [12] worker_net_caps | 每个 nginx pid 的 `CapEff`/`CapBnd` 位 13（`CAP_NET_RAW`）解码、`getcap`/`getpcaps`、`getsebool -a`（packet/sctp/net_raw/netlink）、`sesearch --allow -s httpd_t -c packet_socket/sctp_socket/netlink_socket`、`/proc/net/packet` | worker 是否具 `CAP_NET_RAW`、SELinux 是否允许创建 packet/sctp socket |\n"
    "| [13] userns_limits | `user.max_user_namespaces`、`kernel.unprivileged_userns_clone`、各 namespace 上限、`dmesg_restrict/kptr_restrict/perf_event_paranoid/yama.ptrace_scope`、sysctl.conf 覆盖 | 用户命名空间限制 |\n"
    "| [14] running_nginx_binary | `/proc/<master>/exe`（含 `(deleted)` 检测）、cmdline、sha256/md5、`rpm -qf` 与 `%{BUILDHOST}/%{BUILDTIME}/%{VENDOR}/%{PACKAGER}`、`rpm -Vf`、`rpm -q nginx`、changelog 头 40 行与 CVE-2026-123633/42945/9256 计数、运行中二进制 `-V`/`-v`、`which nginx` 与 `/usr/sbin/nginx` sha256 对比 | 保证版本/编译参数对应**当前运行的 master**，识别替换/手工启动/旧进程未重启 |\n"
    "| [15] nginx_effective_config | `nginx -T` 行数与过滤后的 `listen/server_name/location/proxy_pass/include/ssl/root/alias/upstream` 行、api location/proxy 行、include 文件列表 | 核实 `/api` 实际代理配置 |\n\n"
    "- 解析器 `apply_host_snapshot.py` 同步支持 10–15 段（多位数段号、worker 统计排除 master、sesearch 判定 `RULE_WITH_CREATE`/`RULE_NO_CREATE`、`v3_sections_missing`）；`--update-target` 会把 `extended_checks` 与 `stage1_priority_notes` 写入 `runtime_snapshot.json`。\n"
    "- lab VM310 v3 验证（15/15 段，`phase33_tx_b/lab_validation/v3/`）：SCTP 未加载（`addip_enable=NOT_LOADED`）；firewalld active、无 sctp 规则；worker(881/882) `CapEff=0` → `cap_net_raw_eff=false`（master 876 为 true，已排除）；`sesearch` packet_socket/sctp_socket 仅 `allow daemon init_t : ... {ioctl read write getattr getopt setopt}` 无 `create` → `RULE_NO_CREATE`；`user.max_user_namespaces=0`；运行二进制与包一致（`nginx-1.20.1-1.el7.ngx`，buildhost `ip-10-1-17-17.eu-central-1.compute.internal`，BUILDTIME 1621950035，changelog CVE 计数 0）；`nginx -T` 181 行、仅默认 server 80、无 `/api` proxy_pass。VM 已 poweroff。\n\n"
    "### 10.2 第一优先：SCTP 协议 132 外部暴露（VPS 单出口只读探测）\n\n"
    "- 命令：`nmap -sY -Pn -n -p 80,443,2083,8443,3868,2904,2905,2944,2945,36412,38412,5060,5061,8000,8080,9000,10000,3000,3001,6379 --max-rate 1 --max-retries 1 --reason 38.55.99.8`\n"
    "- 结果（`phase33_tx_b/evidence/sctp_probe_20261219.txt`）：**20/20 `filtered`，REASON 全部 `host-prohibited ttl 56`**；目标 ICMP echo reply `ttl=56` → 拒绝报文与目标同跳数，高置信来自目标主机防火墙（与 CentOS 7 firewalld 默认 `-A INPUT -j REJECT --reject-with icmp-host-prohibited` 形态一致）。\n"
    "- 判定：从 VPS 出口看，**目标未暴露可达的 SCTP 服务**（探测端口全被管理性拒绝）；无法区分「SCTP 模块未加载」与「已加载但被防火墙 REJECT」——需主机侧 v3 快照 [10][11] 才能 known。\n"
    "- 影响：SCTP 外部入口线（优先级 1）在当前外部视角下**关闭**；不能绕开 HTTP/Go/PocketBase 入口研究。\n\n"
    "### 10.3 新路线优先级与当前状态\n\n"
    "| 优先级 | 方向 | 外部已知 | 主机侧待核（v3 段） |\n|---|---|---|---|\n"
    "| P1 | SCTP 132 暴露 | 20 端口 filtered(host-prohibited, ttl 56) → 外部关闭 | [10] loaded/listeners/addip_enable；[11] 防火墙规则 |\n"
    "| P2 | nginx 1.20.1 回补 + `/api` 代理 | 外部 `Server: nginx/1.20.1`；`/api` → Go 网关（已证） | [14] rpm 包/changelog/buildhost/`-V`、运行二进制与包一致性；[15] `nginx -T` 的 `/api` location |\n"
    "| P3 | worker SCTP / packet socket | — | [12] `CapEff` bit13、sesearch `create`、`/proc/net/packet`；[13] userns |\n"
    "| P4 | PwnKit | — | [2][3][5][6]：Enforcing + `unconfined_t` + polkit < `0.112-26.el7_9.1` + pkexec setuid |\n\n"
    "### 10.4 判定未变\n\n"
    "root 链 = **0**；目标主机字段仍 `UNKNOWN`（无快照）；外部 SCTP 探测不改变 root 链计数。\n"
)

decision_add = (
    "\n## 8. v3 采集与 SCTP 外部探测（PHASE33B-03，2026-12-19）\n\n"
    "- 采集脚本 v3（sha256 `bc0f6036…ab5fc543`）新增 [10]–[15] 段：SCTP 状态/sysctl、防火墙 proto 132、worker `CAP_NET_RAW`/packet·sctp socket SELinux、userns 限制、运行中 nginx 二进制 provenance、`nginx -T` 过滤；解析器同步支持。\n"
    "- 外部 SCTP 探测（VPS `nmap -sY` 20 端口，`--max-rate 1`）：20/20 `filtered`，`host-prohibited ttl 56`；目标 echo ttl=56 → 高置信目标主机防火墙 REJECT，外部 SCTP 入口关闭。\n"
    "- 目标主机侧 P1–P4 字段仍 `UNKNOWN`，待主机管理员只读运行 v3 脚本回传。\n"
)


def upd_readme(s):
    if "PHASE33B-03" in s:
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
    if "PHASE33B-03" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if ln.startswith("| PHASE33B-02 |"):
            idx = i
            break
    if idx is None:
        raise SystemExit("HANDOVER anchor not found")
    lines.insert(idx + 1, handover_row)
    return "".join(lines)


def upd_memory(s):
    if "PHASE33B-03" in s:
        return s
    return s + memory_block


def upd_report(s):
    if "PHASE33B-03" in s:
        return s
    return s + report_add


def upd_decision(s):
    if "PHASE33B-03" in s:
        return s
    return s + decision_add


def upd_snapshot_json(s):
    import json
    d = json.loads(s)
    d["collector"]["sha256"] = NEW_SHA
    d["collector"]["version"] = "v3 (2026-12-19)"
    d["collector"]["covers_items"] = [str(i) for i in range(1, 16)]
    d["collector"]["v3_sections"] = {
        "10": "sctp_state (loaded, endpoints, assocs, net.sctp sysctls incl addip_enable)",
        "11": "firewall_proto132 (iptables/ip6tables/nft/firewalld/config)",
        "12": "worker_net_caps (CAP_NET_RAW bit, getcap/getpcaps, sesearch packet_socket/sctp_socket, /proc/net/packet)",
        "13": "userns_limits (user.max_user_namespaces etc.)",
        "14": "running_nginx_binary (exe/sha256/rpm -qf/BUILDHOST/rpm -Vf/changelog/running -V)",
        "15": "nginx_effective_config (nginx -T filtered, /api location/proxy_pass)",
    }
    d["collector"]["readonly_note"] = "v3 adds read-only sections 10-15; nginx -T output may contain tokens - review before returning"
    return json.dumps(d, ensure_ascii=False, indent=2) + "\n"


rw(os.path.join(REC, "README.md"), upd_readme)
rw(os.path.join(REC, "HANDOVER.md"), upd_handover)
rw(os.path.join(ROOT, ".workbuddy", "memory", "2026-12-17.md"), upd_memory)
rw(os.path.join(P33, "REPORT.md"), lambda s: upd_sha(upd_report(s)))
rw(os.path.join(P33, "root_boundary_decision.md"), lambda s: upd_sha(upd_decision(s)))
rw(os.path.join(P33, "runtime_snapshot.json"), upd_snapshot_json)

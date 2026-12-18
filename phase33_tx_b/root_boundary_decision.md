# PHASE33-TX-B — root boundary decision（TX 线上运行时身份与阶段 II 条件判定）

生成时间：2026-12-18T15:55:00Z（23:55 CST）
目标：`txzxkf.com`（`38.55.99.8`）
范围：仅 tx 线；不引用 BBR Node/Express/Brotli 及 `phase33b/`（bbr 内核评估）
本轮：目标请求 **0**、远程利用 **0**、本地提权 **0**、目标变更 **0**

> 规则：没有主机只读快照，任何目标字段 = `UNKNOWN`。`UNKNOWN` 不是安全默认配置，也不是可利用结论。禁止从 SSH banner（OpenSSH_7.4p1）、nginx 版本（1.20.1）、端口（22/80/443/2083/8443）、TLS 证书或 `/api/rcs/*` 响应推断 SELinux 域、boolean、启动方式或包版本。

## 1. 最终回答（A–E）

| 问题 | 回答 | 依据 |
|---|---|---|
| **A. 线上 worker 是 `httpd_t` 还是 `unconfined_t`？** | **UNKNOWN** | 需要 `ps -eo label` / `/proc/<pid>/attr/current`（快照项 #3）；未提供快照。两种分支都未被证实，也未被排除。 |
| **B. SELinux 当前是什么状态？** | **UNKNOWN** | 需要 `getenforce` / `/sys/fs/selinux/enforce`（#2）。`Permissive`/`Disabled` 不等于 `unconfined_t` 分支，lab 未测，同样 UNKNOWN。 |
| **C. PackageKit 是否存在且版本是否命中？** | **UNKNOWN** | 需要 `rpm -q PackageKit` 与服务/D-Bus 状态（#8）。最小化 CentOS 7 不带 PackageKit；命中区间 `1.0.2–1.3.4`，修复 `1.3.5`（发行版回补另核）。 |
| **D. PwnKit、PackageKit 哪个候选在真实 worker 上具备适用条件？** | **都未确认（UNKNOWN）** | 两者在 lab 的**完全 root** 分支都要求 worker 处于 `unconfined_t`；若 worker 为 `httpd_t` + Enforcing，则 PwnKit 被 `httpd_tmp_exec=off` 阻断（`on` 也只得受限 root），PackageKit 被 SELinux D-Bus 拒。目标域未知 → 无候选被证实适用。 |
| **E. 如果 Stage II 有候选，Stage I 还必须提供什么类型的执行上下文？** | **必须在 nginx worker 进程/域内取得代码执行**：与 worker 相同的 UID/GID、相同的 SELinux 域（`httpd_t` 或 `unconfined_t`）、相同的 capabilities/NoNewPrivs/Seccomp 约束。 | 应用层数据读写、访客/客服会话、admin gate、Go/PocketBase 请求处理上下文**都不满足**；它们不产生 worker 域内执行。当前阶段 I 唯一 lab 已证的 worker 级原语是 nginx 内存破坏 RCE（PoolSlip×Rift，且线上配置不命中），故当前 root 链 = 0。 |

## 2. 判定树（只有快照能走通）

```
[无快照] ──────────────────────────────► 全部 UNKNOWN（当前状态）

[有快照]
  ├─ #2 getenforce = Permissive / Disabled ──► lab 未测 → UNKNOWN（不按 unconfined_t 分支判）
  ├─ #2 = Enforcing
  │    ├─ #3 worker = system_u:system_r:httpd_t:s0
  │    │    ├─ #6 httpd_tmp_exec = off → PwnKit 阻断；PackageKit D-Bus 拒；sudo 无域转换且 lab 已修
  │    │    │                              → 阶段 II 在 worker 域内无可用 LPE（不再复跑已否证路径）
  │    │    └─ #6 httpd_tmp_exec = on  → PwnKit 仅得 httpd_t 受限 root（读不了 /etc/shadow）
  │    │                                 → 非完全 root，不构成 root 链
  │    ├─ #3 worker = unconfined_t
  │    │    ├─ #5 polkit < 0.112-26.el7_9.1 且 pkexec 仍 setuid → PwnKit 完全 root（lab E2/E3）
  │    │    ├─ #8 PackageKit 已装且版本 1.0.2–1.3.4 且未回补且 D-Bus 可激活 → PackageKit euid 0（lab 2/2）
  │    │    ├─ #5 sudo < 1.8.23-10.el7_9.1 → 候选（lab 未测，UNKNOWN）
  │    │    └─ 以上皆不满足 → 阶段 II 无候选
  │    └─ #3 worker = 其他域 → 单独评估，不映射到任一 lab 分支
  └─ 任何分支：仍需阶段 I 先提供 worker 域内代码执行；root 链数不会因阶段 II 从 0 变 1
```

## 3. 条件对照（lab 已证 vs 目标）

| 候选 | lab 完全 root 条件 | 目标对应字段 | 目标值 | 若 worker=`httpd_t` | 若 worker=`unconfined_t` |
|---|---|---|---|---|---|
| PwnKit CVE-2021-4034 | Enforcing + `unconfined_t` + polkit < `0.112-26.el7_9.1`（pkexec setuid） | #5 polkit、#2、#3、#6 | UNKNOWN | 阻断（tmp_exec=off）/ 受限 root（on） | 候选（完全 root） |
| PackageKit CVE-2026-41651 | 非特权用户 + PackageKit 已装 + 版本 `1.0.2–1.3.4`（修复 `1.3.5`）+ D-Bus 可激活 + `unconfined_t` | #8、#5 polkit、#2、#3 | UNKNOWN | D-Bus 被 SELinux 拒 | 候选（euid 0） |
| sudo CVE-2021-3156 | `unconfined_t` + sudo < `1.8.23-10.el7_9.1`（lab 未测未修+unconfined 组合） | #5 sudo + changelog | UNKNOWN | 无域转换；不可用 | 仅当版本未修（候选，未测） |
| 内核 3.10 候选（Copy Fail / Fragnesia / Dirty Wrap / Dirty Frag） | lab 3.10.0-1160 模块 ABSENT → 关闭 | #1 kernel、#9 lsmod | UNKNOWN | 同 lab 则关闭 | 同 lab 则关闭 |
| glibc 写原语（136270 / 2961） | lab 2.17-317 无可用写原语 → 关闭 | #5 glibc | UNKNOWN | 同 lab 则关闭 | 同 lab 则关闭 |

## 4. 边界结论

1. 线上 nginx/Go 进程的真实运行身份、SELinux 状态、PackageKit 状态：**全部 UNKNOWN**（无快照，不伪造）。
2. 阶段 II 候选：**0 个被证实适用**；lab 中仅 `unconfined_t` worker 分支能到完全 root（PwnKit，或已装且未修的 PackageKit）。
3. 若实测为 `httpd_t` + Enforcing：**不要复跑** PwnKit / PackageKit / sudo 路径——lab 已否证（`httpd_tmp_exec=off` 阻断、D-Bus AccessDenied、sudo 无域转换且已修）。
4. 若阶段 I 只达到应用层数据访问（工单/消息过滤绕过、空绑定接管、匿名上传等），**PwnKit/PackageKit 没有入口**：它们需要 worker 域内的本地执行，应用层读写不提供。
5. root 链计数：**0**（与快照无关的恒真结论）。`unconfined_t` 只是阶段 II 放大器，不构成远程入口。
6. 目标上未做任何 SUID 创建、PoC 运行、策略/服务/包变更；所有 lab 验证都在 VPS 本地隔离 VM。

## 5. 最小缺失字段清单（必须由主机管理员只读采集）

采集脚本：`phase32b/collect_host_snapshot.sh`（sha256 `bc0f6036…ab5fc543`，纯只读、无网络、无写入/无服务/包/SELinux 变更）。

| # | 字段 | 只读命令 | 判读关键值 | 优先级 |
|---|---|---|---|---|
| 1 | SELinux 状态 | `getenforce` / `cat /sys/fs/selinux/enforce` | `Enforcing` / `Permissive` / `Disabled` | P0 |
| 2 | nginx master/worker SELinux 域 | `ps -eo pid,ppid,user,label,comm,args \| grep '[n]ginx'`；`cat /proc/<pid>/attr/current` | `httpd_t` / `unconfined_t` / 其他（原样记录） | P0 |
| 3 | worker 启动方式 | `systemctl cat nginx`；`systemctl show nginx -p FragmentPath -p ExecStart -p MainPID`；`pm2 list`；面板目录；`rc.local`；cron | 标准 unit vs 面板/手工/rc.local | P0 |
| 4 | `httpd_tmp_exec` | `getsebool httpd_tmp_exec` | `off`（阻断）/ `on`（受限 root） | P0 |
| 5 | polkit 精确版本 + pkexec setuid | `rpm -q --qf '%{VERSION}-%{RELEASE}\n' polkit`；`ls -l /usr/bin/pkexec` | `< 0.112-26.el7_9.1` 且 setuid | P0 |
| 6 | PackageKit 是否安装/版本/服务 | `rpm -q PackageKit`；`systemctl is-enabled packagekit; systemctl is-active packagekit`；`ls /usr/libexec/packagekitd /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf` | 已装且 `1.0.2–1.3.4`（修复 `1.3.5`） | P0 |
| 7 | sudo 精确版本 + changelog | `rpm -q sudo`；`rpm -q --changelog sudo \| grep -c -i CVE-2021-3156` | `< 1.8.23-10.el7_9.1` 未修 | P1 |
| 8 | worker UID/GID/Caps/NoNewPrivs/Seccomp/容器 | `/proc/<pid>/status` 相关行；`/proc/<pid>/cgroup`；`readlink /proc/<pid>/ns/*` | CapEff、NoNewPrivs、Seccomp、是否容器 | P1 |
| 9 | OS / 内核 / glibc 精确版本 | `cat /etc/os-release`；`uname -a`；`rpm -q kernel glibc`；`lsmod` | 是否 3.10.0-1160 + glibc 2.17-317 | P1 |
| 10 | 复核采集完整性 | 文件头尾 `=== PHASE32B_SNAPSHOT_BEGIN/END ===`；返回前人工去除配置中的 token/密钥 | 全 9 段齐全、无脱敏遗漏 | P0 |

**采集要求**：主机管理员在目标主机上以只读身份运行（root 或可读 `/proc`）；不要执行 `setenforce`、`systemctl` 变更、`rpm/yum` 安装、`chmod/chown`、SUID 创建或 PoC；输出文件回传前删除 `nginx -T`/配置里的 token。

## 6. 关联文件

- `phase33_tx_b/REPORT.md` — 完整报告（输入、12 项核验、逐项对比、缺失清单）
- `phase33_tx_b/runtime_snapshot.json` — 机器可读模板（9 项全 UNKNOWN + `lab_baseline` 单列）
- `phase33_tx_b/lpe_compatibility_matrix.json` — PwnKit / PackageKit / sudo / kernel / glibc 兼容矩阵
- `phase32b/collect_host_snapshot.sh`、`phase32b/REPORT.md`、`phase32b/root_boundary_matrix.md` — 只读采集脚本与 PHASE32-B 基线
- `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、`phase10_tx/CVE_GAP_HUNT_20261218.md`、`phase10_tx/REPORT.md` §3.22–§3.29 — lab 证据来源

## 7. UNKNOWN→KNOWN 自动化（PHASE33B-02，2026-12-19）

- 目标 12 项仍为 `UNKNOWN`：工作区/VPS 无目标凭据或快照（已穷尽核查），公网不可观测。
- 新增 `apply_host_snapshot.py`：`python apply_host_snapshot.py <host_snapshot.txt> --label TARGET --update-target` 会把本文件的 A–E 由 UNKNOWN 变为快照实测值并回填 `runtime_snapshot.json`。
- 采集脚本 v2（sha256 `bc0f6036…ab5fc543`）新增 pkexec setuid、PackageKit changelog、worker cgroup/ns/容器探测。
- 已在 VPS 本地 lab VM310 上端到端验证：9/9 段解析 → A=`httpd_t`、B=`Enforcing`、C=`YES`(1.1.10)、D=`NONE_IN_WORKER_DOMAIN`；合成自测 unconfined_t→`CANDIDATES:pwnkit,packagekit`、httpd_t+`tmp_exec=on`→`CONFINED_ROOT_ONLY`、Permissive→`UNKNOWN`（见 `lab_validation/`、`selftest/`，均标 LAB/SYNTHETIC，非目标）。

## 8. v3 采集与 SCTP 外部探测（PHASE33B-03，2026-12-19）

- 采集脚本 v3（sha256 `bc0f6036…ab5fc543`）新增 [10]–[15] 段：SCTP 状态/sysctl、防火墙 proto 132、worker `CAP_NET_RAW`/packet·sctp socket SELinux、userns 限制、运行中 nginx 二进制 provenance、`nginx -T` 过滤；解析器同步支持。
- 外部 SCTP 探测（VPS `nmap -sY` 20 端口，`--max-rate 1`）：20/20 `filtered`，`host-prohibited ttl 56`；目标 echo ttl=56 → 高置信目标主机防火墙 REJECT，外部 SCTP 入口关闭。
- 目标主机侧 P1–P4 字段仍 `UNKNOWN`，待主机管理员只读运行 v3 脚本回传。

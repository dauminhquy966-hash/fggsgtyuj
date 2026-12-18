# PHASE33-TX-B — TX 线上运行时身份与 Stage II 提权条件核验

生成时间：2026-12-18T15:55:00Z（23:55 CST）
目标：`txzxkf.com`（`38.55.99.8`，HK AS42960）
范围：仅 tx 线；不读/不引用 BBR Node/Express/Brotli 材料，不引用 `phase33b/`（bbr 内核评估）
本轮：目标请求 **0**；远程利用 **0**；本地提权 **0**；目标变更 **0**（无 SUID 创建、无 PoC、无策略/服务/包变更）

---

## 1. 结论摘要

| 问题 | 结论 |
|---|---|
| A. 线上 worker 是 `httpd_t` 还是 `unconfined_t`？ | **UNKNOWN**（无主机快照，未推断） |
| B. SELinux 当前状态？ | **UNKNOWN**（无 `getenforce`；`Permissive/Disabled` 也不按 `unconfined_t` 分支处理） |
| C. PackageKit 是否存在且版本命中？ | **UNKNOWN**（无 `rpm -q PackageKit`；命中区间 `1.0.2–1.3.4`，修复 `1.3.5`，发行版回补另核） |
| D. PwnKit、PackageKit 哪个在真实 worker 上具备条件？ | **都未确认**。lab 的完全 root 分支都要求 worker=`unconfined_t`；`httpd_t` + Enforcing 下 PwnKit 被 `httpd_tmp_exec=off` 阻断（`on` 也仅受限 root），PackageKit 被 SELinux D-Bus 拒 |
| E. Stage II 若有候选，Stage I 需提供什么上下文？ | **nginx worker 进程/域内代码执行**（相同 UID/GID、SELinux 域、caps/NoNewPrivs/Seccomp）。应用层数据访问、admin gate、Go/PocketBase 请求处理都不满足 |
| root 链计数 | **0**（与快照无关，未变） |

**边界**：没有授权方主机只读快照，不伪造 snapshot，不把 `UNKNOWN` 写成默认安全配置；不据 SSH banner / nginx 版本 / 端口 / 证书 / 应用响应推断主机内状态。

---

## 2. 输入与核查

### 2.1 已读来源

| 文件 | 用途 |
|---|---|
| `phase32b/collect_host_snapshot.sh` | 只读采集脚本（9 段；sha256 `bc0f603617810a8c693f89d2b0c789ab7027fc224d0f0ec989fce214ab5fc543`） |
| `phase32b/REPORT.md` | 9 项采集命令、判定标准、决策树 |
| `phase32b/runtime_snapshot.json` | PHASE32-B 快照模板（`status=NOT_PROVIDED`，9 项 UNKNOWN + `lab_baseline`） |
| `phase32b/root_boundary_matrix.md` | B1–B11 迁移矩阵；PackageKit 区间已更正为 `1.0.2–1.3.4`（修复 `1.3.5`） |
| `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md` | 4 条端到端候选 + 10 阶段 II 候选 + T1–T5 缺口分类 |
| `phase10_tx/REPORT.md` §3.20–§3.29 | lab VM310 PwnKit / sudo / SELinux / PackageKit 证据 |
| `phase10_tx/CVE_GAP_HUNT_20261218.md` | PackageKit 区间更正、各服务 CVE 缺口排查 |
| `phase33_tx_a/*` | 阶段 I 结论（应用层数据流、无 exec sink、root 链 0） |

### 2.2 主机访问 / 快照核查（2026-12-18T15:54Z）

- 工作区 `recon_20261217/`：`phase32b/runtime_snapshot.json` 为 `NOT_PROVIDED`；无 `host_snapshot_*.txt`。
- 工作区 `.workbuddy/`、VPS `/root`：无授权方回传的主机只读快照。
- `phase33b/` 存在但属于 **bbr 专线**（Debian 内核评估），不是 tx 输入，未引用。
- 结论：**无主机访问权限、无快照** → 本报告只输出模板、兼容矩阵、判定树与最小缺失字段清单。

---

## 3. 必须核验的字段（对应任务要求 3）

| 要求字段 | 快照项 | 当前值 | 只读命令（摘自采集脚本） |
|---|---|---|---|
| `/etc/os-release`、`uname -r` | #1 | UNKNOWN | `cat /etc/os-release; uname -a` |
| nginx master/worker UID/GID/SELinux context | #3/#7 | UNKNOWN | `ps -eo pid,ppid,user,group,label,comm,args \| grep '[n]ginx'`；`/proc/<pid>/status` |
| worker 父进程与启动管理器（systemd/PM2/面板/手工） | #4 | UNKNOWN | `systemctl cat nginx`；`systemctl show nginx -p FragmentPath -p ExecStart -p MainPID`；`pm2 list`；面板目录；`rc.local`；cron |
| SELinux 模式 | #2 | UNKNOWN | `getenforce`；`cat /sys/fs/selinux/enforce` |
| `httpd_tmp_exec` | #6 | UNKNOWN | `getsebool httpd_tmp_exec` |
| polkit 精确 RPM 与补丁 | #5 | UNKNOWN | `rpm -q --qf '%{VERSION}-%{RELEASE}\n' polkit`；`ls -l /usr/bin/pkexec` |
| sudo 精确 RPM 与补丁 | #5 | UNKNOWN | `rpm -q sudo`；`rpm -q --changelog sudo \| grep -c -i CVE-2021-3156` |
| PackageKit 安装/版本/服务激活 | #8 | UNKNOWN | `rpm -q PackageKit`；`systemctl is-enabled/is-active packagekit`；`ls /usr/libexec/packagekitd`；D-Bus 策略文件 |
| PackageKit D-Bus 策略 | #8 | UNKNOWN | `ls -la /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf`；`ps -eo pid,user,label,comm,args \| grep '[p]ackagekitd'` |
| worker caps / NoNewPrivs / Seccomp | #7 | UNKNOWN | `grep -E '^(Uid\|Gid\|Groups\|CapInh\|CapPrm\|CapEff\|CapBnd\|CapAmb\|NoNewPrivs\|Seccomp):' /proc/<pid>/status` |
| 是否容器 / 受限命名空间 | #7/#9 | UNKNOWN | `/proc/<pid>/cgroup`；`readlink /proc/<pid>/ns/*`；`systemd-detect-virt` |
| kernel 版本与模块（3.10 结论迁移） | #1/#9 | UNKNOWN | `uname -r`；`lsmod \| grep -E '^(algif_aead\|algif_skcipher\|espintcp\|tls)'` |

> 全部 12 项 = **UNKNOWN**。不从 OpenSSH 7.4p1 banner 推断 CentOS 7 全环境，不从 nginx 1.20.1 推断构建包/SELinux 域。

---

## 4. lab 结果逐项对比（PwnKit / PackageKit / sudo / 内核 / glibc）

完整机器可读矩阵见 `lpe_compatibility_matrix.json`；迁移规则见 `phase32b/root_boundary_matrix.md`。

| 候选 | 修复/命中边界 | lab 已证分支（VM310，仅参考） | 目标字段 | 目标值 | 目标适用性 |
|---|---|---|---|---|---|
| **PwnKit** CVE-2021-4034 | RHEL7 修复 `polkit-0.112-26.el7_9.1`；lab 未修为 `0.112-26.el7` | `unconfined_t` + 未修 → **完全 root**（读 `/etc/shadow`）；`httpd_t` + `tmp_exec=off` → AVC 阻断；`httpd_t` + `on` → `httpd_t` 受限 root；修复版 → 失败 | #5 polkit/pkexec、#2、#3、#6 | UNKNOWN | **UNKNOWN** |
| **PackageKit** CVE-2026-41651 | 影响 `1.0.2–1.3.4`，修复 `1.3.5`（发行版回补另核） | `unconfined_t` 本地用户 + `PackageKit-1.1.10-2.el7.centos` → euid 0（2/2）；`httpd_t` → D-Bus `AccessDenied`；最小化安装不带 PackageKit | #8、#5 polkit、#2、#3 | UNKNOWN | **UNKNOWN** |
| **sudo** CVE-2021-3156 | RHEL7 修复 `1.8.23-10.el7_9.1`；全更新 7.9 = `_9.3`（已修） | `httpd_t` → 无 type_transition，`/run/sudo/ts` 拒绝，且 lab 已修（双不成立）；`unconfined_t` + 未修 → lab **未测** | #5 sudo + changelog | UNKNOWN | **UNKNOWN** |
| 内核 3.10 候选（Copy Fail / Fragnesia / Dirty Wrap / Dirty Frag） | 引入版本 4.x+；3.10 无 kTLS/无 `algif_aead` 等 | 3.10.0-1160 模块 ABSENT → 关闭 | #1、#9 | UNKNOWN | **UNKNOWN**（同 lab 则关闭） |
| glibc 写原语（136270 / 2961） | lab `glibc-2.17-317` 无 `%n` sink、越界被 8B 余量吸收 | 无可用写原语 → 关闭 | #5 glibc | UNKNOWN | **UNKNOWN**（同 lab 则关闭） |

**不匹配说明（为何不能直接说“不适用”）**：以上所有“不适用/关闭”都只在 lab 的具体值（`httpd_t`、`Enforcing`、`httpd_tmp_exec=off`、`3.10.0-1160`、`glibc 2.17-317`、`sudo _9.3`、polkit 未修/已修）下成立；目标对应值全部缺失，所以目标侧既不能写“适用”，也不能写“不适用”，只能 `UNKNOWN`。

**若快照显示 `httpd_t` + Enforcing**：PwnKit、PackageKit、sudo 三条路径已被 lab 否证，**不再复跑**；仅记录 `httpd_tmp_exec` 是否 on（on 也只是受限 root）。

**若快照显示 `unconfined_t`**：PwnKit 在 polkit 未修时具备完全 root 条件；PackageKit 需已安装且版本在 `1.0.2–1.3.4` 且无回补；sudo 需 `< 1.8.23-10.el7_9.1`（未测）。

---

## 5. 判定逻辑与边界

1. **判定顺序**：`#2 getenforce` → `#3 worker context` → `#6 httpd_tmp_exec` → `#5 polkit/sudo` → `#8 PackageKit` → `#7 caps/NoNewPrivs/Seccomp`。任一缺失则下游为 UNKNOWN。
2. **`Permissive/Disabled` 不映射到 `unconfined_t` 分支**：lab 未测该组合，保持 UNKNOWN。
3. **其他 SELinux 域**（如 `nginx_t`、自定义域）原样记录、单独评估，不映射到任一 lab 分支。
4. **阶段 I → 阶段 II 的接口**：阶段 II 所有候选都要求**worker 域内**代码执行。阶段 I 若只是应用层数据读写（工单/消息过滤绕过、空绑定接管、匿名上传、admin gate 泄露等），不产生本地进程上下文，**PwnKit/PackageKit 无入口**。
5. **当前阶段 I 状态**（来自 `phase33_tx_a`）：无匿名/已认证远程 exec 入口；唯一 lab 已证 worker 级原语为 nginx 内存破坏 RCE（PoolSlip×Rift），线上 4 个触发条件全不命中。
6. **恒真结论**：root 链 = **0**；`unconfined_t` 即使成立也只是阶段 II 放大器，不把 root 链从 0 变 1。

---

## 6. 最小缺失字段清单（必须由主机管理员只读采集）

| 优先级 | 字段 | 采集命令 | 判读 |
|---|---|---|---|
| P0 | SELinux 模式 | `getenforce` | Enforcing / Permissive / Disabled |
| P0 | nginx master/worker context | `ps -eo pid,ppid,user,label,comm,args \| grep '[n]ginx'`；`cat /proc/<pid>/attr/current` | `httpd_t` / `unconfined_t` / 其他 |
| P0 | 启动管理器 | `systemctl cat nginx`；`systemctl show nginx -p FragmentPath -p ExecStart`；`pm2 list`；面板目录；`rc.local`；cron | 标准 unit vs 面板/手工 |
| P0 | `httpd_tmp_exec` | `getsebool httpd_tmp_exec` | off / on |
| P0 | polkit 版本 + pkexec setuid | `rpm -q polkit`；`ls -l /usr/bin/pkexec` | `< 0.112-26.el7_9.1` 且 setuid |
| P0 | PackageKit 状态 | `rpm -q PackageKit`；`systemctl is-enabled/is-active packagekit`；D-Bus 策略文件；`packagekitd` 进程 | 已装且 `1.0.2–1.3.4` |
| P1 | sudo 版本 + changelog | `rpm -q sudo`；`rpm -q --changelog sudo \| grep -c -i CVE-2021-3156` | `< 1.8.23-10.el7_9.1` 未修 |
| P1 | worker UID/GID/Caps/NoNewPrivs/Seccomp/容器 | `/proc/<pid>/status`、`/proc/<pid>/cgroup`、`/proc/<pid>/ns/*` | 是否受限、是否容器 |
| P1 | OS / kernel / glibc | `cat /etc/os-release`；`uname -a`；`rpm -q kernel glibc`；`lsmod` | 是否 3.10.0-1160 / 2.17-317 |
| P0 | 采集完整性 | 使用 `phase32b/collect_host_snapshot.sh`，确认 `BEGIN/END` 齐全，回传前去除 token | 全 9 段 |

**只读约束**：采集时不得执行 `setenforce`、`systemctl start/stop/restart`、`rpm/yum install/remove`、`chmod/chown`、`semanage`、SUID 创建、PoC 运行；脚本无网络调用、无文件写入（除重定向输出）。

---

## 7. 交付物

| 文件 | 内容 |
|---|---|
| `phase33_tx_b/REPORT.md` | 本报告 |
| `phase33_tx_b/runtime_snapshot.json` | 9 项模板（全 UNKNOWN）+ `host_access` + `lab_baseline`（`LAB_VM310_NOT_TARGET`）+ `derived` |
| `phase33_tx_b/lpe_compatibility_matrix.json` | 5 个 LPE 行：条件、lab 分支、目标字段、判定、Stage I 要求 |
| `phase33_tx_b/root_boundary_decision.md` | A–E 回答、判定树、边界结论、最小缺失字段清单 |

## 8. 红线遵守

- 未对目标发起任何请求（HTTP/SSH/端口）；未尝试远程利用；未在目标上运行 PoC 或创建 SUID；未修改目标 SELinux 策略、服务或包。
- 未伪造 snapshot；未把 `UNKNOWN` 写成安全默认配置；未从 banner/版本/端口/证书/应用响应推断主机内状态。
- 未引用 bbr 专线材料。

## 9. UNKNOWN→KNOWN 自动化与验证（PHASE33B-02，2026-12-19 00:03–00:12 CST，目标零请求）

### 9.1 目标侧结论：仍为 UNKNOWN（原因）

- 穷尽核查目标访问材料：工作区无目标 SSH key/口令/快照（`~/.ssh/config`、`known_hosts`、`recon_20261217/**`）；VPS `/root`、`/root/.ssh`、`/tmp` 无目标凭据或快照；VPS `known_hosts` 不含 `38.55.99.8`。
- 12 项主机字段（SELinux 模式、worker 域、`httpd_tmp_exec`、polkit/sudo/PackageKit/kernel/glibc 版本、worker caps、启动方式、容器）在无主机访问时**无法从公网观测**；SSH banner / nginx 版本 / 端口 / 证书 / 应用响应均不能推出，按规则禁止推断。
- 因此目标侧不填任何伪造值；以下自动化保证“拿到快照即全部 known”。

### 9.2 自动化链路

1. `phase32b/collect_host_snapshot.sh`（v2，sha256 `bc0f603617810a8c693f89d2b0c789ab7027fc224d0f0ec989fce214ab5fc543`）：只读 9 段；新增 `ls -l /usr/bin/pkexec`（setuid 判定）、`rpm -q --changelog PackageKit | grep -c CVE-2026-41651`（回补判定）、worker `cgroup`/`ns`、`systemd-detect-virt`、`/proc/1/cgroup`（容器/命名空间判定）；无写、无服务/包/SELinux 变更、无网络。
2. `phase33_tx_b/apply_host_snapshot.py`：解析 9 段 → 结构化 known 值；按判定树输出 A–E；`--label TARGET --update-target` 时回填 `phase33_tx_b/runtime_snapshot.json`（`snapshot.status=PROVIDED`、写 sha256/时间/来源、清掉对应 `unknowns`）。
   输出：`snapshot_parsed.json`、`decision_result.json`、`decision_result.md`。
3. 用法：`python phase33_tx_b/apply_host_snapshot.py <host_snapshot.txt> --label TARGET --update-target`

### 9.3 端到端验证（VPS 本地 lab VM310，LAB_VM310_NOT_TARGET，非目标）

在 VPS 上启动 PH10 的 CentOS 7.9 / 3.10.0-1160 VM310（SELinux Enforcing），把 v2 采集脚本拷入以 root 运行，输出 `phase33_tx_b/lab_validation/lab310_host_snapshot_20261219.txt`（sha256 `8609cc8697da15a8…`），再由 `apply_host_snapshot.py` 解析：

| 字段 | 解析结果（lab，非目标） |
|---|---|
| 段完整性 | 1–9 全部命中，missing=[] |
| OS / 内核 | `CentOS Linux release 7.9.2009 (Core)` / `3.10.0-1160.el7.x86_64` |
| SELinux | `Enforcing`（getenforce + sysfs + sestatus 三处一致） |
| master/worker 域 | master `system_u:system_r:httpd_t:s0`；worker×2 同；父进程 `systemd`（`init_t`） |
| 启动 | `FragmentPath=/usr/lib/systemd/system/nginx.service`，`UnitFileState=enabled`，`pm2_present=false`，无面板路径，rc.local 无 nginx |
| 组件 | polkit `0.112-26.el7`（pkexec setuid=True，vulnerable=True）、sudo `1.8.23-10.el7_9.3`（fixed）、PackageKit `1.1.10-2.el7.centos`（in_range=True，changelog CVE-2026-41651=0）、glibc `2.17-326.el7_9.3`、nginx `1.20.1-1.el7.ngx` |
| `httpd_tmp_exec` | `off` |
| worker 运行时 | uid/gid 997/995，`CapEff=0`，NoNewPrivs=0，Seccomp=0，in_container=false，virt=kvm |
| PackageKit 服务 | enabled=`static`，active=`unknown`（inactive/dead），daemon 与 D-Bus 策略文件存在 |
| **判定** | **A=httpd_t，B=Enforcing，C=YES(1.1.10 命中区间)，D=NONE_IN_WORKER_DOMAIN**（PwnKit `BLOCKED_AVC`、PackageKit `BLOCKED_SELINUX_DBUS`、sudo `NOT_APPLICABLE_HTTPD_T`） |

与 lab 实证（PH10-VM310-03/04、PH10-VM310-HTTPD-01）逐条一致，证明“采集→解析→判定”链路可用。

### 9.4 合成自测（验证未走到的分支）

以 lab 快照为底稿构造 3 个合成快照（`phase33_tx_b/selftest/`，明确标 `SYNTHETIC_NOT_TARGET`）：

| 合成条件 | 预期 | 实际 |
|---|---|---|
| worker=`unconfined_t` + 其余同 lab | PwnKit/PackageKit 候选 | `CANDIDATES:pwnkit,packagekit` |
| `httpd_t` + `httpd_tmp_exec=on` | 仅受限 root | `CONFINED_ROOT_ONLY` |
| `Permissive` | 不按 unconfined 分支，UNKNOWN | `UNKNOWN` |

全部符合预期。lab VM 验证后已 `poweroff`，qemu 进程退出。

### 9.5 下一步（唯一能让目标 UNKNOWN→KNOWN 的动作）

主机管理员在目标主机只读运行 `bash collect_host_snapshot.sh > host_snapshot_$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1`（回传前人工去除配置 token），回传后在本地执行 `python phase33_tx_b/apply_host_snapshot.py host_snapshot_*.txt --label TARGET --update-target`。

## 10. 采集脚本 v3 补缺口 + SCTP 协议 132 外部暴露（PHASE33B-03，2026-12-19 00:55–01:20 CST，目标只读 SCTP 探测 1 次）

### 10.1 脚本缺口修复（collector v3，sha256 `bc0f603617810a8c693f89d2b0c789ab7027fc224d0f0ec989fce214ab5fc543`）

| 段 | 新增内容 | 用途 |
|---|---|---|
| [10] sctp_state | `/proc/modules` 中 sctp、`/sys/module/sctp`、`/proc/net/sctp/{eps,assocs,remaddr}`、`/proc/net/protocols`、`ss -A sctp -a`、`sysctl -a \| grep ^net.sctp.`（含 `addip_enable`、`auth_enable`） | SCTP 是否加载/监听/关联/协议能力 |
| [11] firewall_proto132 | `iptables -S`、`ip6tables -S`、`iptables -S \| grep -iE 'sctp\|132'`、`nft list ruleset`、`firewall-cmd --state/--list-all`、`ufw status`、`/etc/sysconfig/iptables*`、`/etc/firewalld` 命中 | 外部/主机防火墙是否放行 IP 协议 132 |
| [12] worker_net_caps | 每个 nginx pid 的 `CapEff`/`CapBnd` 位 13（`CAP_NET_RAW`）解码、`getcap`/`getpcaps`、`getsebool -a`（packet/sctp/net_raw/netlink）、`sesearch --allow -s httpd_t -c packet_socket/sctp_socket/netlink_socket`、`/proc/net/packet` | worker 是否具 `CAP_NET_RAW`、SELinux 是否允许创建 packet/sctp socket |
| [13] userns_limits | `user.max_user_namespaces`、`kernel.unprivileged_userns_clone`、各 namespace 上限、`dmesg_restrict/kptr_restrict/perf_event_paranoid/yama.ptrace_scope`、sysctl.conf 覆盖 | 用户命名空间限制 |
| [14] running_nginx_binary | `/proc/<master>/exe`（含 `(deleted)` 检测）、cmdline、sha256/md5、`rpm -qf` 与 `%{BUILDHOST}/%{BUILDTIME}/%{VENDOR}/%{PACKAGER}`、`rpm -Vf`、`rpm -q nginx`、changelog 头 40 行与 CVE-2026-123633/42945/9256 计数、运行中二进制 `-V`/`-v`、`which nginx` 与 `/usr/sbin/nginx` sha256 对比 | 保证版本/编译参数对应**当前运行的 master**，识别替换/手工启动/旧进程未重启 |
| [15] nginx_effective_config | `nginx -T` 行数与过滤后的 `listen/server_name/location/proxy_pass/include/ssl/root/alias/upstream` 行、api location/proxy 行、include 文件列表 | 核实 `/api` 实际代理配置 |

- 解析器 `apply_host_snapshot.py` 同步支持 10–15 段（多位数段号、worker 统计排除 master、sesearch 判定 `RULE_WITH_CREATE`/`RULE_NO_CREATE`、`v3_sections_missing`）；`--update-target` 会把 `extended_checks` 与 `stage1_priority_notes` 写入 `runtime_snapshot.json`。
- lab VM310 v3 验证（15/15 段，`phase33_tx_b/lab_validation/v3/`）：SCTP 未加载（`addip_enable=NOT_LOADED`）；firewalld active、无 sctp 规则；worker(881/882) `CapEff=0` → `cap_net_raw_eff=false`（master 876 为 true，已排除）；`sesearch` packet_socket/sctp_socket 仅 `allow daemon init_t : ... {ioctl read write getattr getopt setopt}` 无 `create` → `RULE_NO_CREATE`；`user.max_user_namespaces=0`；运行二进制与包一致（`nginx-1.20.1-1.el7.ngx`，buildhost `ip-10-1-17-17.eu-central-1.compute.internal`，BUILDTIME 1621950035，changelog CVE 计数 0）；`nginx -T` 181 行、仅默认 server 80、无 `/api` proxy_pass。VM 已 poweroff。

### 10.2 第一优先：SCTP 协议 132 外部暴露（VPS 单出口只读探测）

- 命令：`nmap -sY -Pn -n -p 80,443,2083,8443,3868,2904,2905,2944,2945,36412,38412,5060,5061,8000,8080,9000,10000,3000,3001,6379 --max-rate 1 --max-retries 1 --reason 38.55.99.8`
- 结果（`phase33_tx_b/evidence/sctp_probe_20261219.txt`）：**20/20 `filtered`，REASON 全部 `host-prohibited ttl 56`**；目标 ICMP echo reply `ttl=56` → 拒绝报文与目标同跳数，高置信来自目标主机防火墙（与 CentOS 7 firewalld 默认 `-A INPUT -j REJECT --reject-with icmp-host-prohibited` 形态一致）。
- 判定：从 VPS 出口看，**目标未暴露可达的 SCTP 服务**（探测端口全被管理性拒绝）；无法区分「SCTP 模块未加载」与「已加载但被防火墙 REJECT」——需主机侧 v3 快照 [10][11] 才能 known。
- 影响：SCTP 外部入口线（优先级 1）在当前外部视角下**关闭**；不能绕开 HTTP/Go/PocketBase 入口研究。

### 10.3 新路线优先级与当前状态

| 优先级 | 方向 | 外部已知 | 主机侧待核（v3 段） |
|---|---|---|---|
| P1 | SCTP 132 暴露 | 20 端口 filtered(host-prohibited, ttl 56) → 外部关闭 | [10] loaded/listeners/addip_enable；[11] 防火墙规则 |
| P2 | nginx 1.20.1 回补 + `/api` 代理 | 外部 `Server: nginx/1.20.1`；`/api` → Go 网关（已证） | [14] rpm 包/changelog/buildhost/`-V`、运行二进制与包一致性；[15] `nginx -T` 的 `/api` location |
| P3 | worker SCTP / packet socket | — | [12] `CapEff` bit13、sesearch `create`、`/proc/net/packet`；[13] userns |
| P4 | PwnKit | — | [2][3][5][6]：Enforcing + `unconfined_t` + polkit < `0.112-26.el7_9.1` + pkexec setuid |

### 10.4 判定未变

root 链 = **0**；目标主机字段仍 `UNKNOWN`（无快照）；外部 SCTP 探测不改变 root 链计数。


### 10.5 PHASE33B-05/06：PB superuser 提权面 lab 复核 + 匿名埋点补测 + nginx 2026 公告复扫（2026-12-19）

**10.5.1 PB superuser → 文件写/执行（lab，0.35.0，VPS 本地 127.0.0.1:8090，目标零请求）**

- 脚本 `pb_superuser_escalation_lab.py`，证据 `evidence/pb_superuser_escalation_lab_20261219.{md,raw.txt}`。
- 结果：`auth-refresh` 200；settings 可写（字段仅 smtp/s3/backups.cron/meta/rateLimits/logs/batch/trustedProxy，无命令钩子）；备份名须匹配 `^[A-Za-z0-9_]+\.zip$` 且 ≤150 字符，`../`、`a/b`、NUL 全 400；备份下载带 superuser 头仍 403；restore 204 但 zip 为 PB 自产（仅 `data.db`/`auxiliary.db`/`types.d.ts`，不含 storage）；file 字段上传 `../../../../tmp/x` 与 `..\..\..\..\tmp\x` 均被改名并限制在 `pb_data/storage/<collection>/`（`/tmp` 无落盘，删 collection 后目录清理）；view 查询 `ATTACH`/多语句/`sqlite_master`/`DROP` 全 400（`validation_invalid_view_query`）。
- 判定：**0.35 下 superuser 无→任意文件写/命令执行/SQL 任意语句路径**。PH33B-04 的编码绕过入口即使拿到 superuser 也换不到 root，该面封闭。

**10.5.2 匿名埋点补测（目标 4 请求）**

- `POST /api/rcs/app/hit` `{"platform":"probe33b","ticket":"","app_key":"webex"}` → 200 12B `{"ok":true}`；体为 `notjson` 同样 200 `{"ok":true}`（fire-and-forget，无校验回显）。
- `POST /api/rcs/meet/hit` `{}` → 200 13B `{"ok":false}`。
- 判定：匿名可调，仅计数语义，无数据返回、无注入面；`app/hit` 可匿名刷计数（低危）。61 端点矩阵匿名面补齐。

**10.5.3 nginx 2026 公告复扫（41 条）**

- 适用 1.20.1 的 RCE/内存破坏类全部配置门控：137663（discarding body 时子请求 UAF，需 auth_request/ssi/mirror/addition）、9256 与 42945（rewrite）、42533（map+regex）、42055（grpc/proxy_v2）、15176/125283（alias 组合）、48142/42934（charset）、27654（dav，非默认编译）、27784/32647/141138（mp4，非默认编译）、123634（resolver）、56434（ssi）、60005（slice）、97205（aio）。
- 无配置前提的仅 DoS（141128 TLS1.3 keepalive 段错误、118899 TLS1.3 请求体死循环、132779 ssl_early_data CPU）与 mail smtp（1642，目标无 mail 端口）。
- 判定：**无新的无条件 Stage I 原语**；RCE 类仍被 T4/T5（无 root 拿不到 `nginx -T`）阻断。root 链 0。

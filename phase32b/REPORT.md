# PHASE32-B — TX nginx Worker SELinux Runtime Profile

- 目标：`txzxkf.com` → `38.55.99.8`
- 生成时间：2026-12-18T14:45:00Z（22:45 CST）
- 输入：授权方提供的主机只读快照（**未提供**）
- 本轮动作：目标请求 **0**；远程漏洞利用 **0**；本地提权 **0**；仅本地文件分析与文档生成
- 交付物：`phase32b/REPORT.md`（本文件）、`phase32b/runtime_snapshot.json`、`phase32b/root_boundary_matrix.md`、`phase32b/collect_host_snapshot.sh`

## 0. 结论摘要

1. **授权方主机只读快照未提供。** 工作区 `recon_20261217/`、`.workbuddy/` 与 VPS `/root` 于 2026-12-18T14:35Z 核查，无 `phase32b` 输入文件、无 `host_snapshot*`、无 `os-release`/`getenforce` 输出。按任务规则（“只使用授权方提供的主机只读快照”），**9 个目标项全部为 `UNKNOWN`**，`runtime_snapshot.json` 已按模板落盘，无一项被猜测填充。
2. **目标是否具备实验室验证的 nginx `unconfined_t` 启动条件：`UNKNOWN`。** 该判定需要 `getenforce`（项 2）+ nginx master/worker 的 `/proc/<pid>/attr/current`（项 3）+ 启动管理方式（项 4）三者；三者均缺。
3. **不根据 SSH banner（OpenSSH_7.4p1）或 nginx 版本（1.20.1）推断 SELinux 域。** 本轮未做任何此类推断，`root_boundary_matrix.md` §3 列明禁止推断清单。
4. **与快照无关的恒真结论**：root 链 **0**；`unconfined_t` 只是阶段 II 放大器，不构成远程入口（4 条端到端候选全缺 T1/T2/T5 条件）。确认 `unconfined_t` 不会让 root 链从 0 变 1。
5. **补齐方式**：操作者在目标主机执行 `bash collect_host_snapshot.sh`（纯只读，无写/无服务变更/无网络），回传输出，即可把 `runtime_snapshot.json` 的全部 `UNKNOWN` 替换为实测值并按 §6 决策树得出 YES/NO。

## 1. 范围、输入与红线

| 项 | 内容 |
|---|---|
| 范围 | 仅 tx 线 `txzxkf.com` / `38.55.99.8` 的主机运行态画像（SELinux 域、启动方式、组件版本、worker 权限） |
| 允许输入 | 授权方提供的主机只读快照（文本/JSON） |
| 禁止动作 | 对目标发起任何网络请求；任何远程漏洞利用；任何本地提权尝试；把实验室值当作目标值 |
| 未知项规则 | 无快照证据的字段保持 `UNKNOWN`；不得由 banner / nginx 版本 / 证书 / 端口 / 应用响应推断 |
| 本轮实际动作 | 0 次目标请求；0 次利用；仅本地读 `phase10_tx` 证据 + 写 `phase32b/` 文档 |

## 2. 快照接收状态（为何全部 UNKNOWN）

| 核查位置 | 结果 |
|---|---|
| `recon_20261217/`（工作区） | 无 `phase32b/` 输入；无 `host_snapshot*` / `runtime_snapshot*` 文件 |
| `.workbuddy/`（工作区） | 仅记忆日志，无主机输出 |
| VPS `104.248.156.75:/root`（2026-12-18T14:35Z `ls -lat` + `find -iname '*snapshot*' -o -iname '*phase32*'`） | 无快照文件 |
| 会话附件 | 无 |

结论：`snapshot.status = NOT_PROVIDED`，`source = null`，`collected_at_utc = null`。**在快照到达之前，任何目标字段的“确认”都是伪造，不做。**

## 3. 逐项采集与判定标准（9 项）

> 每项的只读命令均在 `collect_host_snapshot.sh` 中按编号输出；`[只读]` 表示命令不写文件、不改配置、不改服务、不联网。

### 3.1 项 1 — `/etc/os-release` 与 `uname -a`
- 命令：`cat /etc/os-release`；`cat /etc/centos-release 2>/dev/null; cat /etc/redhat-release 2>/dev/null`；`uname -a`
- 记录字段：`os_release`、`centos_release`、`uname`、`kernel_release`、`arch`
- 判定：只记录字面值。**不得**因历史推断写成 “CentOS 7.9 / 3.10.0-1160”；若实测不同（如 Rocky/Alma/更新 kernel），以实测为准并重评 B9/B10。

### 3.2 项 2 — `getenforce`
- 命令：`getenforce`；`cat /sys/fs/selinux/enforce`；`sestatus | head -20`
- 接受值：`Enforcing` / `Permissive` / `Disabled`
- 判定：`Enforcing` → 进入 §6 的 SELinux 分支；`Permissive`/`Disabled` → 不适用 `unconfined_t` 判定，lab 未测该形态全链，标 `UNKNOWN`（见矩阵 B6 行）。

### 3.3 项 3 — nginx master/worker 实际 SELinux context
- 命令：`ps -eo pid,ppid,user,group,label,comm,args | grep -E '[n]ginx'`；`for p in $(pgrep -x nginx); do echo "pid=$p ctx=$(cat /proc/$p/attr/current)"; done`；父进程：`mp=$(pgrep -o -x nginx); pp=$(ps -o ppid= -p $mp | tr -d ' '); cat /proc/$pp/comm; cat /proc/$pp/attr/current`
- 判定值：
  - `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`（或任何 `unconfined_t`）→ **实验室 E2/E3 启动条件 PRESENT**
  - `system_u:system_r:httpd_t:s0` → 实验室 E1/E1c systemd 形态（受限）
  - 其他域（如 `nginx_t`、`container_t`）→ 原样记录，**不得**映射到 lab 两分支，单独评估
- 同时记录 master 的父进程 comm/context（判断是 `systemd` 还是面板/脚本/`rc.local`）。

### 3.4 项 4 — 启动管理方式（systemd unit / PM2 / 其他）
- 命令：`systemctl cat nginx`；`systemctl show nginx -p FragmentPath -p DropInPaths -p UnitFileState -p ActiveState -p Type -p User -p Group -p ExecStart -p MainPID`；`systemctl is-enabled nginx; systemctl is-active nginx`；`which pm2; pm2 list`；`ls -d /www/server/panel /usr/local/bt /opt/bt /usr/local/nginx`；`ls -la /etc/init.d/ | grep -i nginx`；`cat /etc/rc.local; crontab -l`
- 判定：标准 `nginx.service`（`ExecStart=/usr/sbin/nginx`，`Type=forking` 或 `notify`）→ 对应 lab systemd 分支；`pm2`/面板/`rc.local`/手工 → 对应 lab 手工启动分支（unconfined_t 的可能性来源，但**仍需项 3 实测确认**，不能仅凭启动方式断言）。

### 3.5 项 5 — polkit / sudo / PackageKit / kernel / glibc 精确版本
- 命令：`rpm -q --qf '%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n' polkit sudo PackageKit kernel glibc nginx openssl`；`pkexec --version`；`sudo -V | head -1`；`nginx -v`；`rpm -q --changelog sudo | grep -c -i CVE-2021-3156`
- 判定：
  - polkit：lab 为 `0.112-26.el7`（PwnKit 未修）。目标若 ≥ 修复版（`0.112-26.el7_9.1` 或更新）→ PwnKit 关闭。
  - sudo：基础 `1.8.23-10.el7` 未修；修复版 `1.8.23-10.el7_9.1`；lab 全更新 `1.8.23-10.el7_9.3`（已修）。目标 `< 1.8.23-10.el7_9.1` 且 `unconfined_t` → 候选（lab 未测，UNKNOWN）；`httpd_t` → 不可用。
  - PackageKit：lab 为 `1.1.10-2.el7.centos`；目标未装或已修 → B7 关闭。
  - kernel/glibc：决定 B9/B10 是否迁移。

### 3.6 项 6 — `httpd_tmp_exec` 当前值
- 命令：`getsebool httpd_tmp_exec`；`sestatus -b | grep httpd_tmp_exec`；`cat /sys/fs/selinux/booleans/httpd_tmp_exec`
- 判定：`off` → 与 lab 默认一致（B2 阻断）；`on` → B3（受限 root，仍非完全 root）；无 SELinux → 不适用。

### 3.7 项 7 — nginx worker UID/GID 与 capability
- 命令：`for p in $(pgrep -x nginx); do grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/$p/status; done`；`grep -nE '^[[:space:]]*(user|worker_processes|worker_connections)' /etc/nginx/nginx.conf`
- 记录：master/worker 的 UID/GID、附加组、五个 Cap 位图、NoNewPrivs、Seccomp 模式、`user` 指令。
- 判定：仅记录事实。lab 为 worker `nginx` uid 997、master root；目标 UID 若不同，不改变 SELinux 域结论，但影响“worker 域文件写权限”类后续评估。

### 3.8 项 8 — PackageKit 是否安装、服务是否启用
- 命令：`rpm -q PackageKit`；`systemctl is-enabled packagekit; systemctl is-active packagekit`；`ls -la /usr/libexec/packagekitd`；`ls -la /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf`
- 判定：`未安装` → B7 关闭；`已安装 + enabled/activatable + 未修版本 + unconfined_t` → B7 可用；`httpd_t` → 不可达（B4）。

### 3.9 项 9 — 实验室结论迁移判定
见 §5 与 `root_boundary_matrix.md`（逐行给出“决定字段 → 迁移规则 → 状态”）。

## 4. 实验室基线（CentOS 7.9 VM310，**LAB_VM310_NOT_TARGET**）

来源：`phase10_tx/c7lab/evidence/vm310_centos7_defaults.txt`、`vm310_centos7_selinux_nginx_e1c.txt`、`vm310_centos7_selinux_nginx_manual.txt`、`phase10_tx/evidence/vm310_httpd_reach_20261218.txt`、`phase10_tx/evidence/pkgkit_lpe_vm310_20261218.txt`。

| 字段 | 实验室值（仅基线，不得填入目标） |
|---|---|
| OS | CentOS Linux release 7.9.2009 (Core) |
| kernel | 3.10.0-1160.el7.x86_64 #1 SMP Mon Oct 19 16:18:59 UTC 2020 |
| glibc | glibc-2.17-317.el7.x86_64 |
| openssl | openssl-1.0.2k-19.el7.x86_64 |
| systemd | systemd-219-78.el7.x86_64 |
| SELinux | Enforcing（cmdline `selinux=1 enforcing=1`），`httpd_tmp_exec=off` |
| nginx | nginx-1.20.1-1.el7.ngx.x86_64（nginx.org EL7 RPM，lab 安装） |
| polkit | polkit-0.112-26.el7.x86_64 |
| sudo | sudo-1.8.23-10.el7_9.3.x86_64（全更新 7.9，CVE-2021-3156 已修） |
| PackageKit | PackageKit-1.1.10-2.el7.centos.x86_64（最小化 ISO 未装，PH10-VM310-PKGKIT-01 从 vault 安装） |
| systemd 启动形态 | master `root system_u:system_r:httpd_t:s0`；worker `nginx(997) system_u:system_r:httpd_t:s0` |
| 手工 root 启动形态 | master/worker 全部 `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023` |
| 内核模块 | `algif_aead`/`algif_skcipher`/`espintcp`/`tls` ABSENT；`sctp`/`esp4`/`esp6` 存在 |

## 5. 可迁移 / 不可迁移结论

### 5.1 可迁移（附条件，条件字段全部 UNKNOWN → 当前均为 UNKNOWN）

| 结论 | 迁移条件（全部满足才迁移） |
|---|---|
| systemd 启动 → nginx 为 `httpd_t`，`httpd_tmp_exec=off` → worker 域 PwnKit 被 AVC 阻断 | #2=Enforcing、#3=`httpd_t`、#4=标准 `nginx.service`、#6=`off` |
| `httpd_t` 下 PackageKit D-Bus 不可达、sudo 无域转换（仅受限 root） | #2=Enforcing、#3=`httpd_t` |
| `httpd_tmp_exec=on` 时 PwnKit 只得受限 root（`httpd_t` uid 0，读不了 `/etc/shadow`） | #2=Enforcing、#3=`httpd_t`、#6=`on` |
| 手工/非 systemd 启动 → nginx `unconfined_t`；worker 域 PwnKit → 完全 root（读 `/etc/shadow`） | #2=Enforcing、#3=`unconfined_t` |
| `unconfined_t` + PackageKit 未修版本 → D-Bus `InstallFiles` 同事务 → euid 0（2/2） | #2=Enforcing、#3=`unconfined_t`、#8=已安装且未修、#5 polkit 未修 |
| sudo 版本分界（`<1.8.23-10.el7_9.1` 未修 / `≥` 已修） | #5 实测版本 + changelog 计数 |
| kernel 3.10 无 `algif_aead`/`algif_skcipher`/`espintcp`/`tls` → Copy Fail/Fragnesia/Dirty Wrap/Dirty Frag 关闭 | #1 kernel=3.10.0-1160 且模块实测 ABSENT |
| glibc 2.17-317 → CVE-2026-136270 无 `%n`、CVE-2024-2961 被 8 B slack 吸收 | #5 glibc=2.17-317.el7 |

### 5.2 不可迁移（任何情况下不得使用）

| 不可迁移项 | 原因 |
|---|---|
| 实验室 VM 的 OS/kernel/glibc/polkit/sudo/PackageKit/nginx 版本 | 目标是独立主机，版本必须实测（`uname`/`rpm -q`） |
| 实验室 `httpd_t` 或 `unconfined_t` 的域结论 | 目标启动方式未知；域由 `ps -eo label` 实测决定，**不能由 nginx 版本/SSH banner/面板推测** |
| 实验室 `httpd_tmp_exec=off` | 目标 boolean 值未知，必须 `getsebool` |
| 实验室 worker uid 997 / 组 / capability | 目标 UID/GID/Cap 未知，必须读 `/proc/<pid>/status` |
| 实验室“手工启动 = unconfined_t”的经验 | 只说明可能性，不证明目标非 systemd；需项 3+4 实测 |
| 实验室 PackageKit 2/2 root 结论 | 仅在 `unconfined_t` + 已装未修时成立；目标两字段均 UNKNOWN |
| 实验室 sudo 已修（7.9.3） | 目标可能停在基础版或未更新 |
| 任何“目标就是 CentOS 7.9 / 3.10”的历史推断 | 历史推断不构成快照证据 |

## 6. 决策树（快照到达后填表）

```
输入: #2 getenforce, #3 master/worker ctx, #4 launch mgr, #6 httpd_tmp_exec
if #2 == Disabled or Permissive:      -> unconfined_t_condition = N/A(UNKNOWN; lab 未测)
elif #2 == Enforcing:
    if #3 worker ctx contains unconfined_t:
        -> unconfined_t_condition = PRESENT
           stage_II = PwnKit(完全root) + PackageKit(若#8已装未修) + sudo(若#5<修复版,lab未测)
    elif #3 worker ctx == system_u:system_r:httpd_t:s0:
        if #6 == off: -> unconfined_t_condition = ABSENT; stage_II = 无可用 LPE
        if #6 == on:  -> unconfined_t_condition = PARTIAL; stage_II = 仅 httpd_t 受限 root
    else: -> unconfined_t_condition = UNKNOWN(其他域, 单独评估)
else: -> UNKNOWN
无论结果如何: root_chain_count = 0（B11，远程入口原语仍为 0）
```

## 7. 未知项清单（UNKNOWN）

| # | 字段 | 当前值 | 填充方式 |
|---|---|---|---|
| 1 | `os_release` / `uname` / `kernel_release` | UNKNOWN | `collect_host_snapshot.sh` §1 |
| 2 | `getenforce` / `sysfs_enforce` | UNKNOWN | §2 |
| 3 | master/worker context、父进程 | UNKNOWN | §3 |
| 4 | systemd unit / PM2 / 面板 / rc.local / cron | UNKNOWN | §4 |
| 5 | polkit / sudo / PackageKit / kernel / glibc / nginx / openssl 版本 + sudo changelog 计数 | UNKNOWN | §5 |
| 6 | `httpd_tmp_exec` | UNKNOWN | §6 |
| 7 | worker UID/GID/Groups/Cap×5/NoNewPrivs/Seccomp、`user` 指令 | UNKNOWN | §7 |
| 8 | PackageKit 安装/启用/激活/daemon/policy | UNKNOWN | §8 |
| 9 | `unconfined_t_launch_condition` | UNKNOWN | 由 §6 决策树计算 |

## 8. 交付物

| 文件 | 内容 |
|---|---|
| `phase32b/REPORT.md` | 本报告 |
| `phase32b/runtime_snapshot.json` | 快照模板：`snapshot.status=NOT_PROVIDED`、9 项全 `UNKNOWN`、每项含 `readonly_cmd` 与判定值、`lab_baseline` 单列（`LAB_VM310_NOT_TARGET`）、`unknowns` 列表 |
| `phase32b/root_boundary_matrix.md` | 11 行实验室→目标迁移矩阵（B1–B11）+ 判定表 + 禁止推断清单 + 当前边界结论 |
| `phase32b/collect_host_snapshot.sh` | 纯只读采集脚本（9 段，无写/无服务变更/无网络），在目标主机运行后回传输出 |

## 9. 下一步（唯一需要操作者做的事）

1. 在 `38.55.99.8` 上以 root 运行（只读）：
   `bash collect_host_snapshot.sh > host_snapshot_$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1`
2. 检查输出是否含敏感信息（如 `nginx.conf` 中的 token），脱敏后回传。
3. 收到后：把 `runtime_snapshot.json` 的 `UNKNOWN` 替换为实测值（保留 `readonly_cmd` 与 `evidence_ref`），按 §6 决策树给出 `unconfined_t_launch_condition` 的 YES/NO，并更新 `root_boundary_matrix.md` 各行状态。

> 声明：本轮对 `txzxkf.com` / `38.55.99.8` 未发起任何网络请求；未执行任何利用或提权尝试；所有 `UNKNOWN` 均未被猜测值覆盖。

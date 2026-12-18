# PHASE32-B — root boundary matrix（实验室结论 → 目标迁移矩阵）

生成时间：2026-12-18T14:45:00Z（22:45 CST）
目标：`txzxkf.com`（`38.55.99.8`）
快照状态：**NOT_PROVIDED**（工作区、`.workbuddy/`、VPS `/root` 于 2026-12-18T14:35Z 核查，无授权方主机只读快照）
本轮目标请求数：**0**；远程利用：**0**；本地提权：**0**

> 规则：没有快照证据的目标字段一律 `UNKNOWN`。禁止从 SSH banner（OpenSSH_7.4p1）、nginx 版本（1.20.1）、TLS 证书、开放端口或应用层响应推断 SELinux 域 / boolean / 包版本 / 启动方式。

## 1. 实验室结论 → 目标迁移矩阵

| # | 实验室结论（CentOS 7.9 VM310，证据） | 决定该结论的目标字段（快照项） | 目标当前值 | 迁移判定规则 | 迁移状态 |
|---|---|---|---|---|---|
| B1 | systemd 启动 nginx（nginx.org EL7 RPM + 标准 unit）→ master root / worker nginx(997) 均为 `system_u:system_r:httpd_t:s0`（`c7lab/evidence/vm310_centos7_selinux_nginx_e1c.txt`） | #3 master/worker context；#4 unit `FragmentPath`/`ExecStart`/`Type` | UNKNOWN | 若 #3 实测 `httpd_t` 且 #4 为标准 `nginx.service` → 迁移成立；若 #3 为 `unconfined_t` → 走 B6/B7；其他域 → 不迁移，单独评估 | **UNKNOWN** |
| B2 | Enforcing + `httpd_t` + `httpd_tmp_exec=off`：worker 域不能执行 `/tmp` 自建文件（AVC `denied { execute }` on `httpd_tmp_t`）→ worker→PwnKit（CVE-2021-4034）被 SELinux 阻断（同上证据） | #2 getenforce；#3 context；#6 boolean | UNKNOWN | 三字段同时为 `Enforcing` / `httpd_t` / `off` → 迁移成立（阻断）；任一不同 → 不迁移 | **UNKNOWN** |
| B3 | `httpd_tmp_exec=on`：PwnKit 可执行，得 `uid=0(root)` 但 `context=system_u:system_r:httpd_t:s0`，`head /etc/shadow` → `Permission denied`（受限 root，非完全 root）（`vm310_centos7_selinux_nginx_e1c.txt` E1c 段） | #2；#3；#6 | UNKNOWN | `Enforcing`/`httpd_t`/`on` → 仅得受限 root；不是完全 root | **UNKNOWN** |
| B4 | `httpd_t` 下 PackageKit D-Bus `CreateTransaction` 被 SELinux 拒（`AccessDenied ... 0 matched rules ... packagekitd`）；`httpd_t` 对 `rpm_script_tmp_t` 无 `execute`（`phase10_tx/evidence/vm310_httpd_reach_20261218.txt`） | #2；#3；#8 PackageKit installed/enabled/active | UNKNOWN | `Enforcing` + `httpd_t` → PackageKit 路径不可达（无论是否安装）；`unconfined_t` → 走 B7 | **UNKNOWN** |
| B5 | `httpd_t` 下 sudo 无 `type_transition`（`execute_no_trans`），`sudo -n id` 报 `unable to open /run/sudo/ts/<user>: Permission denied`；且全更新 7.9 的 `sudo-1.8.23-10.el7_9.3` 已修 CVE-2021-3156（`sudoedit -s /` → usage）（同上证据） | #2；#3；#5 sudo 版本 + changelog 计数 | UNKNOWN | `httpd_t` → 即使 sudo 未修也只能受限 root（不迁移为 root 链）；`unconfined_t` 下 sudo 未修形态 lab **未测** → UNKNOWN | **UNKNOWN** |
| B6 | 停 systemd、从 root shell 手工启动 nginx → master/worker 全部 `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`；worker 域 PwnKit → `uid=0(root) ... unconfined_t` 且可读 `/etc/shadow`（`c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt` E2/E3 段） | #2；#3 master/worker context；#4 启动方式（是否 panel/rc.local/手工） | UNKNOWN | 若 #2=`Enforcing` 且 #3 master/worker=`unconfined_t` → 实验室 unconfined 分支成立（阶段 II 放大器存在）；若 `Permissive`/`Disabled` → 非 unconfined 条件判定，lab 未测，UNKNOWN | **UNKNOWN** |
| B7 | `unconfined_t` + `PackageKit-1.1.10-2.el7.centos`：同事务 `InstallFiles` flags 4/0 返回 `ErrorCode 48 Failed to obtain authentication.` 但 `pk-payload` 仍被安装，`/var/tmp/.suid_bash` 为 `-rwsr-xr-x root root system_u:object_r:rpm_script_tmp_t`，`euid=0(root) context=unconfined_t`，读 `/etc/shadow`（`phase10_tx/evidence/pkgkit_lpe_vm310_20261218.txt`，2/2） | #2；#3；#8 PackageKit 版本/服务启用；#5 polkit 版本 | UNKNOWN | 仅当 #3=`unconfined_t` 且 #8=已安装且版本 `1.0.2–1.3.4`（修复版 `1.3.5`；发行版回补需另行核对）且服务可被 D-Bus 激活 → 迁移成立；`httpd_t` 下不成立（B4） | **UNKNOWN** |
| B8 | sudo 版本分界：基础 `sudo-1.8.23-10.el7` 未修，RHEL7 修复版 `1.8.23-10.el7_9.1`，全更新 7.9 为 `1.8.23-10.el7_9.3`（已修，lab 实测 changelog 1 条） | #5 sudo 精确版本 + `rpm -q --changelog sudo \| grep -c CVE-2021-3156` | UNKNOWN | 目标 sudo 版本 ≥ `1.8.23-10.el7_9.1` → 已修，CVE-2021-3156 关闭；< 该版本且 #3=`unconfined_t` → 候选（lab 未测，UNKNOWN）；#3=`httpd_t` → 不可用（B5） | **UNKNOWN** |
| B9 | kernel 3.10.0-1160.el7：`algif_aead`、`algif_skcipher`、`espintcp`、`tls` 模块全 ABSENT → Copy Fail / Fragnesia / Dirty Wrap / Dirty Frag 等阶段 II 候选在 3.10 不适用（`vm310_httpd_reach_20261218.txt`） | #1 kernel release；#5 kernel 包；`lsmod` / `/boot/config-$(uname -r)` | UNKNOWN | 若目标 kernel 同为 3.10.0-1160 且模块缺失 → 迁移成立（关闭该批候选）；若 kernel 更新 → 全部重评 | **UNKNOWN** |
| B10 | glibc 2.17（`glibc-2.17-317.el7.x86_64`，`c7lab/evidence/vm310_centos7_defaults.txt`）：CVE-2026-136270 无 `%n` 条目、CVE-2024-2961 被 8 B slack 吸收 → 均无写原语（REPORT §3.10.2） | #5 glibc 精确版本 | UNKNOWN | 目标 glibc = 2.17-317.el7 → 迁移成立；其他版本（如 2.17-326.el7_9.3）→ 需按该版本重评 | **UNKNOWN** |
| B11 | **与快照无关的恒真结论**：远程入口原语 = 0（4 条端到端候选 A1 123007 / A2 PoolSlip×Rift / B1 PwnKit / B2 sudo 全部卡在 T1 协议下界、T2 nginx.conf 指令或 T5 可控上游）；root 链 = 0（`phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、REPORT §3.29） | 无（不依赖主机快照） | 成立 | 无论快照结果如何，`unconfined_t` 只是**阶段 II 放大器**，不构成远程入口；确认 unconfined_t 也不会让 root 链从 0 变 1 | **成立（无条件下迁移）** |

## 2. unconfined_t 启动条件判定表（需 #2 + #3 + #4 三字段）

| #2 getenforce | #3 nginx master/worker context | #4 启动方式（佐证） | 判定 | 阶段 II 可用性（若已有 worker 代码执行） |
|---|---|---|---|---|
| Enforcing | `unconfined_u:unconfined_r:unconfined_t:s0-...` | 非 systemd（panel/手工/rc.local/cron）或 unit 被改写为 wrapper | **PRESENT**（实验室 unconfined 分支成立） | PwnKit 可用（完全 root）；PackageKit 若已装且未修则可用（B7）；sudo 视版本 |
| Enforcing | `system_u:system_r:httpd_t:s0` | 标准 `nginx.service` | **ABSENT**（受限） | 无可用 LPE（B2/B4/B5） |
| Enforcing | `system_u:system_r:httpd_t:s0` | 标准 unit，但 `httpd_tmp_exec=on` | **PARTIAL** | PwnKit 仅得 `httpd_t` 受限 root（B3），读不了 `/etc/shadow` |
| Permissive / Disabled | 任意 | 任意 | 不由 unconfined_t 条件判定 | lab 未测 Permissive 全链 → **UNKNOWN** |
| UNKNOWN | UNKNOWN | UNKNOWN | **UNKNOWN** | **UNKNOWN** |

## 3. 禁止推断清单（本轮遵守，后续不得违反）

| 观测 | 不得推出 |
|---|---|
| SSH banner `OpenSSH_7.4p1` | OS 版本、SELinux 模式/域、`httpd_tmp_exec`、polkit/sudo/PackageKit 版本 |
| `Server: nginx/1.20.1` / 2083、8443 同站 | nginx 构建包（nginx.org RPM / 源码 / 发行版包）、启动方式、SELinux 域、worker 用户、编译选项 |
| Let's Encrypt 证书（txzxkf.com，2026-12-09→2027-03-09） | 任何主机内状态 |
| PocketBase/Go 应用层响应、`/api/rcs/*` 网关行为 | 任何主机内状态 |
| 端口 22/80/443/2083/8443 | 任何主机内状态 |
| 实验室 VM310 的值（CentOS 7.9.2009、3.10.0-1160、glibc 2.17-317、polkit 0.112-26、httpd_t） | **目标**的任何值（仅作对照基线，见 `runtime_snapshot.json.lab_baseline`） |

## 4. 当前边界结论

- root 链：**0**（4 条端到端候选全缺 T1/T2/T5 条件，无新增）。
- 目标是否具备实验室验证的 nginx `unconfined_t` 启动条件：**UNKNOWN**（无快照，三项决定字段全缺）。
- 目标 worker 域内阶段 II 可达性：**UNKNOWN**（同上）。
- 已成立且不依赖快照：B11 —— 即便 `unconfined_t` 成立，仍缺远程入口原语，root 链数不变。

## 5. 关联文件

- `phase32b/REPORT.md` — 逐项采集命令、判定标准、迁移分析、决策树
- `phase32b/runtime_snapshot.json` — 机器可读快照模板（全部 `UNKNOWN`）与 `lab_baseline`
- `phase32b/collect_host_snapshot.sh` — 只读采集脚本（无写、无服务/包/配置变更、无网络）
- `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、`phase10_tx/REPORT.md` §3.22–§3.29 — 实验室结论来源

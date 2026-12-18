# PHASE33-B — BBR Debian Kernel Post-RCE Boundary Assessment

- 日期：2026-12-18 23:26–23:55（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com` / `206.187.201.175`（仅 bbr 线；不使用 tx 线 CentOS 7.9 作为基线）
- 约束：**零生产请求、零提权操作**；未取得授权方只读快照 → 所有主机字段保持 `UNKNOWN`；本报告只做"候选适用性边界"评估，**不把内核漏洞候选写成已提权成功**。

---

## 0. 结论

1. **当前无法判定任何候选"真实适用"**：没有内核快照（`uname -a`、内核包精确版本、`tls`/`sctp` 模块状态、user namespace 开关、Seccomp/AppArmor、容器配置）。按任务要求，这些字段全部 `UNKNOWN`。
2. **两条候选在"Debian 11 5.10 未回移修复 + 模块可用 + 无安全策略阻断"的假设下，都属于"可能把本地普通用户提到宿主 root"的候选**：
   - **CVE-2026-145930 Dirty Wrap（kTLS）**：影响自 Linux 4.20 起，5.10 在范围内；公开利用称默认配置下在 Ubuntu/Debian/RHEL/Fedora/SLES/Amazon Linux 六大发行版家族拿 root，<1 秒；特定条件下可 Docker 容器逃逸。截至 2026-12-18 我们记录的 Debian tracker 状态为 **bullseye 无修复版本（5.10 分支待处理）**——快照时需复核。
   - **CVE-2026-64564 SCTPhantom（SCTP ASCONF UAF）**：自 2.6.25 起；腾讯朱雀实验室在 TencentOS、**Debian**、Ubuntu、RHEL（RHEL 需预加载 SCTP 模块）完成提权验证，Docker 环境可逃逸到宿主机 root；上游修复 `9b2854f86f0b`；记录中 bookworm 6.1.187-1 / trixie 6.12.101-1 已修，**bullseye 无修复**（需复核）。
3. **不能因为 Debian 11 内核旧就直接认定成立**：需逐项核实 ① 实际内核包是否已回移修复；② `tls`/`sctp` 模块是否存在、是否加载/可自动加载；③ 非特权 user namespace 是否可用；④ AppArmor/Seccomp/Capabilities 是否阻断相关 syscall；⑤ 容器共享内核与 userns 映射。
4. **Node 进程执行后能否触及宿主 root**：取决于 Node 的执行身份（见 `root_boundary_matrix.md`）。四种身份均 `UNKNOWN`；按公开资料，若为宿主普通用户且内核未修，两候选可直接到宿主 root；若在容器内，需逃逸条件（SCTPhantom 已证 Docker 逃逸；Dirty Wrap 为"特定条件"）；若 Node 已是宿主 UID 0，则本阶段无需 LPE（但当前无证据）。

---

## 1. 第一部分：实际主机条件（`runtime_snapshot.json`，全部 UNKNOWN）

需授权方只读快照：`/etc/os-release`、`uname -a`、`dpkg -l | grep linux-image`、`apt changelog linux-image-$(uname -r)`、`glibc` 版本（`ldd --version`）、Node 进程 `Uid/Gid`、`/proc/<pid>/status`（CapEff/CapBnd/Seccomp/NoNewPrivs）、`/proc/<pid>/uid_map`、`/proc/<pid>/cgroup`、`readlink /proc/<pid>/ns/*`、AppArmor（`aa-status`、`cat /proc/<pid>/attr/current`）、`lsmod | grep -E 'tls|sctp'`、`modinfo tls sctp`、`sysctl kernel.unprivileged_userns_clone user.max_user_namespaces kernel.unprivileged_bpf_disabled`、`ss -lntp`、`docker ps -a`/`docker inspect`、`mount | grep -E 'docker|overlay'`、`ls -l /var/run/docker.sock`。

---

## 2. 第二部分：候选核对（详见 `kernel_matrix.json`）

### 2.1 CVE-2026-145930 — Dirty Wrap（kTLS）

| 项 | 内容 | 目标状态 |
|---|---|---|
| 子系统/机制 | kTLS 发送路径对 `sk_msg` 环形缓冲区游标管理缺陷；`splice()` 把调用者以只读方式打开的文件的页缓存送入 kTLS socket → 页缓存写（Dirty Pipe 类原语） | — |
| 影响范围 | Linux ≥ 4.20（缺陷代码追溯到 2018-12）；首个修复：6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 / 7.4-rc6 | Debian 11 = 5.10.x，**在范围内**（若未回移修复）；精确内核版本 `UNKNOWN` |
| 公开利用 | Juan Agustin Niccolini 发布利用；称默认配置下 Ubuntu/Debian/RHEL/Fedora/SLES/Amazon Linux 六家族拿 root，<1s；特定条件 Docker 逃逸 | 未在目标执行 |
| Debian bullseye 修复 | 记录（2026-12-18 早前核对）：**无 bullseye 修复**，5.10 分支修复待处理；快照时用 `apt changelog linux-image-$(uname -r) \| grep -i CVE-2026-145930` 复核 | `UNKNOWN` |
| 目标前提 | ① 内核未含修复；② `tls` 模块存在且可用（`modinfo tls`；`lsmod \| grep -w tls`；能否被非特权触发加载）；③ Seccomp 允许 `splice`/`setsockopt` 等；④ AppArmor 不阻断；⑤ 容器：共享内核、userns 映射、seccomp profile | 全部 `UNKNOWN` |
| 缓解 | 禁用/卸载 `tls` 模块（modprobe blacklist） | — |
| 判定 | **条件候选**（不写"已适用"，不写"已排除"） | — |

### 2.2 CVE-2026-64564 — SCTPhantom（SCTP ASCONF UAF）

| 项 | 内容 | 目标状态 |
|---|---|---|
| 子系统/机制 | SCTP 动态地址重配置（ASCONF）中的 use-after-free；本地低权即可触发 | — |
| 影响范围 | 自 Linux 2.6.25 起；上游修复 `9b2854f86f0b` | Debian 11 = 5.10.x **在范围内**（若未回移修复）；精确版本 `UNKNOWN` |
| 公开验证 | 腾讯朱雀实验室：TencentOS、**Debian**、Ubuntu、RHEL（RHEL 需预加载 SCTP 模块）提权验证；Docker 环境可逃逸到宿主机 root | 未在目标执行 |
| Debian 修复 | 记录：bookworm 6.1.187-1 / trixie 6.12.101-1 已修；**bullseye 无修复**（需复核） | `UNKNOWN` |
| 目标前提 | ① 内核未含修复；② SCTP 可用：`modinfo sctp`、`lsmod \| grep sctp`、`socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 能否创建；③ 非特权 user namespace 是否开放（`kernel.unprivileged_userns_clone` / `user.max_user_namespaces`；容器逃逸与部分利用链的门槛）；④ Seccomp 是否允许 `socket` SCTP/相关 syscall；⑤ AppArmor；⑥ 容器共享内核与 userns 映射 | 全部 `UNKNOWN` |
| 判定 | **条件候选** | — |

---

## 3. 第三部分：进程身份矩阵（详见 `root_boundary_matrix.md`）

| Node 运行身份 | 当前能影响 | 若内核未修 + 模块可用 + 无阻断 | 到宿主 root 还缺 |
|---|---|---|---|
| 宿主普通用户（uid≠0） | 仅该用户权限 | Dirty Wrap / SCTPhantom 均可直接本地提权到宿主 root（公开验证/公开利用） | 快照确认内核/模块/安全策略 |
| 容器内普通用户 | 容器内该用户 | 内核漏洞作用于全局内核；SCTPhantom 已验证 Docker→宿主 root；Dirty Wrap 为特定条件 | userns 映射、seccomp、AppArmor、容器配置 |
| 容器内 UID 0 | 容器内 root（namespace root + 默认 caps） | 同上；仍必须靠内核漏洞逃逸，容器内 UID 0 ≠ 宿主 root | 容器是否 privileged / 挂载 / docker.sock 权限 |
| 宿主 UID 0 | 已是宿主 root | 无需 LPE | 快照确认 |

---

## 4. 第四部分：隔离环境验证（未执行）

- 需在可销毁、与目标内核版本及安全策略匹配的本地环境（Debian 11 + 同版本 5.10 内核 + 同 seccomp/AppArmor 配置）验证前置条件与隔离边界；
- 只验证：模块可用性、userns、seccomp/AppArmor 是否阻断、候选是否适用、容器身份映射；
- 不在生产目标执行提权、不修改内核/模块/启动项/服务配置。

## 5. 第五部分：Root 路线结论

| 问题 | 回答 |
|---|---|
| 哪些候选真实适用？ | **待定**（无快照）。按公开资料：若 5.10 未回移修复且 tls/sctp 可用、无 seccomp/AppArmor 阻断，Dirty Wrap 与 SCTPhantom 均在候选内 |
| 哪些已被发行版补丁排除？ | 目前无法排除；需快照内核包版本 + changelog 复核（记录中 bullseye 两 CVE 均无修复） |
| 哪些因模块/userns/安全策略不可达？ | `UNKNOWN`（`tls`/`sctp` 模块状态、`kernel.unprivileged_userns_clone`、Seccomp/AppArmor 均未取得） |
| Node 执行后是否可能触及宿主 root？ | 可能，取决于执行身份与上述条件；当前不成立"已提权"结论 |
| 还缺什么实际证据？ | 内核快照（uname/包版本/changelog）、模块状态、userns、seccomp/AppArmor、Node 进程身份/容器配置 |

## 6. 产物与副作用

- 对目标：0 请求、0 提权、0 写操作。
- 产物：`phase33b/REPORT.md`、`kernel_matrix.json`、`runtime_snapshot.json`、`root_boundary_matrix.md`。

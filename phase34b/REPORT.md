# PHASE34-B — BBR 内核与宿主边界核验（黑盒 + 发行版补丁状态核对）

- 日期：2026-12-19 00:06–00:16（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com` / `206.187.201.175`（仅 bbr 线）
- 约束：**零生产请求（本轮目标不可达，0 个完成请求）、零提权、零写操作**；无授权方快照 → 主机字段保持 `UNKNOWN`；本报告只做「外部可观测事实 + 发行版补丁状态 + 判定树」，**不写成已适用/已提权**。

> **勘误（2026-12-19，phase36b 源码级复核）**：① SCTPhantom（CVE-2026-64564）**并非"无 5.10 修复"**——5.10.y 回移 `a9ce31be4cb1`（2026-08-19）已在 v5.10.275 中，Debian bullseye-security `5.10.272-1`（2026-10-16）changelog 已列入，**≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用**；本报告引用的 ELTS tracker「5.10.275-1 vulnerable」是 5.10 分支 EOL 后的默认标记，不等于代码缺失。② Dirty Wrap（CVE-2026-145930）结论不变：v5.10.275/v5.10.276 `tls_sw.c` 无修复、Debian 5.10.275-1 changelog 无 → 5.10 确实未修。③ 本报告结论均为发行版/源码层面，**不是目标运行事实**，目标内核版本/模块/身份全部 UNKNOWN。以 `phase36b/REPORT.md` 与 `phase37a/REPORT.md` 为准。
- 输入：`phase33b/`（kernel_matrix.json、runtime_snapshot.json、root_boundary_matrix.md）、`phase20`（docker0 探测）、`phase22/TARGET_HOST_PROFILE.md`、Freexian ELTS tracker 与 Debian security tracker（2026-12-19 抓取）。

---

## 0. 结论摘要

1. **Debian 11（bullseye）已于 2026-08-31 结束 LTS**；自 2026-09-01 起只有 Freexian 的**付费 ELTS**（至 2031-06-30）还会出补丁。免费渠道的 bullseye 不再有新的内核安全更新。
2. **按 Freexian ELTS tracker（2026-12-19 抓取）**：
   - **CVE-2026-145930（Dirty Wrap，kTLS）**：`linux` 源码包 **bullseye 5.10.275-1 = vulnerable**，5.10 分支标记 `end-of-life`（**无 5.10 修复**）；**仅** bullseye 的 `linux-6.1` 回移包 `6.1.195-1~deb11u1` 已修（ELA-1946-1）。
   - **CVE-2026-64564（SCTPhantom，SCTP ASCONF UAF）**：`linux` 源码包 bullseye 5.10.275-1 = vulnerable（ELTS 记录）——**【已勘误，见顶部与 phase36b】5.10.y 回移 `a9ce31be4cb1` 在 v5.10.275 中、Debian `5.10.272-1` changelog 已列入 → ≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用**；bullseye `linux-6.1` 回移包 `6.1.187-1~deb11u1` 已修（ELA-1821-1）。
   - Debian 官方 security-tracker 已不列 bullseye（LTS 结束），只列 bookworm/trixie/sid 的修复版本。
3. **目标实际内核版本仍 `UNKNOWN`**：黑盒面（SSH banner、nginx、TLS、错误页、HTTP 头、SSRF 回环探测）**没有任何内核版本泄露**。能证实的只有 **Debian 11 用户态**（OpenSSH `8.4p1-5+deb11u7` = bullseye 最终 LTS 包，DLA-4584-1，2026-05-15；nginx Debian 风格页面）。
4. **因此两条候选仍是「条件候选」**（2026-12-19 修订）：Dirty Wrap —— 若目标跑默认 bullseye 5.10（≤ 5.10.275-1，源码确认未修）且 `tls` 模块可用 → 条件候选；SCTPhantom —— 仅当内核包 **< 5.10.272-1** 且 `sctp` 模块可用 → 条件候选；若装了 bullseye `linux-6.1` 回移包并已升级到固定版本（需付费 ELTS 订阅）则均已修。**在拿到 `uname -r` + 内核包版本前不下「适用/不适用」结论。**
5. **身份矩阵不变**（`phase33b/root_boundary_matrix.md`）：宿主普通用户 / 容器普通用户 / 容器 UID 0 / 宿主 UID 0 四档全部 `UNKNOWN`；容器内 UID 0 ≠ 宿主 root。宿主存在 Docker（docker0 `172.17.0.1` 可达；`172.17.0.2–.7` EHOSTUNREACH；2375/2376 关闭），但**不能证明** Node 跑在容器里。

---

## 1. 外部可观测的宿主事实（黑盒，全部来自既有证据）

| 项 | 观察 | 出处 | 能推出什么 / 不能推出什么 |
|---|---|---|---|
| SSH | `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7`；仅 `password` 认证 | phase22 / phase17 | 用户态是 Debian 11（bullseye）且打到了 LTS 末期包（`1:8.4p1-5+deb11u7`，DLA-4584-1，2026-05-15）；**不能**推出内核版本 |
| 公网端口 | 22/80/443 | phase13/22 | 无内核/OS 版本泄露 |
| nginx | Debian 风格 404/400；版本隐藏；HTTP/2 + TLS1.3 | phase13/22 | 仅用户态 |
| 证书 | Let's Encrypt 单域 `yjkftzczczc.yjkft.bbroot.com`（无 `127.0.0.1` IP SAN） | phase17/22 | 与 BBR-33 边界相关，与内核无关 |
| 回环监听（经 DNS 重绑定 SSRF） | 22 SSH、80 nginx、443 nginx TLS、3000 Express、3306 非 HTTP；其余 6379/11211/2375/2376/9200/5432/25/8000/5001/8080/9000 等 `ECONNREFUSED` | phase17/20 | 无 2375/2376（无 Docker TCP API） |
| Docker 存在性 | `docker0` 网关 `172.17.0.1` 可达；`172.17.0.2–.7` 全 `EHOSTUNREACH`；2375/2376 关闭 | phase20 | 宿主装了 Docker 且当时无其它存活容器；**不能证明** Node 在容器内，也不能证明不在 |
| 错误响应 / HTTP 头 | 无 `Server` 版本、无 `X-Powered-By` 版本、无堆栈 | phase13/21/28 | 无内核/Node 版本泄露 |
| 内核版本 / 内核包 | **无任何外部泄露面** | — | `UNKNOWN`；只能 `uname -a` / `dpkg -l 'linux-image*'` |
| tls / sctp 模块、userns、Seccomp、AppArmor | 无外部可观测面 | — | 全部 `UNKNOWN` |

---

## 2. 发行版补丁状态核对（2026-12-19 抓取，只读公开 tracker）

### 2.1 CVE-2026-145930 — Dirty Wrap（kTLS）

| 来源 | 发行版/包 | 版本 | 状态 |
|---|---|---|---|
| Freexian ELTS | bullseye `linux` (5.10) | 5.10.275-1 | **vulnerable**（fixed version 栏：`bullseye (unfixed) end-of-life`） |
| Freexian ELTS | bullseye `linux-6.1` 回移 | 6.1.195-1~deb11u1 | **fixed**（ELA-1946-1） |
| Debian tracker | bookworm `linux` | 6.1.176-1 → 6.1.195-1 (security) | vulnerable → **fixed**（DLA-4991-1） |
| Debian tracker | trixie `linux` | 6.12.117-1 → 6.12.122-1 (security) | vulnerable → **fixed** |
| Debian tracker | forky/sid | 7.3.9-1 | fixed |
| 上游 | — | 修复 commit `80a141905909ae1f46938180e7fb8c7291363c9a`（7.4-rc6） | — |

- 机制（tracker 描述）：kTLS 发送路径 `tls_sw_sendmsg_locked()` 依赖 `sk_msg` 环形缓冲区游标 `sg.curr/sg.copybreak` 的正确状态；`splice()`/`sendpage` 路径与 `sk_msg_clone()` 增长最后一个元素时游标错位，复制会绕环写进被 splice 进来的页（可为调用者只读打开文件的 page cache）→ 非特权用户篡改只读文件页缓存（Dirty Pipe 类原语）→ 提权。影响自 4.20（`d829e9c4112b`）起；**5.10 在内**。
- 公开利用：Juan Agustin Niccolini，`https://agus.red/DirtyWrap`；默认配置六发行版家族 <1s root（见 phase33b）。

### 2.2 CVE-2026-64564 — SCTPhantom（SCTP ASCONF UAF）

| 来源 | 发行版/包 | 版本 | 状态 |
|---|---|---|---|
| Freexian ELTS | bullseye `linux` (5.10) | 5.10.275-1 | 页面标 vulnerable（`bullseye (unfixed) end-of-life`）——**EOL 默认标记，已由源码/changelog 反证**：5.10.y 回移 `a9ce31be4cb1` 在 v5.10.275、Debian `5.10.272-1` changelog 已列入 → **≥ 5.10.272-1 已修，仅 < 5.10.272-1 适用** |
| Freexian ELTS | bullseye `linux-6.1` 回移 | 6.1.187-1~deb11u1 | **fixed**（ELA-1821-1） |
| Debian tracker | bookworm `linux` | 6.1.176-1 → 6.1.187-1 (DLA-4777-1) / 6.1.195-1 (security) | vulnerable → **fixed** |
| Debian tracker | trixie `linux` | 6.12.117-1 → 6.12.101-1 (DSA-6415-1) / 6.12.122-1 (security) | vulnerable → **fixed** |
| Debian tracker | forky/sid | 7.3.9-1 | fixed |
| 上游 | — | 修复 commit `9b2854f86f0b56e9027d68e7a3fc909d1a9b566f`（7.2-rc5） | — |

- 机制（tracker 描述）：`sctp_process_asconf()` 缓存 ASCONF 的 `asconf->transport`（来自 Address Parameter，可不同于包源地址）；单个 ASCONF 依序带 `[Address Parameter L] [DEL-IP L] [DEL-IP 0.0.0.0]`：对 L 的 DEL-IP 绕过 D8 源地址检查，释放 `asconf->transport`（RCU 延迟），随后的通配 DEL-IP 复用悬空指针（`sctp_assoc_set_primary()` 解引用 + 写入 `primary_path/active_path`），`transport_count` 归零 → UAF。影响自 2.6.25 起；**5.10 在内**。
- 公开验证：腾讯朱雀实验室（TencentOS、Debian、Ubuntu、RHEL 需预加载 sctp；Docker→宿主 root 已验证；见 phase33b）。

### 2.3 Debian 11 生命周期事实

- bullseye LTS 于 **2026-08-31** 结束（2026-09-01 起不再有免费安全更新）。
- 2026-09-01 起 Freexian 提供 **ELTS**（付费，至 2031-06-30）；ELTS tracker 显示 bullseye 的 5.10 分支对两 CVE 均 `unfixed / end-of-life`，修复只存在于 bullseye `linux-6.1` 回移包（ELA-1946-1 / ELA-1821-1）。
- 推论（2026-12-19 修订）：**没有 ELTS 订阅的 Debian 11 主机，内核停在 5.10.275-1 或更早** → Dirty Wrap 仍 vulnerable（5.10.275-1 未修，源码确认）；SCTPhantom 仅当内核包 < 5.10.272-1 时 vulnerable，≥ 5.10.272-1 已修。

---

## 3. 目标内核判定树（拿到 `uname -r` / 内核包版本后逐项对照）

```
uname -r / dpkg -l 'linux-image*' / apt changelog linux-image-$(uname -r)
 ├─ 5.10.x（bullseye 默认，≤ 5.10.275-1，5.10 分支 EOL）
 │    → CVE-2026-145930 vulnerable（源码确认 5.10.275-1 未修）；CVE-2026-64564：包版本 < 5.10.272-1 → vulnerable，≥ 5.10.272-1 → fixed（phase36b）
 ├─ 6.1.x bullseye 回移（linux-6.1 包，需 ELTS 才能拿到新版本）
 │    ├─ 包版本 ≥ 6.1.195-1~deb11u1 → 145930 fixed
 │    ├─ 包版本 ≥ 6.1.187-1~deb11u1 → 64564 fixed
 │    └─ 低于对应版本 → 对应 CVE vulnerable
 ├─ 其它（backports 6.12 / 自编译）
 │    → 对照上游修复：6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 / 7.4-rc6（145930）；
 │      6.1.187 / 6.12.101 / 7.1.6（64564）
 └─ 无法确定（无快照）→ 保持 UNKNOWN，不写适用/不适用
```

同时必查（决定「候选是否可达」而非「内核是否含修复」）：

| 前置 | 检查 | 影响 |
|---|---|---|
| `tls` 模块（Dirty Wrap） | `modinfo tls`；`lsmod \| grep -w tls`；非特权 `setsockopt(SOL_TLS)` 能否触发模块自动加载（`/proc/sys/kernel/modprobe` 存在、模块未被 blacklist） | 模块缺失/被 blacklist → Dirty Wrap 不可达；**缓解：blacklist tls** |
| `sctp` 模块（SCTPhantom） | `modinfo sctp`；`lsmod \| grep sctp`；非特权 `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 能否创建（触发 autoload） | 模块缺失/被 blacklist → SCTPhantom 不可达；**缓解：blacklist sctp** |
| user namespace | `sysctl kernel.unprivileged_userns_clone user.max_user_namespaces`；`unshare -Ur true` | 容器逃逸/部分利用链的门槛（SCTPhantom Docker 逃逸已证；Dirty Wrap 为特定条件） |
| Seccomp | `/proc/<node-pid>/status` 的 `Seccomp`；Docker 默认 profile 是否允许 `splice`、`setsockopt`、`socket(..., IPPROTO_SCTP)` | 阻断则候选不可达；需快照/隔离环境确认 |
| AppArmor | `aa-status`；`/proc/<node-pid>/attr/current` | 同上 |
| 容器身份 | `/proc/<node-pid>/cgroup`、`uid_map`、`ns/*`、`docker inspect`（privileged/caps/restart） | 决定执行身份与逃逸路径；容器内 UID 0 ≠ 宿主 root |
| 内核补丁实证 | `zcat /usr/share/doc/linux-image-*/changelog.Debian.gz \| grep -iE 'CVE-2026-145930\|CVE-2026-64564'`；`apt-cache policy linux-image-amd64` | 版本号对照之外的第二证据 |

---

## 4. 身份矩阵（沿用 phase33b，黑盒无法区分）

| Node 运行身份 | 当前能影响 | 若内核未修 + 模块可用 + 无阻断 | 到宿主 root 还缺 | 黑盒可区分？ |
|---|---|---|---|---|
| 宿主普通用户（uid≠0） | 仅该用户权限 | Dirty Wrap / SCTPhantom 均可直接本地提权到宿主 root（公开验证） | 快照确认内核/模块/策略 | 否 |
| 容器内普通用户 | 容器内该用户 | 内核漏洞作用于全局内核；SCTPhantom 已验证 Docker→宿主 root；Dirty Wrap 特定条件 | userns/seccomp/AppArmor/容器配置 | 否 |
| 容器内 UID 0 | 容器内 root（namespace root + 默认 caps） | 同上；仍须内核漏洞逃逸；**容器内 UID 0 ≠ 宿主 root** | privileged / 挂载 / docker.sock | 否 |
| 宿主 UID 0 | 已是宿主 root | 无需 LPE | 快照确认 | 否 |

---

## 5. 只读采集命令（授权方快照到达时一次跑完；全部只读）

```bash
# 内核与包
uname -a; cat /etc/os-release
dpkg -l 'linux-image*' 'linux-headers*' 2>/dev/null | grep '^ii'
apt-cache policy linux-image-amd64 linux-image-6.1-amd64 2>/dev/null
zcat /usr/share/doc/linux-image-$(uname -r)/changelog.Debian.gz 2>/dev/null | grep -iE 'CVE-2026-145930|CVE-2026-64564' | head
cat /proc/cmdline; cat /proc/version

# 模块（候选可达性）
lsmod | grep -E '^(tls|sctp)\b'; modinfo tls sctp 2>/dev/null | grep -E '^(filename|version|vermagic|description):'
cat /proc/sys/kernel/modprobe; cat /proc/sys/kernel/modules_disabled 2>/dev/null
grep -rE '^(blacklist|install)\s+(tls|sctp)' /etc/modprobe.d/ /etc/modprobe.conf 2>/dev/null

# 命名空间 / 安全策略
sysctl kernel.unprivileged_userns_clone user.max_user_namespaces kernel.unprivileged_bpf_disabled 2>/dev/null
cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null
aa-status 2>/dev/null | head -5; cat /sys/module/apparmor/parameters/enabled 2>/dev/null
grep -E '^(Seccomp|NoNewPrivs|CapEff|CapBnd|CapPrm|Uid|Gid):' /proc/<node-pid>/status
cat /proc/<node-pid>/attr/current 2>/dev/null

# 进程与容器身份
ps -eo pid,ppid,user,uid,gid,args | grep -E 'node|nginx|docker' | grep -v grep
cat /proc/<node-pid>/cgroup; cat /proc/<node-pid>/uid_map
readlink /proc/<node-pid>/ns/{mnt,pid,net,user,ipc,uts}
grep -E 'overlay|docker|containerd' /proc/<node-pid>/mountinfo | head
docker ps -a --no-trunc 2>/dev/null
docker inspect <id> --format '{{.Config.User}} | {{.HostConfig.Privileged}} | {{json .HostConfig.CapAdd}} | {{json .HostConfig.Binds}} | {{.HostConfig.RestartPolicy.Name}}' 2>/dev/null
ls -l /var/run/docker.sock 2>/dev/null

# 服务管理 / 重启
systemctl cat <node-service> 2>/dev/null | grep -E 'User=|ExecStart=|Environment=|Restart='
systemctl show <node-service> -p User,MainPID,Restart 2>/dev/null
```

---

## 6. 判定与缓解

| 问题 | 回答 |
|---|---|
| 两候选在目标上是否适用？ | **待定**（无内核快照，目标运行态 UNKNOWN）。发行版层面（phase36b）：Dirty Wrap 在 bullseye 5.10 ≤ 5.10.275-1 未修（需 tls 模块）；SCTPhantom 仅内核包 < 5.10.272-1 适用（≥ 5.10.272-1 已修）；bullseye `linux-6.1` ≥ 6.1.195-1~deb11u1（145930）/ ≥ 6.1.187-1~deb11u1（64564）已修 |
| 哪些条件会让候选不可达？ | `tls` / `sctp` 模块缺失或被 blacklist；Seccomp/AppArmor 阻断 `splice`/`setsockopt(SOL_TLS)`/SCTP socket；无本地执行权（循环前提） |
| 是否已提权？ | **否**。本轮 0 提权、0 生产利用；两候选均未在目标执行 |
| 缓解 | ① 升级到受支持发行版或购买 ELTS 并把内核升到上述固定版本；② 若无补丁：`blacklist tls`、`blacklist sctp`（会禁用 kTLS/SCTP，先确认业务不依赖）；③ 容器加 seccomp 限制、禁 privileged、不挂 docker.sock；④ 关 `kernel.unprivileged_userns_clone`；⑤ 限制 egress |

---

## 7. 产物与副作用

- 对目标：本轮 **0 个完成请求**（目标经 Clash 不可达，见 `phase34a/evidence/p34a_reachability_20261219.json`）；0 提权、0 写操作。
- 外部：只读抓取 Freexian ELTS tracker 与 Debian security tracker（CVE-2026-145930 / CVE-2026-64564）及 Debian 11 LTS 结束时间公开资料。
- 产物：`phase34b/REPORT.md`、`kernel_patch_status.json`、`blackbox_host_facts.json`；并同步更新 `phase33b/kernel_matrix.json`、`phase33b/runtime_snapshot.json`。2026-12-19 勘误同步：本报告顶部勘误块、§0/§2.2/§2.3/§3/§6、`kernel_patch_status.json`。

# PHASE36-B — 内核 root 边界审查（独立复核 Dirty Wrap / SCTPhantom + 5.10 适用性 + phase33b 候选矩阵审计）

- 日期：2026-12-19 01:17–02:05（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线
- 约束：**0 生产利用、0 提权**；本轮对目标仅 2 次可达性探测（01:38，HTTP :80 → 代理 502 10.49s；HTTPS :443 → 000 10.13s），**0 个完成请求**。本报告只做发行版记录 + 上游/发行版源码核对 + 判定树；**不把实验机/公开复现的成功写成 BBR 目标成功**。

> **运行态事实声明（2026-12-19 修订）**：本报告关于 Dirty Wrap / SCTPhantom 的结论来自 **Freexian ELTS tracker、Debian changelog、上游与 Debian 5.10.275/5.10.276 源码**，属于「发行版/源码层面」的核实，**不是目标主机的运行事实**。目标实际内核版本、内核包版本（是否 ≥ 5.10.272-1 或停在更早）、是否使用 bullseye `linux-6.1` 回移内核、`tls`/`sctp` 模块是否加载、unprivileged userns、Seccomp/AppArmor、是否在容器内、Node 进程 UID/能力**全部 UNKNOWN**；本轮 0 个完成请求。UNKNOWN 只能由授权方只读快照（`uname -r`、`dpkg-query -W 'linux-image*'`、`grep -E 'CONFIG_TLS|CONFIG_IP_SCTP' /boot/config-$(uname -r)`、`lsmod`、`/proc/self/status`、`uid_map`、`mountinfo`）确认，不得由源码结论外推为「目标已适用/未修」。
- 输入：`phase33b/kernel_matrix.json`、`phase34b/`、Freexian ELTS tracker（CVE 页 + `source-package/linux` 全量 open issues + ELTS pool）、Debian security tracker、kernel.org / GitHub 上游 commit、Debian `linux 5.10.275-1` 的 `.dsc` / `.debian.tar.xz` changelog、`gregkh/linux` v5.10.275 / v5.10.276 源码文件、CISA KEV JSON（2026-12-17 版）。

---

## 0. 结论

1. **Dirty Wrap（CVE-2026-145930）— bullseye 5.10 确实未修（独立核实成立）**：ELTS tracker 记 bullseye `linux` 5.10.275-1 = vulnerable、5.10 分支 `(unfixed) end-of-life`；本轮源码核对：上游 `v5.10.275` 与 `v5.10.276` 的 `net/tls/tls_sw.c` 均**没有**修复（`tls_clone_plaintext_msg()` 克隆前不设 `sg.curr/copybreak`，直接 `return sk_msg_clone(...)`），而 `tls_sw_do_sendpage()` 在 `sk_msg_page_add()` 后仍设 `copybreak = 0; curr = sg.end`（即 `c5a595000e26` 的旧修复在 5.10 中存在）→ 易受攻击的代码形态完整。Debian `5.10.275-1`（2026-11-27）changelog 无该修复。修复只存在于 bullseye `linux-6.1` 6.1.195-1~deb11u1（ELA-1946-1）、bookworm 6.1.195-1（DLA-4991-1）、trixie 6.12.122-1、sid/forky 7.3.9-1。→ **若目标内核为 bullseye 5.10（任意 ≤ 5.10.275-1）且 tls 模块可用，则为条件候选。**
2. **SCTPhantom（CVE-2026-64564）— 发现 ELTS tracker 记录与 Debian 源码/changelog 不一致**：ELTS CVE 页把 bullseye `linux` 5.10.275-1 标为 vulnerable；但：
   - 上游修复 `9b2854f86f0b`（2026-07-23）带 `Cc: stable`，5.10.y 回移为 **`a9ce31be4cb1`**（committed 2026-08-19），在 `v5.10.275` 源码中 guard 存在：`if (peer == asconf->transport) return SCTP_ERROR_REQ_REFUSED;`（`sm_make_chunk.c` L3153–3157）；
   - Debian bullseye-security **`5.10.272-1`（2026-10-16）changelog 已列入** `sctp: don't free the ASCONF's own transport in DEL-IP processing`；`5.10.275-1`（2026-11-27）包含 ChangeLog-5.10.273/274/275。
   → **已安装 ≥ 5.10.272-1 的 bullseye 主机对 SCTPhantom 已修**；仅当目标内核包 **< 5.10.272-1**（主机停在更早更新）才 vulnerable。tracker 的 `vulnerable` 是「没有单独标 fixed 的 5.10 包」（5.10 EOL 后的默认标记），**不等于代码缺失**。
3. **5.10 适用条件**：Dirty Wrap 代码形态在 5.10.275 完整（见 §1.3），需要 `tls` 模块 + kTLS + `splice()` + 相应 seccomp 允许；SCTPhantom 仅 < 5.10.272-1 适用，需要 `sctp` 模块 + SCTP socket + ASCONF 本地关联。
4. **phase33b 矩阵审计**：ELTS `source-package/linux` 的 Open issues 表共 **12,594** 行，其中 bullseye 列：**vulnerable 6,374 / fixed 6,202 / vulnerable (no DSA, ignored) 16 / unknown 2**（6,374 中 2025 年 208 条、2026 年 6,166 条）。phase33b 的 2 条是**精选短名单**，不是全量。补充核对：
   - CISA KEV（2026-12-17 版，1,853 条）中 2026 年新增的 **10 条 Linux 内核相关 CVE** 在 bullseye 全部为 fixed（或早已修复）；
   - 2026 年公开的高关注 LPE（Copy Fail CVE-2026-31431、Dirty Frag CVE-2026-43284/43500、GhostLock CVE-2026-43499、DirtyClone CVE-2026-43503、Fragnesia CVE-2026-46300、act_pedit CVE-2026-46331、MPTCP CVE-2026-98432、PwnEscape CVE-2026-99999、NFS2ROOT CVE-2026-99362）在 bullseye 均为 fixed；
   - **真正在 5.10.275 源码中仍可适用的额外候选**：KVM **Januscape**（CVE-2026-53359 + 配套 CVE-2026-46113，5.10 vulnerable，引入于 2.6.36）——但威胁模型是 **VM guest → host**（需嵌套虚拟化），不是当前「应用进程 → 宿主 root」；
   - **CVE-2026-23111**（nf_tables `nft_map_catchall_activate()` 取反导致 UAF，userns + nftables LPE，360 已复现）在 ELTS 标 bullseye vulnerable，但其 `Fixes:` 指向 `628bd3e49cba`（committed 2023-06-20，6.4/6.5 时代），**5.10.275 源码中不存在 `nft_map_catchall_activate()`**（只有 `nft_mapelem_activate()`）→ **不适用于 5.10**，是 tracker「unfixed 默认即 vulnerable」的假阳性示例。
   → **结论：phase33b 没有漏掉其它「应用进程 → 宿主 root」且公开可利用的 5.10 候选；漏掉的是 6,372 条未修 CVE 的全量计数与 KVM 类不同威胁模型的候选。** 同时，任何候选都必须做源码级核对（Fixes/引入版本/函数是否存在），不能只看 tracker 的 vulnerable 标记。
5. **目标内核版本仍 `UNKNOWN`**（无任何外部泄露面）；本轮未在目标执行任何 LPE；**不写「已提权」**。

---

## 1. Dirty Wrap（CVE-2026-145930）独立核实

### 1.1 发行版记录（2026-12-19 抓取）

| 来源 | 发行版/包 | 版本 | 状态 |
|---|---|---|---|
| Freexian ELTS tracker（CVE 页） | bullseye `linux` (5.10) | 5.10.275-1 | **vulnerable**；fixed 栏：`bullseye (unfixed) end-of-life` |
| Freexian ELTS tracker | bullseye `linux-6.1` 回移 | 6.1.195-1~deb11u1 | **fixed**（ELA-1946-1） |
| Freexian ELTS tracker | stretch/buster `linux-6.1` | 6.1.195-1~deb9u1 / ~deb10u1 | fixed（ELA-1946-1） |
| Debian tracker（bullseye 已不列） | bookworm `linux` | 6.1.176-1 → 6.1.195-1 (security) | vulnerable → **fixed**（DLA-4991-1） |
| Debian tracker | trixie `linux` | 6.12.117-1 → 6.12.122-1 (security) | vulnerable → **fixed** |
| Debian tracker | forky/sid | 7.3.9-1 | fixed |
| 上游 | — | 修复 `80a141905909ae1f46938180e7fb8c7291363c9a`（7.4-rc6） | — |

### 1.2 上游提交（本轮抓取 kernel.org）

- 标题：`tls: set the copy cursor before cloning plaintext`
- 作者 Juan Agustin Niccolini（2026-11-23 01:38 -0500），提交者 Willem de Bruijn（2026-11-30 10:22 -0500）
- `Fixes: d829e9c4112b ("tls: convert to generic sk_msg interface")`、`Fixes: c5a595000e26 ("net: tls, update curr on splice as well")`；`Reported-by: Eddy Tsalolikhin / Kyle Zeng`；`Cc: stable@vger.kernel.org`
- 改动：`net/tls/tls_sw.c` 1 文件 +11 行——在 `tls_clone_plaintext_msg()` 调用 `sk_msg_clone()` 之前，把 `msg_pl->sg.curr` 设到最后一个元素（`copybreak = data[i].length`），或空记录时设 `sg.start/copybreak=0`。
- 机制（commit message）：`splice()`/sendpage 路径把调用者只读打开文件的 page cache 页挂进 `sk_msg` 环并把 `sg.curr` 停在 `sg.end`、`copybreak=0`；`sk_msg_clone()` 在克隆区间与最后一个元素连续时**增长最后一个元素**而不移动 `sg.end`，于是复制从空槽开始、绕环回 `sg.start`，写进被 splice 的页缓存 → 非特权用户篡改只读文件页缓存（Dirty Pipe 类原语）→ root。

### 1.3 5.10 源码核对（本轮新增）

从 `gregkh/linux` 取 `v5.10.275`（tag 日期 2026-11-23）与 `v5.10.276`（tag 日期 2026-12-01）的 `net/tls/tls_sw.c`：

| 检查点 | v5.10.275 | v5.10.276 |
|---|---|---|
| `tls_clone_plaintext_msg()` 克隆前设置 `sg.curr/copybreak`（新修复） | **无**（L305–326 直接 `return sk_msg_clone(...)`） | **无** |
| `tls_sw_do_sendpage()` 在 `sk_msg_page_add()` 后设 `copybreak = 0; curr = sg.end`（`c5a595000e26`） | **有** | 有 |
| Debian `5.10.275-1` changelog（2026-11-27）含该修复/CVE | **无**（`copy cursor` 0 次、`CVE-2026-145930` 0 次） | — |

→ 上游 5.10 分支（v5.10.275 / v5.10.276）与 Debian bullseye 5.10.275-1 **均未修**；ELTS 记录与源码一致。

---

## 2. SCTPhantom（CVE-2026-64564）独立核实

### 2.1 上游提交（GitHub torvalds/linux）

- 标题：`sctp: don't free the ASCONF's own transport in DEL-IP processing`
- 作者 Jun Yang（Tencent），committed 2026-07-23（Jakub Kicinski）；`Fixes: 42e30bf3463c ("[SCTP]: Handle the wildcard ADD-IP Address parameter")`；`Cc: stable@kernel.org`
- 改动：`net/sctp/sm_make_chunk.c` +6 行：在 `sctp_process_asconf_param()` 的 DEL-IP 分支、`sctp_assoc_rm_peer(asoc, peer)` 之前加入
  ```c
  if (peer == asconf->transport)
      return SCTP_ERROR_REQ_REFUSED;
  ```
- 机制：单个 ASCONF 依次带 `[Address Parameter L] [DEL-IP L] [DEL-IP 0.0.0.0]`（L ≠ 包源）；对 L 的 DEL-IP 通过 D8 源地址检查并释放 `asconf->transport`（RCU 延迟）；随后的通配 DEL-IP 在 `sctp_assoc_set_primary()` / `sctp_assoc_del_nonprimary_peers()` 复用悬空指针 → UAF；`transport_count` 归零、`primary_path/active_path` 指向已释放内存。

### 2.2 5.10.y 回移与 Debian 记录

| 记录 | 内容 |
|---|---|
| 5.10.y 稳定回移 | **`a9ce31be4cb1`** `sctp: don't free the ASCONF's own transport in DEL-IP processing`，committed 2026-08-19 15:12:02（Greg KH），在 `v5.10.275` 可达 |
| `v5.10.275` 源码 | `sm_make_chunk.c` L3153–3157 存在 guard + 注释 `Don't free asconf->transport; a later wildcard DEL-IP parameter reuses it.` |
| `v5.10.276` 源码 | 同一函数已改为另一形态：通配分支按 `asconf->source` 查 peer 并 `asconf->transport = peer`；DEL-IP 分支 `if (asconf->transport == peer) asconf->transport = asoc->peer.primary_path;` → 同样不存在原 UAF 形态 |
| Debian bullseye-security `5.10.272-1`（2026-10-16） | changelog 列入 `sctp: don't free the ASCONF's own transport in DEL-IP processing` |
| Debian bullseye-security `5.10.275-1`（2026-11-27） | 含 ChangeLog-5.10.273 / 5.10.274 / 5.10.275；上游 5.10.275 源码已含 guard |
| Freexian ELTS tracker（CVE 页） | bullseye `linux` 5.10.275-1 仍标 **vulnerable**；fixed 栏 `bullseye (unfixed) end-of-life` → **与源码/changelog 不一致（保守/未回填）** |
| ELTS `linux-6.1` bullseye | 6.1.187-1~deb11u1 fixed（ELA-1821-1；当前表列 6.1.195-1~deb11u1） |
| Debian tracker（bullseye 已不列） | bookworm 6.1.187-1（DLA-4777-1）/ 6.1.195-1；trixie 6.12.101-1（DSA-6415-1）；linux-6.12 bookworm 6.12.101-1~deb12u1（DLA-4745-1）；sid 7.1.6-1 |

### 2.3 判定

- bullseye 5.10 内核包 **≥ 5.10.272-1 → 已修**；**< 5.10.272-1 → vulnerable**。
- 目标内核包版本 `UNKNOWN`。**弱信号（非证据）**：SSH banner 对应 `1:8.4p1-5+deb11u7`（DLA-4584-1，2026-05-15），说明主机约在 2026-05 更新过用户态；若此后停更，则内核包早于 5.10.272-1（2026-10-16）→ 对 SCTPhantom 也 vulnerable。不能据此下结论。

---

## 3. 两项候选在 Linux 5.10 的适用条件

### 3.1 Dirty Wrap（CVE-2026-145930）

| 条件 | 5.10.275 状态 | 检查 | 不满足的后果 |
|---|---|---|---|
| 易受攻击代码形态 | **存在**（`tls_clone_plaintext_msg` 无游标设置；sendpage 留 `curr=end/copybreak=0`） | 源码已核 | — |
| `CONFIG_TLS` + `tls` 模块可加载 | Debian 5.10 为模块；`modinfo tls` / `lsmod` | `modinfo tls`；`lsmod \| grep -w tls`；`/proc/sys/kernel/modules_disabled`；`/etc/modprobe.d` 是否 blacklist | 模块缺失/被 blacklist → 不可达（**缓解：`blacklist tls`**，但会连带禁用 bonding 与 kTLS 程序） |
| 非特权触发 | 自建 TCP socket → `setsockopt(TCP_ULP, "tls")` + `SOL_TLS` → `splice()` 只读文件 fd 进 kTLS socket | 隔离环境验证；无需特殊硬件 | seccomp 阻断 `splice`/`setsockopt`/`socket` → 不可达 |
| 非特权 userns | 公开缓解说明：限制 userns 可阻断「加载 tls」的路径，但对会自行加载 tls 的系统无效 | `sysctl kernel.unprivileged_userns_clone user.max_user_namespaces` | 仅提高门槛，不是根本修复 |
| 容器 | 共享宿主内核；公开报道在特定条件下 Docker 逃逸 | `/proc/<pid>/status` Seccomp/CapEff；`/proc/<pid>/attr/current` | 默认 seccomp 通常允许 `splice/setsockopt`；需确认 |
| 补丁 | 无（5.10.275 / 5.10.276 均无） | `zcat changelog.Debian.gz \| grep -iE 'copy cursor\|CVE-2026-145930'` | 只有升级到 bullseye `linux-6.1` ≥ 6.1.195-1~deb11u1（ELA-1946-1）或更新发行版才修 |

### 3.2 SCTPhantom（CVE-2026-64564）

| 条件 | 5.10 状态 | 检查 | 不满足的后果 |
|---|---|---|---|
| 易受攻击代码 | 仅 **< 5.10.272-1** 存在；≥ 5.10.272-1 已修（guard） | `dpkg -s linux-image-$(uname -r) \| grep Version`；changelog grep | ≥ 5.10.272-1 → 不可达 |
| `CONFIG_IP_SCTP` + `sctp` 模块可加载 | Debian 5.10 为模块 | `modinfo sctp`；`lsmod \| grep sctp`；`socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` 能否创建（触发 autoload） | 模块缺失/blacklist → 不可达（**缓解：`blacklist sctp`**） |
| 非特权本地触发 | 自建 SCTP 关联（回环）并发送 ASCONF（Address Parameter + DEL-IP + 通配 DEL-IP） | 隔离环境验证 | seccomp 阻断 SCTP socket → 不可达 |
| userns | 容器逃逸/堆利用需要 | `unshare -Ur true`；`user.max_user_namespaces` | 提高门槛 |
| 容器 | 公开验证：Docker 容器 → 宿主 root；RHEL 需预加载 sctp | `/proc/<pid>/cgroup`、Seccomp、AppArmor | 需确认 |
| 补丁 | 5.10.272-1（2026-10-16）起已修；5.10.275-1 已含 | changelog grep `ASCONF's own transport` | 已含则不可达 |

### 3.3 只读采集命令（授权方快照到达时一次跑完）

```bash
uname -r; cat /etc/os-release; cat /proc/version
dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'linux-image*' 'linux-6.1*' 2>/dev/null
dpkg -s "linux-image-$(uname -r)" 2>/dev/null | grep -E '^(Package|Version|Status):'
zcat "/usr/share/doc/linux-image-$(uname -r)/changelog.Debian.gz" 2>/dev/null \
  | grep -iE "ASCONF's own transport|copy cursor|CVE-2026-64564|CVE-2026-145930" | head
grep -E '^CONFIG_(TLS|IP_SCTP|USER_NS|NF_TABLES)=' "/boot/config-$(uname -r)" 2>/dev/null
lsmod | grep -E '^(tls|sctp)\b'; modinfo tls sctp 2>/dev/null | grep -E '^(filename|vermagic|description):'
grep -rE '^(blacklist|install)\s+(tls|sctp)' /etc/modprobe.d/ /etc/modprobe.conf 2>/dev/null
```

---

## 4. phase33b 矩阵审计

### 4.1 ELTS 全量（`source-package/linux` Open issues 表，2026-12-19 抓取）

| 指标 | 数值 |
|---|---|
| 表行数（CVE） | **12,594** |
| bullseye 列 = vulnerable | **6,374**（2025 年 208；2026 年 6,166） |
| bullseye 列 = fixed | 6,202 |
| bullseye 列 = vulnerable (no DSA, ignored) | 16 |
| bullseye 列 = unknown | 2 |
| 同时 bookworm 也 vulnerable | 525 |
| phase33b 矩阵候选数 | **2**（CVE-2026-145930、CVE-2026-64564） |

→ 5.10 已 EOL，此后任何未被 5.10.275-1 包含的 CVE 都会被记为 bullseye vulnerable；`vulnerable` 是「无已修复 5.10 包」的默认状态，**必须再做源码级核对**。

### 4.2 CISA KEV 交叉（KEV catalog 2026-12-17，1,853 条；2026 年新增的 Linux 内核相关 10 条）

| CVE | KEV 加入日 | 名称 | bullseye 状态（ELTS） |
|---|---|---|---|
| CVE-2026-52910 | 2026-12-09 | Linux Kernel BPF Reuseport Race Condition | fixed |
| CVE-2026-46300 | 2026-10-28 | Missing Initialization of a Variable（Fragnesia） | fixed |
| CVE-2025-39964 | 2026-09-18 | Race Condition | fixed |
| CVE-2026-53266 | 2026-09-18 | Out-of-Bounds Write | fixed |
| CVE-2025-39682 | 2026-09-18 | Improper Check for Unusual or Exceptional Conditions | fixed |
| CVE-2026-53362 | 2026-08-27 | Unspecified | fixed |
| CVE-2022-0995 | 2026-08-26 | Out-of-Bounds Write | 不在 open 表（早已修复） |
| CVE-2022-0492 | 2026-06-02 | Improper Authentication | 不在 open 表（早已修复） |
| CVE-2026-31431 | 2026-05-01 | Incorrect Resource Transfer（Copy Fail） | fixed |
| CVE-2018-14634 | 2026-01-26 | Integer Overflow | 不在 open 表（早已修复） |

→ **没有其它被 CISA KEV 收录且对 bullseye 5.10 仍开放的 Linux 内核 CVE。**

### 4.3 2026 年高关注 LPE 交叉（ELTS bullseye 列）

| CVE | 代号/主题 | bullseye 5.10 状态 |
|---|---|---|
| CVE-2026-31431 | Copy Fail（AF_ALG + splice + authencesn） | fixed |
| CVE-2026-43284 / CVE-2026-43500 | Dirty Frag（xfrm-ESP + RxRPC） | fixed |
| CVE-2026-43499 | GhostLock（futex） | fixed |
| CVE-2026-43503 | DirtyClone | fixed |
| CVE-2026-46300 | Fragnesia | fixed |
| CVE-2026-46331 | net/sched act_pedit | fixed |
| CVE-2026-98432 | IPv4 TCP/MPTCP UAF（Anthropic） | fixed |
| CVE-2026-99999 | PwnEscape（VM 读宿主内存） | fixed |
| CVE-2026-99362 | NFS2ROOT（nfsd） | fixed |
| CVE-2026-23209 | macvlan | fixed |
| CVE-2025-38352 | POSIX CPU timer | fixed |
| **CVE-2026-145930** | **Dirty Wrap（kTLS）** | **vulnerable（源码已核：5.10.275/276 无修复）** |
| **CVE-2026-64564** | **SCTPhantom（SCTP ASCONF）** | tracker 标 vulnerable；**源码/changelog：5.10.272-1 起已修** |
| **CVE-2026-53359 + CVE-2026-46113** | **Januscape（KVM Shadow MMU UAF，guest→host）** | **vulnerable**（引入于 2.6.36；需嵌套虚拟化/KVM 客户机；威胁模型不同） |
| CVE-2026-23111 | nf_tables `nft_map_catchall_activate` 取反 UAF（userns+nftables LPE） | tracker 标 vulnerable；**5.10.275 源码无该函数 → 不适用（假阳性）** |

### 4.4 审计结论

1. **数量上**：phase33b 只列了 2 条，而 ELTS 未修列表有 6,374 条；矩阵是「有公开利用/验证的近期候选」短名单，不是全量，文档应明确这一点。
2. **实质上**：在「应用进程 → 宿主 root」威胁模型下，**没有发现被 phase33b 漏掉的、5.10 代码中实际存在且公开可利用的其它候选**；2026 年公开 LPE 与 KEV 内核条目在 bullseye 均已修。
3. **补充候选**：
   - KVM Januscape（CVE-2026-53359 / 46113）：5.10 确实 vulnerable，但只有恶意 VM guest 可利用（guest root → host kernel），与当前从 Node 进程出发的链无关；若目标宿主同时是 KVM 宿主机（有嵌套虚拟化）才另算。
   - nf_tables CVE-2026-23111：tracker 假阳性，不适用于 5.10。
4. **方法学**：tracker 的 `vulnerable` ≠ 代码存在；每个候选至少核对 ① 上游 `Fixes:` 提交的引入版本、② 目标分支源码里函数/代码形态是否存在、③ Debian changelog 是否已随 stable rebase 带入。SCTPhantom 是「tracker 说 vulnerable、源码已修」的反向例子；CVE-2026-23111 是「tracker 说 vulnerable、源码根本没有」的假阳性例子。

---

## 5. 对 root 链的影响（不写成已提权）

| 目标内核假设 | Dirty Wrap | SCTPhantom | 说明 |
|---|---|---|---|
| bullseye 5.10.275-1（ELTS 最新） | **vulnerable**（条件候选） | **已修**（5.10.272-1 起） | 仅剩 Dirty Wrap |
| bullseye 5.10.x < 5.10.272-1（如主机停在 2026-05 更新） | **vulnerable** | **vulnerable** | 两者均为条件候选（弱信号，非证据） |
| bullseye `linux-6.1` ≥ 6.1.195-1~deb11u1 | fixed | fixed（≥ 6.1.187-1~deb11u1） | 两候选均排除 |
| 其它/自编译 | 按上游修复版本对照 | 同 | 需快照 |
| **UNKNOWN（当前）** | **条件候选** | **条件候选（取决于内核包版本）** | 无 `uname -r` / 内核包版本不下结论 |

- 到宿主 root 仍需：① 应用进程代码执行（phase36a：目标路径 UNVERIFIED）；② 进程身份允许（非宿主 root）；③ 内核未修 + 模块可用 + seccomp/AppArmor 不阻断；④ 在目标上实际执行（本轮 0 次）。
- **公开复现/实验机结果只用于说明「若内核为对应版本则存在提权路径」，不构成 BBR 目标已提权。**

---

## 6. 产物与副作用

- 对目标：2 次可达性探测（01:38），0 个完成请求，0 提权，0 写操作。
- 外部：抓取 Freexian ELTS tracker（CVE-2026-145930 / CVE-2026-64564 / CVE-2026-23111、`source-package/linux` 全量页、ELA-1946-1 / ELA-1821-1、ELTS pool 列表）、Debian security tracker（两 CVE + CVE-2026-23111）、kernel.org / GitHub 上游提交（80a1419、9b2854f、628bd3e、f41c5d1）、`gregkh/linux` v5.10.274/275/276 源码文件（`tls_sw.c`、`sm_make_chunk.c`、`nf_tables_api.c`）、Debian `linux_5.10.275-1.dsc` / `.debian.tar.xz`、CISA KEV JSON（2026-12-17 版）。
- 产物：`phase36b/REPORT.md`、`findings.json`、`kernel_candidate_audit.json`、`evidence/`（ELTS 页面/JSON、KEV JSON、5.10.275 源码片段、Debian changelog 提取、上游提交记录）。

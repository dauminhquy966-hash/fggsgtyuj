# 多 CVE 组合 → root：可行链评估（2026-12-18 02:00–02:20 CST，目标零请求）

目标栈：`txzxkf.com` → `38.55.99.8`（nginx **1.20.1**、OpenSSH 7.4p1、Go/PocketBase 服务端、推断 CentOS 7 / glibc 2.17 / kernel 3.10，内核小版本与补丁级未知）。
本轮问题：**“要 root，不是把 worker 打崩——哪些 CVE 能组合到 root？”**
本轮所有实验在 VPS `104.248.156.75` 的本地容器/本地仓库完成，**对目标 0 请求**。

---

## 0. 直接结论

1. **公开信息里不存在已在目标同构栈（nginx 1.20.1 + CentOS 7 / glibc 2.17）上验证过的端到端 root 链。**
2. 到 root 必须两段叠加：
   - **阶段 I（远程 → 低权执行）**：预认证 nginx worker 代码执行；
   - **阶段 II（worker → root）**：CentOS 7 本地提权。
3. 阶段 I 唯一“ASLR 无关、公开可跑”的组合是 **CVE-2026-9256 PoolSlip × CVE-2026-42945 Rift**（`y198nt/Nginx-chain-Rift-Poolslip`，参考环境 `nginx:1.30.0` / glibc 2.41，~90%/fresh worker，落地身份 worker uid 101）。两原语在 1.20.1 上我们已分别本地复现，但**组合链的偏移/堆几何绑定 glibc 2.41 + 1.30.0 构建，没有 glibc 2.17 / nginx 1.20.1 的公开移植**，且目标线上配置不可见（触发请求本身即溢出载荷，无安全 oracle）。
4. 阶段 II 在 CentOS 7 上**没有现成公开链**：GhostLock（CVE-2026-43499）的 el7 武器化需 root-in-namespace；Fragnesia / Copy Fail 需 3.10 不具备或未证实的模块路径；nginx2root 的 SCTP 内核原语为 4.15+ 内核，CentOS 7 3.10 不适用。**CVE-2026-136270（glibc OUTPUT_CHARSET 格式化串）本轮首次在 CentOS 7 stock setuid 上验证到“注入真实发生”**，但被 FORTIFY 与“日文目录不含 ヮ→`%n`”卡在 leak/crash 级，仍无可用写原语。
5. 因此当前合理的行动顺序是：**先在本地补齐“1.20.1/CentOS7 上的阶段 I 可复现”再做阶段 II**；在这两步复现前不建议对线上做任何触发（一次盲触发就是溢出/崩溃且不可观测）。

---

## 1. 阶段 I：目标版本命中的预认证 nginx 原语（nginx 1.20.1）

| CVE | 影响范围 | 前提配置/条件 | 公开 PoC 到达 | 对目标可行性 |
|---|---|---|---|---|
| **CVE-2026-42945** "Rift" | 0.6.27–1.30.0 ✅ | `rewrite` 替换串含 `?` 并随后引用捕获组（如 `set $var $1`）；溢出仅 URL-safe 字节，单用需信息泄露或 ASLR-off | 官方 PoC 硬编码地址（`setarch -R`）；lab 崩溃/受限 RCE | 原语在 1.20.1 本地已触发（worker SIGABRT）；单用无 ASLR 绕过 |
| **CVE-2026-9256** "PoolSlip" | 0.1.17–1.30.1 ✅ | 重叠捕获组 rewrite（如 `^/search/((.*))$ → /lookup?$1$2`）+ 把 `$args` 反射回响应的 sink | 越界读泄露 libc/heap + 崩溃；单独非 RCE | 原语在 1.20.1 本地已触发（worker SIGABRT）；单独无写原语 |
| **42945 + 9256 组合** | 同时命中 ✅ | 目标配置需**同时**具备：Rift 形态 rewrite、重叠捕获 rewrite、`$args` 反射 sink（如 degraded search 页）、`limit_conn` 类 cleanup 对象 | **ASLR 无关 `system()`**，参考仅 `nginx:1.30.0` Debian13 glibc 2.41，~90%/fresh worker | **未移植**到 glibc 2.17/1.20.1；目标配置未知 → 盲打 |
| CVE-2026-123007（kit） | 1.9.5–1.31.8 ✅ | HTTP/2 单连接流控计数溢出；119 GiB 同连接重放 | 课程 kit 完整 RCE 仅 1.31.8 Debian13 profile 本地成功 | 目标侧 ~2.4 MB/s → ≈14.8 h 连续单连接上行；计数在单 `ngx_http_v2_connection_t`，不能多连接分摊 → 线上不可行 |
| CVE-2026-123634 | 0.6.18–1.31.8 ✅ | resolver + 变量 `proxy_pass` + `mirror` | 无公开 RCE PoC | 配置未知，无原语 |
| CVE-2026-123633 | 1.19.7–1.31.8 ✅ | HTTP/2 + `proxy_pass` + 连接槽压力 | 无公开 RCE PoC | 配置未知，无原语 |
| CVE-2026-121810 | 需 HTTP/3 | HTTP/3 + `proxy_pass` | 无公开 PoC | 目标无 h3 迹象 |
| CVE-2026-113425 | mail proxy | mail `proxy on` + `auth_http` | 无公开 PoC | 目标未开放 mail 端口 |
| 137663 / 141128 / 141133 / 118899 / 125283 | 1.20.1 命中 | 丢弃 body UAF / TLS1.3 keepalive / `$document_root` 泄露 / TLS1.3 死循环 / alias+try_files 溢出 | 公开仅崩溃或信息泄露（141133），无 RCE 链 | 141133 可作辅助泄露，未验证可组合 |

**阶段 I 判定**：只有 42945+9256 具备“到 `system()`”的公开形态，但其可移植性与目标配置命中均未验证；其余要么不可行（123007 流量、无 PoC 条目），要么不在目标攻击面。

---

## 2. 阶段 II：CentOS 7（glibc 2.17 / kernel 3.10）本地提权候选

| 原语 | 版本命中 | 武器化所需条件 | 现状/阻碍 |
|---|---|---|---|
| **CVE-2026-43499 GhostLock**（rtmutex） | 2.6.39-rc1→7.1-rc1 ✅ | 触发无特权；**el7 链需 root-in-namespace**（特权容器）才可用 `/proc/self/pagemap` 真 PFN、`/proc/kcore`、`/proc/kallsyms` | `lkeld/cve-2026-43499-poc` README 明确 el7 全无特权链因 3.10 `BUG_ON`、无 CEA、pagemap gating 被结构性阻断 → **nginx worker 场景不适用** |
| **CVE-2026-136270** glibc OUTPUT_CHARSET | glibc 2.2–2.44 ✅（RHEL7 无修复） | setuid/setgid 程序继承 `OUTPUT_CHARSET`；翻译文本被转成含 `%` 字节并被当作 `printf` 族**格式串** | **本轮新验证（见 §3）：注入真实发生；但无 `%n` 生成、FORTIFY 拦截 `%n`、无公开 stock 利用** |
| **CVE-2026-46300 Fragnesia** | 3.9–5.10.257（3.10 在区间） | 需 `esp4/esp6/espintcp`（espintcp 为 5.6+） | el7 3.10 无 espintcp → 未证实/大概率不适用 |
| **CVE-2026-31431 Copy Fail** | 需 `algif_aead` + splice 页缓存写 | 2017 后内核路径 | CentOS7 3.10 是否有 algif_aead 未证实（很可能没有） |
| DirtyFrag（xfrm ESP / RxRPC） | xfrm 路径 | 需相应子系统/触发路径 | 3.10 适用性与版本未知 |
| nginx2root 的 SCTP 内核原语 | 4.15+ 引入 | 需 SCTP | **CentOS 7 3.10 不适用** |
| 其它 3.10 内核 CVE | — | 需具体版本/补丁级 | 目标 `3.10.0-1160.x` 小版本与 2026 ELS 补丁级未知 |

**阶段 II 判定**：worker → root 无现成公开链。最近的是 136270，但只到“可注入 `%s`/`%d` → 信息泄露/崩溃”级。

---

## 3. 本轮新增实验：CVE-2026-136270 在 CentOS 7 stock setuid 上的可行性（本地，零目标请求）

环境：VPS Docker `centos:7`（CentOS 7.9.2009，**glibc 2.17-317.el7**，shadow-utils 4.6-5.el7，util-linux 2.23.2-65.el7）。
证据：`evidence/root_chain_local_20261218.txt`。

### 3.1 静态：stock setuid 二进制确有 `gettext()` → 格式串 调用点
对 10 个 CentOS 7 setuid 二进制反汇编，统计 `gettext` 返回值直接进入 `printf` 族格式参数寄存器的调用点（`objdump -d` 邻居窗口+寄存器追踪）：

| 二进制 | 调用点（按函数） |
|---|---|
| chage | `__fprintf_chk` 32、`__printf_chk` 5 |
| chsh | `__printf_chk` 4、**`warnx` 6、`warn` 1**、`__fprintf_chk` 2 |
| gpasswd | `__fprintf_chk` 36、`__printf_chk` 4 |
| groups | `__fprintf_chk` 5、`__printf_chk` 6 |
| mount | `__fprintf_chk` 17、**`warnx` 20、`warn` 6**、`__printf_chk` 6 |
| newgrp | `__fprintf_chk` 16、`__printf_chk` 1 |
| passwd | `__printf_chk` 10、`__fprintf_chk` 10 |
| su | `__printf_chk` 5、**`warnx` 3、`warn` 8**、`__fprintf_chk` 2 |
| umount | `__fprintf_chk` 4、`__printf_chk` 2、**`warnx` 9、`warn` 4** |
| unix_chkpwd | 0 |

（`passwd` 例：`call dcgettext@plt; mov %rax,%rsi; mov $1,%edi; call __printf_chk@plt`，即 `__printf_chk(1, gettext(msg), arg)`。）

### 3.2 动态：AT_SECURE 下 OUTPUT_CHARSET 注入在 stock setuid `chsh` 上真实生效
容器内装入从 CentOS 7 RPM 提取的 `shadow.mo` / `util-linux.mo`（ja）并编译 `ja_JP.utf8`，以 `nobody` 运行 setuid `/usr/bin/chsh -x`：

- `LANG=ja_JP.UTF-8 LC_ALL=ja_JP.UTF-8`（无 OUTPUT_CHARSET）→ 输出正常 UTF-8 日文；
- 追加 `OUTPUT_CHARSET=ISO-2022-JP` → 输出出现 `^[$B%*%W%7%g%s^[(B:` 等 ISO-2022-JP 转换后字节，**程序未报错，转换确实发生在 setuid 进程内**。

### 3.3 阻断点（为什么仍到不了 root）
1. **FORTIFY 杀 `%n`**：CentOS7 libc 含 `*** %n in writable segment detected ***` 字符串；本地实测 `__printf_chk(1, heap_fmt_with_%n, ptr)` → `SIGABRT (exit 134)`。`passwd/gpasswd/chage/newgrp/groups` 的 `gettext→__printf_chk` 路径无法用 `%n` 写。
2. **非 FORTIFY 的 `warn/warnx` 路径存在（chsh/mount/su/umount）**，但**日文目录不生成 `%n`**：
   - util-linux ja：1213 条中 1061 条含片假名；shadow-utils ja：555 条中 541 条含片假名；
   - 经 ISO-2022-JP 转换共注入 `%s` 1325、`%d` 105、`%9/%/` 等大量指令，**`%n` = 0 条**（需码位单元格 0x6e 的片假名 ヮ，全部目录未出现）；
   - glibc `libc.mo` ja 1403 条同样无“转换生成”的 `%n`（唯一含 `%n` 的条目是 glibc 断言格式串原文自带的 `%n`）。
   - 因此 stock 路径最高只能得到错位的 `%s`/`%d` 读取（泄露或崩溃），**没有可控写原语**，更谈不上“公开可用的 stock setuid exploit”。
3. 目标是否安装 ja_JP locale 与 ja 语言包未知（glibc-common + shadow-utils/util-linux 默认带 `.mo`，但 locale-archive 是否含 ja_JP 取决于系统安装）。
4. 公开 PoC（`Ssss4562/cve-2026-136270-poc`）自带 setuid 实验靶 `victim.c`（`printf(gettext(...), arg, arg)`）；**不是**可打 stock setuid 的通用 exploit。

---

## 4. 组合结论与下一步（全部本地，先不碰线上）

- 目前唯一理论两段链：**[PoolSlip × Rift 移植到 nginx 1.20.1 / glibc 2.17 → worker]** + **[CentOS 7 本地 LPE（缺原语/未证实）]**。两段都需先在本地兑现，线上才谈得上“再动手”。
- 下一步（建议顺序）：
  1. 在 VPS 搭 **CentOS 7 + nginx 1.20.1 + glibc 2.17** 同构靶（源码编译或 EPEL7 RPM），把 `Nginx-chain-Rift-Poolslip` 的常量重标定（libc `system` 偏移、libpcre 锚点差、heap 几何、`N_PAD/K_ESC/TARGET_OFF/REC_RUNS` 等），目标是在 1.20.1 上拿到 worker `system()` 的可复现证明。
  2. 若 1 成功：继续在同一靶验证阶段 II 候选（136270 是否存在其它 locale/catalog 组合可注入 `%n` 且 `warnx` 可变参数槽可控；3.10 内核 LPE 清单需具体内核小版本/配置核对）。
  3. 若 1 失败（偏移无法收敛/1.20.1 布局不成立）：说明该链对目标不可用，需回到 App/凭据面或其他组件找入口。
- 线上请求：仅当本地两段至少“阶段 I 成功且阶段 II 有现实候选”后，再评估是否在批准窗口做一次盲读配置命中（触发即溢出，风险自负）。

# root 链缺口逐条对照 +「前提能否创造」评估（PH10-GAPMAP-01 / PH10-VM310-HTTPD-01）

目标：`txzxkf.com` → `38.55.99.8`（nginx 1.20.1 / 推断 CentOS 7 / OpenSSH 7.4p1 / 自研 Go + PocketBase 0.27–0.36）
时间：2026-12-18 10:20–10:50 UTC（18:20–18:50 CST）
性质：**目标零请求**。线上数据全部引用既有轮次；本轮新实验只在 VPS `104.248.156.75` 的本地 KVM VM（CentOS 7.9 / 3.10.0-1160 / SELinux Enforcing）里做。
起因：操作者指出上一轮「配置不符 → 不适用」的判定过于草率，要求：**每条 root 链精确列出缺什么 → 针对缺口去找 CVE → 对每个「不匹配」的漏洞讲清原理，并评估前提能否由攻击者创造**。

---

## 0. 直接回答

1. **4 条端到端候选、10 个阶段 II 候选、全部 nginx 1.20.1 命中 CVE，逐个按「缺什么」去查 CVE 库的结果：能补上缺口的 CVE = 0 个。** 没有任何新 CVE 能替代 123007 的 104 GiB 流量下界，也没有任何 CVE 能替代 PoolSlip×Rift 缺失的 nginx.conf 指令。
2. **「不匹配」不是一类东西，分 5 类**（§1）：只有 **T3 运行期状态**（连接数、并发流、TLS 状态、头部长度）能由远程请求创造；所有命中 CVE 的缺口要么落在 T1（协议算术）/ T2（nginx.conf 指令）/ T4（主机环境）/ T5（需攻击者可控的上游或 DNS），要么虽可造出状态但只到 **DoS/崩溃级**（123633、141128、118899）。
3. **本轮把两个「未闭环」的不匹配在本地 VM 里实测闭环为阴性**（PH10-VM310-HTTPD-01，以真实 systemd `httpd_t` 域 + uid 1000 运行）：
   - **PackageKit CVE-2026-41651 从 nginx worker 域不可达**：D-Bus `CreateTransaction` 被 SELinux 拒（`AccessDenied ... 0 matched rules ... destination=packagekitd`）；且 `httpd_t` 对 `rpm_script_tmp_t` 无 `execute` 权限。上一轮「unconfined 下 2/2 成功」只在非 worker 域成立。
   - **sudo CVE-2021-3156 双不成立**：全更新 7.9 的 `sudo-1.8.23-10.el7_9.3` 已修（changelog 含 CVE-2021-3156，`sudoedit -s /` 直接 usage）；且 `httpd_t` 下 sudo 可执行但**无域转换**（`application_exec_type ... execute_no_trans`，无 `type_transition`）→ 即便未修也只能在 `httpd_t` 域内拿受限 root（读不了 `shadow_t`）。
   - 同轮确认 3.10 VM **无 `algif_aead` / `algif_skcipher` / `espintcp` / `tls`(kTLS) 模块**（`CONFIG_CRYPTO_USER_API_AEAD` 未置）→ Copy Fail / Fragnesia / Dirty Wrap 在 3.10 上连「创造条件」的子系统都不存在。
4. **结论不变且更硬：远程到 root 的链 0 条。** 不是「没找够 CVE」，是每条链的缺口都落在远程请求无法创造的类别里；唯一可造的远程状态（h2 连接槽压力 / TLS1.3 长连接）只能打崩 worker，不能到 root。

---

## 1. 分类法：什么叫「创造条件」

| 类型 | 缺的是什么 | 远程请求能否创造 | 说明 |
|---|---|---|---|
| **T1 协议/算术下界** | 帧数 × 帧长由协议位宽与记账方式决定 | ❌ | 例如 123007 回绕 64 位 `send_window` 必须 2^33 个 `WINDOW_UPDATE`（增量 31 位、13 B/帧）；记账在单连接 `ngx_http_v2_connection_t`，多连接不能摊薄 |
| **T2 nginx.conf 指令** | `rewrite` / `alias` / `try_files` / `map` / `ssi` / `mirror` / `resolver` / `slice` / `charset_map` / `grpc_pass` 等指令的存在与组合 | ❌（只能盲测是否已存在） | 攻击者不能改配置文件；只能发请求去「命中」已存在的形态。目标已做 386 路径扫描 + 4 个定向触发 |
| **T3 运行期状态** | 连接数、并发流、窗口、TLS1.3 长连接、请求头长度、时序、堆布局 | ✅（但受配置上限约束） | 唯一可创造的一类；本次逐条评估能造出什么结果 |
| **T4 主机环境状态** | SELinux 域/boolean、polkit/sudo/PackageKit 版本、内核模块、nginx 启动方式、构建类型 | ❌（需已有本地 shell 才能核对/改动） | 远程只能推断，不能改变 |
| **T5 需攻击者可控的第三方能力** | 攻击者可控的 upstream 主机、可控 DNS 服务器 | ❌ | 目标 `/api/*` 上游固定为本机 Go 服务；无变量 `proxy_pass`/`resolver` 迹象 |

---

## 2. 四条端到端候选：逐条精确缺口 → CVE 检索 → 判定

### 2.1 链 A1 = CVE-2026-123007 → 阶段 II

**已有**：版本命中（1.9.5–1.31.8）；线上 oracle 已证（`WINDOW_UPDATE_ACCEPTED_OVER_QUEUED`，PH10-01）；本地 `nginx:1.20.1` 两次 Rapid7 崩溃证明（worker SIGSEGV）；目标形态脚本 `rapid7_target_ready.py` 已在本地靶跑通（33,752 B index + `Range: bytes=0-895`）。

| 缺口 | 精确内容 | 类型 | 去 CVE 库找的结果 | 能否创造 |
|---|---|---|---|---|
| A1-1 | **回绕流量**：连接级 `send_window` 是 64 位 `ssize_t`；每帧 `WINDOW_UPDATE` 增量上限 `MAX_WINDOW=2^31-1`（31 位字段），13 B/帧 → 最少 2^33 帧 ≈ **104 GiB**（单 TCP/h2 连接）；Rapid7 crash 级路径 ~66 GB（8.6 GiB carrier + 52 GiB WINDOW_UPDATE）。VPS→目标实测 ~2.4 MB/s ⇒ **7.6–12.6 h 连续单连接上行** | T1 | 无。没有任何 CVE 能降低帧数：增量位宽是协议规定；`send_queued` 只决定「超发是否被接受」（oracle 1 帧即证），不影响回绕所需总额；记账按连接，不能多连接分摊 | ❌ |
| A1-2 | **完整 RCE 的堆布局**：回绕后第二段 copy 的偏移/几何绑定目标构建（源码编译 vs nginx.org EL7 RPM、编译选项）；公开 kit 只有 1.31.8 画像。本地 1.20.1 源码与 RPM 两种构建都可标定，但目标构建类型远程不可读 | T4 | 无。可能给地址泄露的 141133（`$document_root`）/60005（slice）都要 T2 配置，目标不成立 | ❌ |
| A1-3 | **阶段 II**（拿到 worker 后 → root） | T4 | 见 §4：默认 systemd+Enforcing 下 PwnKit/PackageKit/sudo 全阴性 | ❌ |

**判定**：关闭。A1-1 是数学下界，不是配置问题；A1-2/A1-3 都建立在 A1-1 已不可行的前提下。

### 2.2 链 A2 = CVE-2026-9256 PoolSlip × CVE-2026-42945 Rift → 阶段 II

**已有**：本地同构靶（CentOS 7 + glibc 2.17 + nginx 1.20.1，源码构建与 nginx.org EL7 RPM 两种）worker 级 `system()` 已证（v5e/v5f 2/2；v5r 3/3）；ASLR 由 PoolSlip 泄露自解，不依赖外部 CVE；线上 123007 oracle 证明版本未修。

| 缺口 | 精确内容 | 类型 | 去 CVE 库找的结果 | 能否创造 |
|---|---|---|---|---|
| A2-1 | **Rift 形态 rewrite**：同一 location 里 `rewrite <regex> <replacement含?>;` 紧跟 `set $var $1`（未命名捕获）。线上 4 号触发 `GET /api/A*349 + '+'*969` 返回 PB 404 → `/api/*` 直代，无此形态 | T2 | 无。141133/60005 是「泄露」不是「rewrite」；没有任何 CVE 能在没有 rewrite 指令的 location 里凭空造出脚本引擎两遍执行 | ❌ |
| A2-2 | **重叠捕获 rewrite**：`^/v/((.*))$` 类正则 + 替换串引用 `$1$2`。线上 `/v/+`×2000 → 200 SPA index（try_files 兜底） | T2 | 无 | ❌ |
| A2-3 | **`$args` 反射 sink**：503/降级页或 redirect 回显 `$args`（PoolSlip 泄露 libc/heap 的出口）。目标 SPA index 固定 33,752 B 不回显 query；PB 404 是固定 JSON；301 仅 80→443 | T2 | 无 | ❌ |
| A2-4 | **cleanup 对象**（参考链用 `limit_conn` 等产生可被溢出改写的 `pool->cleanup`）。目标无 `limit_conn` 迹象，但这不是硬前提（溢出可直接改写其它池指针），属堆几何标定项 | T2 | 无 | ❌ |
| A2-5 | ASLR 绕过 | — | 本链自带（PoolSlip 泄露），无缺口 | — |

**判定**：关闭。缺的是**指令**，不是**状态**；请求侧能造的（URI、`+`、args、并发、连接关闭时序）已经全部具备，仍然进不了原语。

### 2.3 链 B1 = PwnKit（CVE-2021-4034）作为阶段 II

**已有**：本地 VM unconfined_t → 完全 root（读 `/etc/shadow`）；systemd `httpd_t` + `httpd_tmp_exec=off` → AVC 阻断；`httpd_t` + `httpd_tmp_exec=on` → `httpd_t` 域内 uid 0 受限 root（读不了 `shadow_t`）；非 systemd 手工启动 → `unconfined_t` 完全 root。

| 缺口 | 精确内容 | 类型 | 去 CVE 库找的结果 | 能否创造 |
|---|---|---|---|---|
| B1-1 | 阶段 I 远程执行（0 条） | — | 见 §2.1/2.2/§3 | ❌ |
| B1-2 | polkit 未修：`polkit-0.112-26.el7` 命中，修复版 `0.112-26.el7_9.1`；目标补丁级未知 | T4 | 无绕过 PwnKit 的替代 CVE；polkit 后续 CVE 需已认证/本地会话 | ❌ |
| B1-3 | worker 域能执行/加载自写文件：systemd 启动 → `httpd_t` 且 `httpd_tmp_exec=off`（默认）阻断；面板/rc.local/手工启动 → `unconfined_t` 可用 | T4 | 无 | ❌（远程改不了启动方式与 boolean） |

**判定**：远程不可达。若运营侧确认 nginx 非 systemd 启动且 polkit 未升级，则在「已有 shell」前提下可用——但 shell 为 0。

### 2.4 链 B2 = sudo Baron Samedit（CVE-2021-3156）

**更正上一轮口径**：「版本命中 1.8.23-10.el7」不精确。RHEL7 修复版是 **`sudo-1.8.23-10.el7_9.1`**；全更新 7.9 实测是 **`1.8.23-10.el7_9.3`**（`rpm -q --changelog sudo` 含 CVE-2021-3156；`sudoedit -s /` 直接打印 usage）→ **已修**。只有未打 2021 补丁的 1.8.23-10.el7 / el7_8 才命中。

| 缺口 | 精确内容 | 类型 | 结果 | 能否创造 |
|---|---|---|---|---|
| B2-1 | 阶段 I shell | — | 0 | ❌ |
| B2-2 | sudo < 1.8.23-10.el7_9.1 | T4 | 2021 年的洞，2026 年全更新机器默认已修；目标补丁级未知但大概率已更 | ❌ |
| B2-3 | 从 worker 域拿「完全 root」：本轮 VM 实测 `httpd_t`(uid 1000) 下 sudo **可执行**（`allow httpd_t application_exec_type : file { ... execute execute_no_trans }`，`sesearch -T` 无 `type_transition`）→ 漏洞利用只会留在 `httpd_t` 域，得到受限 root（`allow httpd_t shadow_t` 无 read 规则），与 PwnKit 开 boolean 同一级别 | T4 | 见 §4.1 | ❌ |

**判定**：关闭（补丁 + 域限制 + 无 shell，三重）。

---

## 3. nginx 1.20.1 命中 CVE 全表：原理 → 缺失前提 → 类型 → 能否创造

| CVE | 根因 / 原语（一句话） | 触发所需（指令= T2 / 状态= T3） | 目标现状 | 类型 | 远程能否创造 | 到 root? |
|---|---|---|---|---|---|---|
| 123007 | 连接级流控校验漏算 `send_queued` → 超发被接受 → 64 位 `send_window` 可回绕 → 越界读写 | h2（T3，有）；回绕 2^33 帧 104 GiB（T1） | oracle 已证 | T1/T4 | ❌ | ❌ |
| 123633 | h2 连接在「可复用列表」里却已开始处理请求（半截 HEADERS → 标记 reusable → 补齐后建流）→ 连接槽耗尽时 `ngx_drain_connections()` 关闭/释放该连接 → UAF | h2 ✓ + `proxy_pass` ✓（`/api/*`）+ 连接槽压力（T3，可造）；利用另需 nginx 能向**攻击者可控主机**发起 TCP（T5） | 上游固定本机 Go，不可控 | T3+T5 | 状态✅ / 利用❌ | ❌（仅崩溃） |
| 123634 | resolver 响应处理 UAF：`resolver` + 变量 `proxy_pass` + SSI/mirror 子请求同时解析同名 | 三条指令（T2）+ 攻击者 DNS（T5） | 无变量 proxy_pass / SSI / mirror 迹象 | T2/T5 | ❌ | ❌ |
| 125283 | 同 location `alias`+`try_files` 且 `try_files` 引用由 map 正则捕获参与的变量 → lengths 预测长度 > values 实际输出 → `len - alias` 整数下溢 → `ngx_memmove` 越界 | 三条指令同 location（T2） | try_files 是 root 下 SPA 兜底，无 alias+try_files | T2 | ❌ | ❌ |
| 137663 | 丢弃请求体（`r->discard_body`）期间创建子请求 → UAF | `ssi`/`mirror`/`auth_request`/`add_before_body` 之一（T2） | 无子请求指令；try_files 是内部重定向不是子请求 | T2 | ❌ | ❌ |
| 141133 | `$document_root` 回显未初始化内存 | root/alias 用含变量（可含 NUL）路径 + 回显 `$document_root`（T2） | 无动态 root/回显 | T2 | ❌ | ❌（仅泄露） |
| 42533 | regex `map` 捕获变量在 map 输出变量之前被引用 → 脚本 copy 状态被串改 → 堆溢出 | regex map + 引用顺序（T2）+ 头 ≥16 KB 缓冲（T3，受 `large_client_header_buffers` 上限） | 无 regex map；16,396 B 头 → 400 ⇒ 单缓冲 <16 KB | T2+T3 | ❌（缓冲可调不可越配置上限；map 造不出） | ❌ |
| 15176 | `alias` + 改 URI 的 `rewrite` + 读 `$request_filename` → 堆越界写 | 三条指令同 location（T2） | 4 号触发 200 SPA，未命中 | T2 | ❌ | ❌ |
| 42945 Rift | `rewrite` 替换串含 `?` + 后续 `set $v $1` → 长度遍/值遍不一致 → 堆溢出 | 两条指令（T2） | 4 号触发 PB 404，未命中 | T2 | ❌ | ❌ |
| 9256 PoolSlip | 重叠捕获 rewrite + 替换串多次引用 → 堆溢出/越界读泄露 | 指令（T2） | 3 号触发 200 SPA，未命中 | T2 | ❌ | ❌ |
| 141128 | TLS1.3 keepalive 段错误 | TLS1.3 长连接（T3） | TLS1.3 ✓ | T3 | ✅ → 仅 DoS | ❌ |
| 118899 | TLS1.3 读请求体死循环 | TLS1.3 连接（T3） | TLS1.3 ✓ | T3 | ✅ → 仅 DoS | ❌ |
| 48142 | charset `recode_from_utf8()` 越界读 | `source_charset` 实际转换（T2） | 只有 `charset utf-8` | T2 | ❌ | ❌ |
| 42934 | charset + `charset_map` + `proxy_buffering off` 越界 | 三条指令（T2） | 无 charset_map；/api 默认 buffering | T2 | ❌ | ❌ |
| 42055 | `grpc_pass`/PROXY v2 相关越界 | 指令（T2） | 无 | T2 | ❌ | ❌ |
| 56434 | `ssi on` + `proxy_pass` + `proxy_buffering off` UAF | 指令（T2） | 无 | T2 | ❌ | ❌ |
| 60005 | 未命名正则捕获 + `slice` 指令或后台缓存更新 → 未初始化内存泄露 | 指令（T2） | 无 | T2 | ❌ | ❌ |
| 40701 | ssl 模块：`ssl_verify_client on/optional` + `ssl_ocsp on`/resolver（mTLS 场景） | 指令（T2）+ OCSP responder | 无 mTLS 要求迹象 | T2/T5 | ❌ | ❌（崩溃级） |
| 1642 | https upstream 越界 | `proxy_pass https://`（T2） | 上游本机 Go（http） | T2 | ❌ | ❌ |
| 27654 dav / 27784+32647 mp4 / 97205 aio / 23419 多 vhost TLS 缓存 / mail 系（27651、28753、53859、113425）/ h3（121810）/ PROXY v2+stream（120993、120967、123640） | 各自模块的越界/泄露/UAF | 对应模块或指令（T2） | 未启用/无对应端口/单 vhost | T2 | ❌ | ❌ |
| 141132 / 141135 / 141138 / 132779 | 1.23.0+/h3/1.21.4+ 引入 | — | 1.20.1 不在区间 | — | — | — |

**OpenSSL 1.1.1**（TLS1.3 ⇒ 1.1.1 系）：唯一服务端可达项 35189 需 mTLS 且仅 DoS；45447 PKCS7（nginx 不调用）、84782 DTLS（nginx 无 DTLS）等均不在 nginx 调用路径。
**OpenSSH 7.4p1**：SSHole 123158 需 musl+无 PAM；regreSSHion 8.5p1+；26466 9.5p1+；Terrapin 需 MITM；15473 已实测阴性 → 无。
**PocketBase / Go**：82410 仅 DoS 且无公开触发路径；44166 OAuth2 关闭；38351 已修；Go 6 个 CVE 全 DoS/客户端。

---

## 4. 阶段 II（worker → root）逐条 + 本轮 VM 实测（PH10-VM310-HTTPD-01）

### 4.1 本轮实测：从真实 worker 域 `httpd_t`（uid 1000）看阶段 II

方法：复用 §3.22 的 systemd wrapper 手法——把 `/usr/sbin/nginx`（`httpd_exec_t`）临时换成 wrapper（`setgid(1000); setuid(1000); execl("/bin/bash","bash","/tmp/wrap_out/cmd.sh")`），`systemctl start nginx` 使进程以 `system_u:system_r:httpd_t:s0` 运行；命令输出落到 `/tmp/wrap_out/out.txt`（`system_u:object_r:httpd_tmp_t`）。测试后已恢复真实 nginx 并确认 `active` + 2 个 worker 仍为 `httpd_t`、`httpd_tmp_exec=off`、SELinux `Enforcing`。

结果（`evidence/vm310_httpd_reach_20261218.txt`，脚本 `c7lab/scripts/vm310/vm310_httpd_reach.sh`）：

| 测试项 | 观测 | 判定 |
|---|---|---|
| 域身份 | `uid=1000(labuser) ... context=system_u:system_r:httpd_t:s0` | 真实 worker 域 |
| `pkexec --version` | `pkexec version 0.112`（可执行；PwnKit 仍被 `httpd_tmp_exec=off` 卡在 gconv 加载，§3.22） | PwnKit ❌ |
| `sudo -n id` | `sudo: unable to open /run/sudo/ts/labuser: Permission denied` / `unable to open audit system: Permission denied` / `sudo: a password is required` | sudo 可执行、无域转换 |
| `sudoedit -s /` | 直接打印 `usage: sudoedit ...` | 7.9.3 已修 CVE-2021-3156 |
| PackageKit D-Bus（`CreateTransaction`） | `org.freedesktop.DBus.Error.AccessDenied: An SELinux policy prevents this sender from sending this message to this recipient, 0 matched rules; type="method_call", sender=":1.27" (uid=1000 ...) ... interface="org.freedesktop.PackageKit" member="CreateTransaction" destination=":1.28" (uid=0 ... packagekitd)` | **从 worker 域不可达** ❌ |
| 探针后 `/var/tmp/.suid_bash` | 不存在（事务未发起） | — |
| `sesearch` | `allow httpd_t system_dbusd_t : unix_stream_socket connectto`（仅总线连接）；`allow httpd_t rpm_script_tmp_t` 无 `execute`；`allow httpd_t shadow_t` 无 `read`；`allow httpd_t application_exec_type ... execute_no_trans` | 与观测一致 |
| 内核模块 | `algif_aead ABSENT`、`algif_skcipher ABSENT`、`espintcp ABSENT`、`tls ABSENT`；`esp4`/`esp6`/`sctp` 存在；`xfrm_user` 模块不存在但 `CONFIG_XFRM_USER=y`（内建）；`CONFIG_CRYPTO_USER_API=y`、无 `CONFIG_CRYPTO_USER_API_AEAD` | 见下表 |

### 4.2 阶段 II 全表

| 候选 | 原理/原语 | 缺失前提 | 类型 | 能否创造 | 现状 |
|---|---|---|---|---|---|
| **PwnKit CVE-2021-4034** | polkit `pkexec` 参数数组越界 → 以 root 加载攻击者 gconv 模块 | shell + polkit 0.112 未修 + 域能执行自写文件 | T4 | ❌ | unconfined 完全 root；`httpd_t`+`httpd_tmp_exec=off` 阻断；`on` 仅受限 root |
| **PackageKit CVE-2026-41651** | D-Bus 双 `InstallFiles` 事务 TOCTOU → 以 root 安装攻击者 rpm，`%post` 落 SUID | shell + 已装 PackageKit + **能向 packagekitd 发 method_call** + 能执行 `rpm_script_tmp_t` | T4 | ❌ | unconfined 2/2 成功；**`httpd_t` 实测 D-Bus 被拒（本轮）** |
| **sudo CVE-2021-3156** | `sudoedit -s` 参数解析堆溢出 → root shell | shell + sudo < 1.8.23-10.el7_9.1 + 域 | T4 | ❌ | 7.9.3 已修；`httpd_t` 下无域转换（本轮） |
| GhostLock CVE-2026-43499 | rtmutex PI 链 UAF | el7 链需 root-in-namespace（真 PFN/kcore） | T4 | ❌ | 不适用 |
| Copy Fail CVE-2026-31431 | AF_ALG/splice 页缓存写 | `algif_aead` + 4.14+ 路径 | T4 | ❌ | VM 无 `algif_aead`（本轮） |
| Fragnesia CVE-2026-46300 | espintcp UAF | `espintcp`（5.6+） | T4 | ❌ | VM 无 `espintcp`（本轮） |
| Dirty Wrap CVE-2026-145930 | kTLS 页缓存覆盖 | kTLS（4.20+） | T4 | ❌ | VM 无 `tls` 模块（本轮） |
| Dirty Frag CVE-2026-43284/43500 | xfrm ESP / RxRPC | 引入于 4.10 | — | ❌ | 3.10 无该路径（esp4/esp6 模块存在≠有漏洞代码） |
| nginx2root SCTP 内核原语 | SCTP 子系统 | 4.15+ | — | ❌ | 3.10 不适用（VM 有 sctp 模块） |
| 136270 / 2961 / 4911 / 104619 / 6019 / 32463 | glibc 格式串/iconv、SUSE、libblockdev、sudo 1.9.x | — | — | ❌ | 已关闭/版本不符 |

**阶段 II 判定（更新）**：在「RPM 默认 systemd 启动 + SELinux Enforcing + `httpd_tmp_exec=off` + 全更新 7.9」这一形态下，**worker 域内没有任何可用 LPE**（PwnKit 阻断、PackageKit D-Bus 拒绝、sudo 已修且受限、内核路径缺模块/版本）。唯一可用分支是 nginx 以 `unconfined_t` 启动（面板/手工/rc.local）或 SELinux Permissive——这是**主机状态 T4**，远程不可创造。

---

## 5. 那么「创造条件」到底能造出什么（穷尽）

| 可造的远程状态（T3） | 造出来之后 | 结果 |
|---|---|---|
| h2 流控背压 + 单帧 `WINDOW_UPDATE` 超发 | 123007 漏洞原语（已证） | 只是 oracle；到崩溃/回绕还需 T1 的 66–104 GiB |
| h2 连接槽压力（大量半截 HEADERS / 占满 `worker_connections`） | 123633 UAF 触发条件 | 只能打崩 worker；利用需 nginx 连到攻击者可控上游（T5），目标上游固定本机 Go → ❌；且压满连接槽本身是 DoS 行为 |
| TLS1.3 长连接 / 读请求体 | 141128 段错误 / 118899 死循环 | 仅 DoS |
| 大请求头 | 42533 需要 ≥16 KB 缓冲 + regex map | 16,396 B 已被 400 拒（单缓冲 <16 KB）；且 map 造不出 → ❌ |
| URI/args/方法/Range/并发流/连接关闭时序 | 喂给已存在的 location | 目标只有「`/api/*` 直代 PB」+「其余 try_files SPA 兜底」两种形态，无任何漏洞指令 → 全部不命中（已证） |

**造不出**：nginx.conf 指令（T2）、协议位宽（T1）、主机域/补丁/模块/启动方式（T4）、可控上游与 DNS（T5）。

---

## 6. 能把剩余不确定性一次清零的动作（需主机内只读权限，需操作者授权）

以下任意一条都能把本文所有「未知/未命中」定论（**不是远程可执行，仅列给运营方/操作者**）：

```bash
getenforce; getsebool httpd_tmp_exec
ps -eo user,pid,label,args | grep -E 'nginx|packagekit' | grep -v grep
rpm -q nginx polkit sudo PackageKit kernel glibc
nginx -T 2>/dev/null | grep -nE 'alias|try_files|rewrite|map |ssi |mirror|resolver|slice|charset_map|source_charset|grpc_pass|limit_conn|large_client_header|http2|worker_connections|proxy_pass'
```

- 若 `nginx -T` 出现任一 T2 指令形态 → 对应 CVE 才从「不适用」变为「待本地复现」；
- 若 `ps` 显示 worker 为 `unconfined_t` 且 `rpm -q polkit` 为 `0.112-26.el7`（无 `_9_1`）→ 阶段 II 在「已有 shell」前提下成立（但 shell 仍为 0）；
- 若 `http2` 关闭 → 123007/123633 出局；`worker_connections` 数值决定 123633 压力成本（不影响结论）。

---

## 7. 本轮产物、证据与清理

- 脚本：`phase10_tx/c7lab/scripts/vm310/vm310_httpd_reach.sh`（VPS `/root/phase10_tx/vm310/vm310_httpd_reach.sh`）
- 证据：`phase10_tx/evidence/vm310_httpd_reach_20261218.txt`（93 行完整报告）
- 记录：`phase10_tx/REPORT.md` §3.29、`findings_phase10.json`（PH10-GAPMAP-01、PH10-VM310-HTTPD-01）、`README.md` §21、`HANDOVER.md`
- VM 清理：恢复 `/usr/sbin/nginx` 并 `restorecon`，nginx `active`、2 worker `httpd_t`；`httpd_tmp_exec` 仍 `off`；删 `/tmp/wrap_out`、`/usr/sbin/nginx.real`、`/tmp/httpd_reach_report.txt`、`/tmp/vm310_httpd_reach.sh`；VM `poweroff`（qemu 0 进程）。本轮未装/未删任何包（PackageKit 1.1.10 与 python3 为上一轮所装，保留）。
- 目标 `38.55.99.8`：**零请求、零写入**。

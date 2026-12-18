# bbr 线 root 链清单（初版 2026-12-18 phase26 后；就地修订至 2026-12-19 phase37a）

- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 口径：只统计"理论终点为宿主机 root/命令执行"的链；管理员接管、存储型 XSS、license 伪造单列为"非 root 链"。
- 结论：**候选 root 链 14 条，打通 0 条**（2026-12-19 仍为 0 条；新增候选链 BBR-25 → `caiji/xianyu` → node-fetch v2 流式 br → CVE-2026-111497 三档结论见 §6.15：①内存损坏成立（未在目标执行）②代码执行 UNVERIFIED ③稳定执行不成立；同版本隔离验证见 §6.16）。
- 文档状态（2026-12-19 修订）：第一至五节保留 phase26 时点基线；当前结论以 §6.14（Node 锁定 20.19.5–20.20.2）与 §6.15（Node2Shell 三档 + 内核 root 边界源码复核）为准。§6.3/§6.4/§6.8/§6.9/§6.10/§七 中与 §6.14/§6.15 冲突的旧表述已就地改写并标【已修订】。

## 一、入口侧（外部 → 服务端执行/写文件）：8 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 1 | meeting-app 打包命令拼接（`/api/meeting-app/generate`，appName/version/origin 等进构建命令） | 恒返回「打包环境未就绪」；55 组 envReady/skipEnvCheck/force/gradle/buildCmd 全入库回显但 `generate` 无感；`;sleep 6;#` 无延迟 | 服务端打包环境就绪条件（在本地环境检查，配置层绕不过）+ 构建命令拼接点（需源码/快照） |
| 2 | 上传 → 可控路径/覆盖 → 代码执行 | 所有上传路由文件名服务端随机 `<ts>-<32hex>.<ext>`；filename `../../` 被忽略；路径参数穿越 8 路由 ×7 编码全 404/业务错；nginx 静态穿越 15 条全 404/400；uploads 不被 require/模板消费 | 一个"可控文件名或路径"的原语（当前不存在） |
| 3 | SSRF（BBR-27 DNS 重绑定）→ 内网服务/元数据 → RCE | 可打 127.0.0.1 22/80/443/3000/3306，但仅 GET、不能带 `Authorization`、只回显 title/price/image/description；内部 `:3000/api/license/*` 401 需 Bearer；3306 非 HTTP；无元数据；docker0 无 Docker API、无其它容器 | 能带 Authorization/可控 body/Content-Type 的 SSRF 入口，或内网无鉴权 RCE 服务 |
| 4 | Web Push 盲 POST-SSRF（BBR-33，`push/subscribe` endpoint 未校验）→ 内网 → RCE | 服务端向任意 HTTPS 发 POST（VAPID 头 + aes128gcm 体）；`http://` 被升级/重定向到 https；无响应回读（盲）；内网无 HTTPS 目标 | 内网 HTTPS 服务 + 能读回响应的 SSRF 原语（当前均无） |
| 5 | SQLi → `INTO OUTFILE`/`ATTACH` 写文件 → 执行 | 9 个列表端点 ×7 类 payload（布尔/时间/UNION）全阴性；`admin-login-user` userId 阴性；3306 疑似 MySQL/MariaDB 但引擎未确认 | 注入点本身（不存在） |
| 6 | 命令注入参数点（export/convert/print/图片处理） | `/api/export`、`/api/convert`、`/api/print` 无路由（POST/GET 枚举 2000+ 无命中）；唯一构建/执行面是 meeting-app（同 #1）；时间盲测无延迟 | 执行类参数点（不存在） |
| 7 | 原型链污染 → RCE | phase6 阴性；phase25 `__proto__` 对 `user/renew` 无效 | 污染点（不存在） |
| 8 | settings/配置写入 → 命令或出站 → RCE | 40 键无 build/路径/命令键；telegram/huobi/OSS 写入后 16s 0 出站（phase26）；无命令注入延迟；`vapid_private_key` 泄露只能伪造推送 | 任何把配置值送进 `exec`/文件写/出站的消费点 |

## 二、主机侧（外部直接打主机）：2 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 9 | OpenSSH 8.4p1 / Debian 11 / nginx 组件 CVE | SSHole CVE-2026-123158 实测 `AUTH_REJECTED`（glibc 不符）；CVE-2024-6387 不适用；Debian 11 LTS 2026-08-31 结束；内核版本未知；nginx 版本隐藏（推断 1.20.1）。**后续（§6.9/§6.10/§七）**：CVE-2026-123007 需 AVX-512 EVEX memcpy + 单连接 ~128GB + ≥300Mbps 且无公开 PoC → 不可执行；CVE-2026-123633 仅 DoS + 版本未知；OpenSSH 无服务端未认证 RCE | 精确版本 + 可用未认证 RCE（当前没有） |
| 10 | 本机其它服务直接利用（3306 等） | 公网只开 22/80/443；3000/3306 公网 filtered；3306 仅回环（经 SSRF 观测）；无 Docker API；无其它容器 | 3306 外部不可达，且无 SQL 客户端原语 |

## 三、后渗透提权（依赖"先有执行权"）：4 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 11 | Docker socket → 宿主 root | docker0 存在（172.17.0.1 网关同服务）；2375/2376 关闭；无其它容器；docker.sock 是否存在/权限未知 | 先有 node 执行权 + socket 可写 + Node 进程身份/容器边界 |
| 12 | sudo/cron/systemd 可写点 → root | 纯黑盒不可见 | 先有 shell + `sudo -l`、可写 cron/unit 枚举 |
| 13 | 内核提权（Dirty Pipe / PwnKit / overlayfs） | 内核版本未知（Debian 11 推断 5.10）。**2026-12-19 源码级复核（§6.15）**：Dirty Wrap（CVE-2026-145930）在 bullseye 5.10.275-1 未修（需 tls 模块）；SCTPhantom（CVE-2026-64564）自 Debian 5.10.272-1 起已修（仅 < 5.10.272-1 适用）；其余 2026 公开 LPE 在 bullseye 均已修 | 先有 shell + `uname -r` / 内核包版本 |
| 14 | 容器逃逸 → 宿主 root | Node 是否在容器内未知（docker0 存在，但 172.17.0.1 与 127.0.0.1 服务一致） | 运行态快照（`/proc/<pid>/status`、`uid_map`、`mountinfo`、`capsh --print`） |

## 四、非 root 链（看似但终点不是 root）：3 条

| 链 | 终点 | 说明 |
|---|---|---|
| BBR-25 匿名签发 admin JWT | 管理员会话 | 会话级接管；管理员面没有"写 → 执行"闭环，差最后一跳 |
| 存储型 XSS（BBR-10 / BBR-24 / BBR-26） | 管理员浏览器会话 | 仅会话，不触达文件系统/执行；且已被 BBR-25 取代 |
| license 模块绕过（BBR-28） | 业务授权伪造 | 24 种 nginx 绕过全失败、内部 401；且不是 root |

## 五、汇总

- 14 条全部汇聚到同一个缺失环节：**一个"外部可控 → 服务端代码/命令执行"的原语**（2026-12-19：该原语候选 = CVE-2026-111497，版本门槛已过、代码执行 UNVERIFIED，见 §6.14/§6.15/§6.16）。
- 最有希望但被卡住的两条：#1 meeting-app 门禁（差服务端环境条件/源码）、#3 SSRF 入口升级（差能带 Authorization 的入口）。
- 其余 12 条已实测阴性或纯前置依赖，在当前黑盒面下没有可推进的动作。

## 六、按服务逐项查 CVE（2026-12-18）

> 结论先说（2026-12-19 修订，旧文"后渗透内核 LPE 有 4 条已核实"作废）：**#9 不再是"无可用 CVE"**，nginx 两条未认证 RCE（CVE-2026-123007 / CVE-2026-123633）覆盖目标版本区间且 bullseye 无修复，但 phase31 复核（§6.10/§七）判定 123007 需 AVX-512 + 单连接 ~128GB + ≥300Mbps 且无公开 PoC → 不可执行。入口侧 Node.js Brotli 解码 RCE（CVE-2026-111497）：phase35a 已将目标 Node 锁定为 **20.19.5–20.20.2**（EOL，无修复），版本门槛已过（§6.14）；三档结论见 §6.15。后渗透内核 LPE 经 phase36b 源码级复核：bullseye 5.10 仅 **Dirty Wrap（CVE-2026-145930）** 确认未修；**SCTPhantom（CVE-2026-64564）自 Debian 5.10.272-1 起已修**；2026 年其余公开 LPE 在 bullseye 均已修复（§6.15）。

### 6.1 nginx（版本隐藏；Debian 11 默认 1.18.0-6.1+deb11uX，或 nginx.org 1.20.x；实测 TLS1.3 + ALPN h2，直接终结 TLS，反代 127.0.0.1:3000）

| CVE | 类型 | 影响范围 | 前提 | Debian 11 状态 | 对目标的适配 |
|---|---|---|---|---|---|
| **CVE-2026-123007**（NGINX2Root 核心，CVSS 4.0 9.2） | HTTP/2 流控 `send_window` 整数下溢 → 堆越界读写 → 未认证 RCE | 1.9.5–1.31.8；修 1.30.7 / 1.31.9 | 默认配置 + HTTP/2 over TLS + 64 位；单连接约 128GB 流量、链路 ≥300Mbps；x86-64 glibc 在支持 AVX-512 的 CPU 上选中的 EVEX memcpy；直连（无 CDN） | **无 bullseye 修复**（只有 bookworm DLA-4918-1 / trixie DSA-6642-1） | 目标 HTTP/2 ✓、TLS ✓、直连 ✓、64 位大概率 ✓；未知：CPU 是否 AVX-512、出口带宽、nginx 精确 build。**当前唯一未认证 RCE 候选** |
| **CVE-2026-123633**（同批，CVSS 4.0 9.2） | HTTP/2 代理路径 UAF → RCE/DoS | 1.19.7–1.31.8 | HTTP/2 + 反代后端 + worker_connections 将满 | **无 bullseye 修复** | 目标是反代 ✓；但仅当 nginx ≥1.19.7（1.20.x 命中；1.18.0 不命中） |
| CVE-2026-42945（NGINX Rift，CVSS 4.0 9.2） | `ngx_http_rewrite_module` 堆溢出 → 未认证 RCE | 0.6.27–1.30.0 | 配置含 `rewrite` 且替换串带 `?`、后接 rewrite/if/set、用未命名 PCRE 捕获 `$1/$2` | bullseye 已在 1.18.0-6.1+deb11u6 修复（DLA-4589-1） | 取决于目标是否更新到 u6 及配置是否有该 rewrite 写法 |
| CVE-2026-42533 / 15176 / 125283 / 42055 / 1642 / 123634 / 137663 / 141133 | map+regex、alias+rewrite、alias+try_files、proxy_v2/grpc、SSL upstream 注入、resolver UAF、丢弃请求体 UAF、`$document_root` 泄露 | 均覆盖 1.20.x 及更早 | 各自需要特定配置（map 正则 / alias / grpc / resolver / ssl upstream 等） | 多数无 bullseye 修复 | 配置未知，属"有配置才成立"的次级候选 |
| CVE-2026-49975（HTTP/2 Bomb） | DoS | 多产品 | HTTP/2 | — | 只掉线，不是 root |

- 链式利用（Xint "NGINX2Root"）：nginx RCE（worker 权限）→ 叠加内核 SCTP LPE（CVE-2026-64564）→ 宿主 root，含 Docker 容器场景。
- 注意：Debian 回移补丁不改版本号（`1.18.0-6.1+deb11uX`），`Server` 头又被隐藏，外部无法直接读出 nginx 精确版本。

### 6.2 OpenSSH 8.4p1（`SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7`）

| CVE | 说明 | 是否适用 |
|---|---|---|
| CVE-2025-26465 | 客户端 VerifyHostKeyDNS 的 MITM（需客户端开启、内存耗尽） | 客户端侧；且 bullseye 已在 `8.4p1-5+deb11u4` 修复，目标 `u7` 已含 |
| CVE-2025-26466 | 预认证 DoS | 影响 9.5p1–9.9p1，8.4p1 不在范围 |
| CVE-2026-123158 | 认证绕过（256–1024 字符任意密码成功） | **仅 musl libc 且无 PAM**（Alpine 类）；Debian 是 glibc+PAM，不受影响；phase13 实测 `AUTH_REJECTED` |
| CVE-2026-35386 | 命令行用户名中的 shell 元字符导致命令执行（<10.3） | 客户端侧，且需不可信用户名 + 非默认 `%` 的 ssh_config；非服务端 |

**结论**：8.4p1 在 Debian 11 上当前没有服务端未认证 RCE；SSH 链保持关闭。

### 6.3 Debian 11 内核（5.10.x，精确版本未知；LTS 2026-08-31 结束）

| CVE | 代号/类型 | 前提 | bullseye 修复 | 说明 |
|---|---|---|---|---|
| CVE-2026-31431 | copy.fail，algif_aead 内核 LPE | 本地普通用户 | 5.10.251-3（DLA-4560-1） | 已修复版本存在；目标是否更新未知 |
| CVE-2026-43499 | GhostLock，rtmutex UAF LPE + 容器逃逸 | 本地普通用户 | 5.10.262-1（DLA-4717-1） | 同上 |
| **CVE-2026-64564** | SCTPhantom，SCTP ASCONF UAF LPE + 容器逃逸 | 本地普通用户 + SCTP 模块（多数发行版默认可用） | **自 5.10.272-1 起已修**（5.10.y 回移 `a9ce31be4cb1` 2026-08-19；Debian `5.10.272-1` changelog 2026-10-16 已列入）；仅内核包 **< 5.10.272-1** 适用。ELTS tracker 仍标 5.10.275-1 vulnerable 属 EOL 默认标记（§6.15 源码+changelog 核实）。其它分支：bookworm 6.1.187-1 / trixie 6.12.101-1 / bullseye linux-6.1 6.1.187-1~deb11u1 | NGINX2Root 提权环节用的就是它，但仅对停在 5.10.272-1 之前的主机成立 |
| **CVE-2026-145930** | Dirty Wrap，kTLS splice UAF LPE + 条件性容器逃逸 | 本地普通用户 + `tls` 模块 + kTLS + `splice()` + seccomp 允许 | **5.10.275-1 未修（源码核实：v5.10.275/v5.10.276 `tls_sw.c` 无修复，Debian 5.10.275-1 changelog 无）**；修复只在 bullseye `linux-6.1` 6.1.195-1~deb11u1（ELA-1946-1）/ bookworm 6.1.195-1（DLA-4991-1）/ trixie 6.12.122-1 / sid 7.3.9-1 | 2026-12 中旬披露；**bullseye 5.10 唯一源码级确认未修的公开 LPE 候选**；缓解 `blacklist tls` |
| CVE-2026-98432 | IPv4 TCP `inet_opt` UAF | 远程触发有争议（内核团队 9.8 / Red Hat 5.9） | **已修**（phase36b ELTS 全量审计列为 fixed） | 不再列为候选 |

**结论（2026-12-19 修订）**：拿到任意本地执行权后，bullseye 5.10 上经源码核实的可用公开 LPE 只剩 Dirty Wrap（CVE-2026-145930，需 `tls` 模块）；SCTPhantom 仅当内核包 < 5.10.272-1 时适用；2026 年其它公开 LPE 在 bullseye 均已修复（§6.15）。Debian 11 自 2026-09-01 起无免费安全更新；ELTS 仍把 5.10 的 6,374 条 CVE 标为 vulnerable，但 tracker 标记 ≠ 代码缺失，必须源码级核对。

### 6.4 Node.js / Express（phase35a 已锁定 **Node 20.19.5–20.20.2**，§6.14；代码执行 UNVERIFIED，§6.15；`Server`/`X-Powered-By` 无泄露）

| CVE | 类型 | 影响范围 | 前提 | 说明 |
|---|---|---|---|---|
| **CVE-2026-111497**（Node2Shell / Broccoli2Shell，CVSS 4.0 9.2） | Brotli 解码器越界写 → 未认证 RCE | Node 22.x <22.23.4、24.x <24.22.1、26.x <26.12.1；**18.x / 20.x / 25.x 已 EOL，无修复** | 服务端对攻击者可控数据做 Brotli 解码：Imperva 验证了 `fetch()` 消费恶意 Brotli 响应与 Express 5 + body-parser 解码传入 `Content-Encoding: br` 请求体 | **版本已锁定 20.19.5–20.20.2（EOL Node 20，无修复；官方构建常量探测 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 全部 ABSENT）→ 版本条件已满足**。入站 br 请求体 415 排除（Express 4 + body-parser 1.x）；出站 node-fetch v2 流式 `createBrotliDecompress()` 可达（phase28/36a）。三档：①内存损坏成立（未在目标执行）②代码执行 UNVERIFIED（公开复现仅 24.22.0 其它宿主/路径，不覆盖 node-fetch v2）③稳定执行不成立（§6.15）；同版本隔离验证见 §6.16 |
| CVE-2026-143945 | V8 `JSON.parse` 内存破坏 → RCE | Node 26.x <26.15.1 | 处理恶意 JSON | 2026-12 刚披露；22/24 不受影响 |
| CVE-2024-43796 / 45590 / 45296 | Express/body-parser/path-to-regexp：XSS、DoS、ReDoS | 旧版 Express/body-parser | — | 非 RCE，仅作版本指纹 |
| CVE-2022-23540 / 23539 / 23541 | jsonwebtoken ≤8.5.1：未指定 algorithms 时 alg:none 绕过等 | 旧版 jsonwebtoken | `jwt.verify()` 未显式指定 algorithms | 仅伪造 token；已有 admin token，无增量 |

### 6.5 MySQL / MariaDB（3306 仅回环，引擎未确认）

- MariaDB 认证 RCE（QVD-2026-48306，F-09 GRANT 相关，2026-08）：需要数据库凭据；3306 外部不可达，且没有 SQL 客户端原语 → 不适用。
- Oracle Database "Oracle24Shell"（CVE-2026-127507，未认证 RCE，2026-12）：是 Oracle Database 的 XML DB 组件，**不是 MySQL/MariaDB** → 不适用。

### 6.6 Docker（docker0 存在；2375/2376 关闭；socket 权限未知）

| CVE | 类型 | 前提 |
|---|---|---|
| CVE-2026-34040（CVSS 8.8） | 授权插件绕过 → 宿主机访问 | 需要能访问 Docker API（socket/TCP） |
| CVE-2026-17106 | CopyEscape，`docker cp` 容器逃逸 | 需要宿主机执行 `docker cp` 或等价 API |
| CVE-2025-31133 / 52565 / 52881 | runc 容器逃逸 | 需要容器内执行权 |

**结论**：全部需要 Docker API/socket 或容器内执行权，属后渗透，当前不可达。

### 6.7 sudo / polkit（后渗透）

- sudo CVE-2025-32463 / 32462：影响 sudo 1.9.14–1.9.17；Debian 11 自带 1.9.5p2 → 不适用。
- polkit PwnKit CVE-2021-4034：Debian 11 已在 2022 年修复（0.105-31+deb11u1）；目标若未长期不更新则已打补丁。

### 6.8 映射回 14 条链：哪些"还差的部分"被 CVE 填上了

| 链 | CVE 前缺口 | CVE 后状态 |
|---|---|---|
| #9 主机侧 nginx | 无未认证 RCE | **有候选**：CVE-2026-123007（默认配置，HTTP/2 已开，Debian 11 无修复）+ CVE-2026-123633（若 1.20.x）；待确认 CPU/带宽/build |
| #11–#14 后渗透 | 需先有 shell | phase36b 审计后：bullseye 5.10 仅 Dirty Wrap（145930）源码级确认未修；SCTPhantom 自 5.10.272-1 已修；其余 2026 公开 LPE（31431/43499/43503/46300/46331/98432/99999/99362/23209）在 bullseye 均 fixed；Docker 3 类 CVE 仍需先有执行权 |
| 入口侧 #1–#8 | 缺执行原语 | 新增候选：Node CVE-2026-111497 —— 版本已锁定 20.19.5–20.20.2（命中未修区间，§6.14），路径 node-fetch v2 流式 br 可达；代码执行 UNVERIFIED（§6.15） |
| #10 3306 | 不可达 | 不变（MariaDB RCE 需认证） |
| #1/#2/#3/#4/#5/#6/#7/#8 原有 | — | 不变（均为自定义代码逻辑，无 CVE 可套） |

### 6.9 低成本确认结果（phase27，2026-12-18 17:53–18:00，5 次请求）

1. **HTTP/2 指纹**：ALPN `h2`、TLS 1.3 `TLS_AES_256_GCM_SHA384`；remote SETTINGS = nginx 默认值（`maxConcurrentStreams=128`、`initialWindowSize=65536`、`maxFrameSize=16777215`、`headerTableSize=4096`、`enablePush=true`）；响应头 `server: nginx` 无版本。**版本仍无法外部确认**，但 CVE-2026-123007/123633 的 HTTP/2+TLS 前提已确认成立。
2. **br 请求体**：`identity`/`gzip` → 200 并解析出「账号或密码不能为空」；`br`（合法与非法 Brotli）→ **415 `unsupported content encoding "br"`**。判定 body-parser 1.x（Express 4；br 支持在 body-parser 2.0.0/Express 5 才加入）→ **CVE-2026-111497 经 body-parser 请求体路径排除**。
3. **SSRF 客户端 br 解压（phase28 已测）**：`POST /api/caiji/xianyu` 指向 `https://httpbin.org/brotli` → 200 `code:0 采集成功`；伪 `Content-Encoding: br`/`gzip` 头 + 明文体 → 500 `服务器内部错误`（客户端确实按头解压、失败抛错）。**CVE-2026-111497 的 fetch 路径功能可达**，但利用取决于目标 Node 版本（未知：18/20/25 EOL 或 22<22.23.4 / 24<24.22.1 / 26<26.12.1），且需自控恶意 Brotli 服务；未发恶意流。【已修订：Node 已锁定 20.19.5–20.20.2（§6.14）；三档结论见 §6.15】
   - 入口侧 #3 因此从“盲 SSRF”升级为“**条件性 RCE 入口**”（Node 版本命中时），是当前除 nginx 123007 外第二条有实质动作空间的链。→ phase31 复核后曾下调为「仅 DoS/crash，不是 root」（见 §6.10）【已修订：§6.12/§6.15 反证——流式响应解压同样可 RCE（Imperva/ELLIO），BBR 路径三档 = 内存损坏成立 / 代码执行 UNVERIFIED / 稳定执行不成立；入站 415 仍排除】。


### 6.10 phase31 复核：Node2Shell 原理与适用性（2026-12-18 18:18–18:35）【历史结论，部分已被 §6.12/§6.14/§6.15 取代】

1. **原理**：Brotli `DecodeBlockTypeAndLength()` 在 `max_block_type<=1` 时 `return BROTLI_FALSE`(0) == `SUCCESS`；safe（流式）路径把它当 `NEEDS_MORE_INPUT` → 状态机死循环（state 7/20，100% CPU）；非 safe（批量）路径丢弃返回值 → `block_length[1]` 下溢 `0xFFFFFFFF` → 越界解码/内存破坏。修复（v1.2.1/1.1.1/1.0.10，上游 `0ed4268a`；Node 22.23.4/24.22.1/26.12.1）新增 `-17 ERROR_FORMAT_BLOCK_SWITCH` 并用 `BROTLI_SAFE_WITH_STATUS` 终止。触发需在单 meta-block 内耗尽 `2^24` 的 `block_length`（公开耗尽流约 23MB；另有 8 字节 DoS / 13 字节条件触发）。
2. **公开 PoC 结果矩阵**：RCE 只在 3 个固定实验室 profile 成立（Node v24.22.0 + Express 5.3.0/body-parser 2.4.0 请求体；v24.9.0 fetch worker；v24.9.0 worker record transform），前提为 **non-PIE Node 二进制 + bookworm + `UV_THREADPOOL_SIZE=1` + 单 libuv worker + fd 19 + 精确 app 序列 + supervisor 重启 + ASLR 猜中**。所有 HTTP 客户端解压场景（fetch/Undici/Axios/node-fetch/Got/SuperAgent/decompress-response/Next.js）与 stock async zlib 在 v20.19.5/22.23.3/24.9.0/24.22.0/26.12.0 上**只到 crash/DoS**。【已修订（§6.12/§6.15）：该"只到 crash/DoS"作废——流式响应解压同样可 RCE（Imperva 24.22.0 arm64 fetch；ELLIO 24.22.0 x86-64 fetch/axios/got/SuperAgent），但均不覆盖 node-fetch v2；BBR 路径代码执行 UNVERIFIED】独立 C 级复现（lesterlam/node2shell）测得流式输入缓冲 OOB 写只到 state 偏移 99（`ringbuffer` 指针在 136 未被改写）→ 该路径无指针控制。
3. **对目标**：
   - 请求体路径：`415 unsupported content encoding "br"`（body-parser 1.x / Express 4，无 br 解压代码）→ **不可达，且外部不可造**（需服务端升 Express 5/body-parser 2.x）。
   - 响应体路径：`caiji/xianyu` 解 br 功能可达（phase28），但 RCE 前提（上列 7 项）**全部不可造**；且缺"目标可达、能返回任意字节 + `Content-Encoding: br`"的交付宿主（自有 VPS `104.248.156.75` 目标侧不可达；httpbin 不能同时给任意 body 与 CE 头）→ **最多 crash/DoS，不是 root**。
   - 版本：V8 ≥ 11.3 JSON 报错消息集 → **Node ≥ 20**；精确小版本不可远程锁定；命中未修区间也只到 DoS。【已修订：phase35a 已锁定 20.19.5–20.20.2（§6.14）；"只到 DoS"作废（§6.15）】
4. **修正**：`POST /api/caiji/jiaoyiyou` 后端不存在（404 `Cannot POST`，2 次）→ br 解压 SSRF 入口只有 `/api/caiji/xianyu`；phase17 把 jiaoyiyou 列为受影响入口系误记。
5. 未发任何 8 字节/13 字节/23MB 触发流（命中即自旋/崩溃不可回滚，且不是 root）。

---

## 七、逐链缺口 → CVE → 前提可造性总表（phase31，2026-12-18）【历史表，phase31 时点；#3b/#9/#13 的结论已被 §6.14/§6.15 修订】

| 链 | 精确缺口 | CVE/技术 | 前提现状 | 前提能否创造 | 结论 |
|---|---|---|---|---|---|
| #1 meeting-app 打包 | 环境就绪 + 拼接点 | 无 CVE（自定义代码） | 恒"打包环境未就绪"，55 组配置无感 | 否 | 关 |
| #2 上传→路径/覆盖 | 可控文件名/路径原语 | 无 | 随机名、穿越全 404/400 | 否 | 关 |
| #3 SSRF→内网 | 带 Authorization/可控 body 的入口 或 内网未授权 RCE | 无 | 仅 GET、无头、只回显 title 等 | 否 | 关 |
| #3b SSRF 客户端 br 解压 | 交付宿主 + RCE 固定条件 | **CVE-2026-111497** | 功能可达（版本已锁定 20.19.5–20.20.2，§6.14）；交付宿主 ✗；公开 RCE 前提不覆盖 node-fetch v2 | 否（交付宿主不可造；同版本隔离验证见 §6.16） | phase31：仅 DoS（已修订）→ §6.15 三档：内存损坏成立 / 代码执行 UNVERIFIED / 稳定执行不成立；不是 root |
| #4 Web Push 盲 SSRF | 内网 HTTPS + 回读 | 无 | 盲、仅 HTTPS | 否 | 关 |
| #5 SQLi→写文件 | 注入点 | MariaDB QVD-2026-48306（需 DB 凭据） | 9 端点×7 类全阴；3306 仅回环 | 否 | 关 |
| #6 命令注入 | 执行类参数点 | 无 | 枚举 2000+ 无命中 | 否 | 关 |
| #7 原型链 | 污染点 | 无 | phase6/25 阴性 | 否 | 关 |
| #8 settings→执行/出站 | 消费点 | 无 | 40 键无 build/命令键；16s 0 出站 | 否 | 关 |
| #9 nginx RCE | 未认证 RCE | **CVE-2026-123007** | HTTP/2+TLS+直连 ✓；需 AVX-512 EVEX memcpy + 128GB/连接 + ≥300Mbps + 公开 PoC（无） | **否** | 理论存在，不可执行 |
| #9 | 同上 | **CVE-2026-123633** | 需 nginx ≥1.19.7（版本未知）+ worker_connections 将满 + PoC（无） | 理论可造但属 DoS + 版本未知 | 关 |
| #9 | 同上 | CVE-2026-42945 / 其余配置类 | bullseye 已修 u6；配置不可见 | 否 | 关 |
| #9 | 同上 | OpenSSH 8.4p1 u7 | 无服务端未认证 RCE | — | 关 |
| #10 本机服务 | 3306 不可达 | MariaDB RCE | 公网只 22/80/443 | 否 | 关 |
| #11 docker.sock | 先有 node 执行权 | 34040/17106/runc | 2375/2376 关闭；无其它容器 | 否（循环） | 关 |
| #12 sudo/cron/systemd | 先有 shell | sudo 32463（1.9.5p2 不适用） | 黑盒不可见 | 否（循环） | 关 |
| #13 内核 LPE | 先有本地执行 | 31431/43499/98432 等均已在 bullseye 修复；SCTPhantom 64564 自 5.10.272-1 已修；仅 Dirty Wrap 145930 在 5.10.275-1 未修（需 tls 模块）（§6.15） | 无本地执行权 | 否（循环） | 关（条件候选：Dirty Wrap） |
| #14 容器逃逸 | 先有容器内执行 | 同 #11/#13 | 运行态未知 | 否（循环） | 关 |

**总判定（2026-12-19 更新：Node 已锁定 20.19.5–20.20.2，§6.14；Node2Shell 三档与内核审计见 §6.15；14 条链仍 0 条打通；新增候选链 BBR-25→caiji/xianyu→node-fetch v2 br→CVE-2026-111497，未执行、代码执行 UNVERIFIED）**：14 条链 0 条可在当前黑盒面推进到 root；唯一外部可达且有公开 CVE 的两条（#9、#3b）都卡在**不可造前提**（CPU/带宽/无 PoC；415 + 交付宿主 + non-PIE/UV_THREADPOOL_SIZE=1/supervisor）。下一步只能等授权方给源码/运行态快照。


### 6.11 phase32a 复核（2026-12-18 22:35–23:05，零生产请求）

- **BBR-33 勘误/下调**：上游 web-push 3.x（核对 3.0.0/3.4.0/3.5.0/3.6.7 的 `src/web-push-lib.js`）发送固定用 `https.request()`，不按 scheme 切换、不跟随重定向、`rejectUnauthorized` 默认开启；`http://webhook.site` 的 POST 落在 https 是库默认连 443 做 TLS 的结果，**不是重定向**（或应用保存时归一化，待源码）。目标头集（`urgency: normal` + `aes128gcm` + `vapid t=,k=`）→ web-push ≥ 3.5.0。因此 BBR-33 只能盲打"证书对 endpoint 主机名有效的公网 HTTPS 主机"：内部 `:3000`/`:80` 明文只收到 TLS ClientHello；`:443` 单域证书对 `127.0.0.1`/rbndr 域名校验不过；`:22`/`:3306` 非 TLS；VAPID 头不满足 Bearer；body 为 aes128gcm 密文；无响应回读。**风险等级建议 中 → 低**（仍需 endpoint 白名单）。
- **Node2Shell**：保留为**有条件的应用进程 RCE 候选**（不写"不可能"）；请求体路径 415 结构不可达；SSRF 响应体路径为流式 zlib（~~公开矩阵只到 crash/DoS~~ 已勘误：流式同样可 RCE，见 §6.12/§6.13）；待授权方只读运行态事实（精确 Node/brotli 版本、`-17` 补丁常量、PIE、`UV_THREADPOOL_SIZE`、UID/CapEff/Seccomp/cgroup）优先排除或确认。未发任何恶意 Brotli 流。
- 产物：`phase32a/REPORT.md`、`findings.json`、`runtime_requirements.md`。


### 6.12 phase33a/33b 复核（2026-12-18 23:26–23:55，零生产请求）

- **33-A 结论 C**：phase31「HTTP 客户端解压只到 DoS」过早降级——Imperva（官方 Node 24.22.0 arm64，fetch 响应解压 RCE）与 ELLIO（x86-64：裸 node:http / node:24.22.0-slim / Express 5.3.0 / Koa 3 均拿 shell，权限=服务账号；官方 Node 构建非 PIE、版本特定偏移、socket fd；开 ASLR 平均 5 次）证明响应解压可到 RCE；BBR 缺：实际客户端/解压 API、Node 精确版本与补丁、二进制构建、运行态（UID/容器/重启/fd）。
- **33-B**：无快照，全部 UNKNOWN。Dirty Wrap（CVE-2026-145930，kTLS，≥4.20，5.10 在范围，记录 bullseye 无修复，公开利用默认配置六家族 <1s root）与 SCTPhantom（CVE-2026-64564，SCTP ASCONF UAF，自 2.6.25，Docker→宿主 root 已验证，记录 bullseye 无修复）均为条件候选；需内核包/changelog、tls/sctp、userns、seccomp/AppArmor、容器身份。不写成已适用/已提权。
- 产物：`phase33a/`（REPORT.md、findings.json、runtime_profile.json、client_path_matrix.md）、`phase33b/`（REPORT.md、kernel_matrix.json、runtime_snapshot.json、root_boundary_matrix.md）。

### 6.13 phase34a/34b 核验（2026-12-19 00:06–00:16，黑盒，目标经 Clash 不可达）

- **34-A（Node 运行时，无源码）**：客户端库族锁定 **node-fetch v2.x**——phase17/20 的 `network timeout at: <url>`（v2 `timeout` 选项专属，v3 已移除）、`request to <url> failed, reason: <Node 核心错误>`、`reason: Parse Error: Expected HTTP/, RTSP/ or ICE/` 与 node-fetch 2.6.7 源码逐字一致；152 条 timeout 样本最小 15452ms → `timeout: 15000` 级；解压 = v2 响应分支 `zlib.createBrotliDecompress()` 流式（默认 `Accept-Encoding: gzip,deflate`，但服务端强制 `Content-Encoding: br` 仍解压 → 与 phase28 一致；旧 `client_path_matrix` 的「v2 不支持 br」已勘误）。**流式不再等于只到 DoS**（phase33a 结论 C）。黑盒面已审计：dashboard `server` 仅内存/CPU/uptime/threadCount，settings/auth 无版本，错误体无堆栈、nginx 隐藏版本 → Node 精确版本/补丁状态/PIE/UID/容器/重启策略全部 **UNKNOWN**，不猜。动态探测（webhook.site 请求头捕获、redirect-to、health）因目标经 Clash 00:09–00:16 不可达（HTTP :80 → 代理 502 ~10.1–10.4s；TLS :443 → CONNECT 200 后 EOF）未完成，0 个完成请求，脚本 `phase34a/p34a_client_fingerprint.py` 就绪。
- **34-B（内核/宿主边界，黑盒 + 公开 tracker）**：Debian 11 LTS 于 2026-08-31 结束（ELTS 付费至 2031-06-30）。Freexian ELTS tracker（2026-12-19 抓取）：CVE-2026-145930（Dirty Wrap，kTLS，修复 commit 80a1419）与 CVE-2026-64564（SCTPhantom，SCTP ASCONF UAF，修复 9b2854f）在 **bullseye `linux` 5.10.275-1 均 vulnerable、5.10 分支 `end-of-life` 无修复**；仅 bullseye `linux-6.1` 回移包已修（145930 → 6.1.195-1~deb11u1 / ELA-1946-1；64564 → 6.1.187-1~deb11u1 / ELA-1821-1）。目标内核版本无任何外部泄露 → UNKNOWN；tls/sctp 模块、userns、Seccomp、AppArmor、容器身份全 UNKNOWN（宿主有 docker0 172.17.0.1、172.17.0.2–.7 EHOSTUNREACH、2375/2376 关闭，不证明 Node 在容器内）。两候选维持条件候选；判定树与只读采集命令见 `phase34b/REPORT.md`。
- **旧文档同步修正**：`phase32a/REPORT.md`（顶部勘误 + §0/§3.1/§3.2/§3.3）、`phase32a/runtime_requirements.md`（顶部勘误 + A5/A6/B1/B2 + §E 重写）、`phase32a/findings.json`（P32A-03）、`phase33a/REPORT.md` §2、`phase33a/runtime_profile.json`、`phase33a/client_path_matrix.md`（§2 + §5）、`phase33b/kernel_matrix.json`、`phase33b/runtime_snapshot.json`。
- 产物：`phase34a/`（REPORT.md、findings.json、runtime_verification_matrix.json、p34a_client_fingerprint.py、evidence/×2）、`phase34b/`（REPORT.md、kernel_patch_status.json、blackbox_host_facts.json）。

### 6.14 phase35a 指纹校准：Node 版本锁定 20.19.5–20.20.2（2026-12-19 00:28–01:10，0 请求）

- **判据一（V8 JSON 报错）**：目标 phase31/21 记录的 4 条畸形 JSON 报错（`Expected property name or '}' in JSON at position 1` 等）**无 `(line 1 column N)` 后缀**，与 Node 20.0.0–20.20.2 逐字节一致；Node 21.7.3/22.x/24.x/25.x/26.x 全部带后缀，Node 18.20.8 为旧措辞 → 只能是 **Node 20.x**。
- **判据二（llhttp 文本）**：目标 phase17 记录的 `Parse Error: Expected HTTP/, RTSP/ or ICE/` 在 20.x 中自 **20.19.5**（llhttp 9.3.0）首次出现；20.19.4 及以前为 `Parse Error: Expected HTTP/` → 下界 20.19.5；上界 20.20.2（末版 2026-03-24）→ **窗口 20.19.5 / 20.19.6 / 20.20.0 / 20.20.1 / 20.20.2**。窗口内 llhttp 9.3.0 vs 9.3.1 的 16 项畸形响应文本完全一致，changelog 仅内部依赖/CVE 修复 → 黑盒到此为止。
- **影响**：Node 20 已 EOL，修复只落在 22.23.4/24.22.1/26.12.1；本地校准 22 个官方构建，`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 在全部 20.x ABSENT，仅 22.23.4 为 -17 → **CVE-2026-111497 版本门槛已过，目标受影响**。链 `BBR-25 → caiji/xianyu → node-fetch v2 流式 br → CVE-2026-111497` 剩：运行身份/容器/重启/PIE 事实 + phase33a §4 同版本（Node 20.19.5–20.20.2 linux-x64 + node-fetch 2.x）隔离复现。未发任何 Brotli、未利用。
- 产物：`phase35a/`（REPORT.md、findings.json、version_fingerprint_matrix.json、p35a_version_oracle.py、lab/ 脚本与 22 份 fp_*.json）；已同步 `phase33a/runtime_profile.json`、`phase34a/runtime_verification_matrix.json`。


### 6.15 phase36a/36b 审查：Node2Shell 适用性三档结论 + 内核 root 边界复核与候选审计（2026-12-19 01:17–02:05，0 完成请求）

- **36-A（Node2Shell 目标适用性）**：
  - 复核：Node 20.19.5–20.20.2 属 EOL Node 20，无修复；官方 linux-x64 构建 ELF 复核（本轮）：20.19.5 / 20.20.2 = `ET_EXEC`（非 PIE）、BIND_NOW、NX、静态内嵌 brotli（DT_NEEDED 无 libbrotli）、无 `FORMAT_BLOCK_SWITCH` 字符串；22.23.4（修复对照）同布局但有该字符串。目标是否官方构建仍 UNKNOWN。
  - node-fetch 2.6.7 源码：默认 `Accept-Encoding: gzip,deflate`（不含 br），但响应头精确 `Content-Encoding: br` 即 `body.pipe(zlib.createBrotliDecompress())`（流式、无 zlibOptions、libuv 线程池异步 zlib）；流式仍触发（8 字节缓冲跨块累积）。入站 br 请求体 415（Express 4 + body-parser 1.x）排除。
  - **三档结论**：① 内存损坏 = 成立（版本 + 路径层面），未在目标执行；② 代码执行 = 目标路径 **UNVERIFIED**（Imperva 24.22.0 arm64：内置 fetch() + Express 5/body-parser 2；ELLIO 24.22.0 x86-64：node:http / node:24.22.0-slim / Express 5.3.0 / Koa 3 + fetch/axios/got/SuperAgent/body-parser 2；均不覆盖 node-fetch v2）；③ 稳定执行 = 不成立（ASLR 开平均 5 次、关 60 次失败、跨版本 10000 次失败、在野 ROP 50/50 失败、Express 400 次多崩溃）。Datadog 未找到公开复现（检索 + Security Labs 站内 404，不计入矩阵）。
  - 身份边界：RCE = 服务账号；容器内 UID 0 ≠ 宿主 root；目标 UID/容器/Seccomp/重启策略 UNKNOWN；SSRF 见宿主 loopback（22/80/443/3000/3306）→ 宿主进程或 `--network host` 容器更可能，但非证明。
- **36-B（内核 root 边界）**：
  - Dirty Wrap（CVE-2026-145930）：ELTS 记 bullseye `linux` 5.10.275-1 vulnerable / 5.10 分支 unfixed end-of-life；源码复核 v5.10.275 与 v5.10.276 `tls_sw.c` 均无修复（`tls_clone_plaintext_msg` 不设游标；`tls_sw_do_sendpage` 仍 `curr=end/copybreak=0`），Debian 5.10.275-1 changelog 无 → **确实未修**；修复只在 bullseye `linux-6.1` 6.1.195-1~deb11u1（ELA-1946-1）/ bookworm 6.1.195-1（DLA-4991-1）/ trixie 6.12.122-1 / sid 7.3.9-1。
  - SCTPhantom（CVE-2026-64564）：上游 9b2854f（2026-07-23，+6 行 guard）；5.10.y 回移 **a9ce31be4cb1**（2026-08-19）在 v5.10.275 中（L3153–3157 guard 存在）；Debian bullseye-security **5.10.272-1（2026-10-16）changelog 已列入**该修复，5.10.275-1 含 ChangeLog-5.10.273–275 → **≥ 5.10.272-1 已修**；ELTS CVE 页仍标 5.10.275-1 vulnerable 属 EOL 默认标记（与源码/changelog 不一致）；仅 < 5.10.272-1 适用（弱信号：SSH 包为 2026-05-15，若停更则内核 < 5.10.272-1，非证据）。
  - 5.10 适用条件：Dirty Wrap 需 `tls` 模块 + kTLS + splice + seccomp 允许；SCTPhantom 需内核包 < 5.10.272-1 + `sctp` 模块 + SCTP socket。
  - 矩阵审计：ELTS `source-package/linux` Open issues 12,594 行；bullseye vulnerable **6,374** / fixed 6,202 / no DSA ignored 16 / unknown 2。CISA KEV（2026-12-17，1,853 条）2026 年新增 10 条 Linux 内核 CVE 在 bullseye 全部 fixed（或早已修复）；2026 公开 LPE（Copy Fail 31431、Dirty Frag 43284/43500、GhostLock 43499、DirtyClone 43503、Fragnesia 46300、act_pedit 46331、MPTCP 98432、PwnEscape 99999、NFS2ROOT 99362、macvlan 23209）在 bullseye 均 fixed。补充候选：KVM **Januscape**（CVE-2026-53359 + 46113，5.10 vulnerable，但 VM guest→host 威胁模型，不同链）；**排除** CVE-2026-23111（nf_tables UAF，ELTS 标 vulnerable，但引入于 6.4/6.5（Fixes 628bd3e49cba，2023-06-20），5.10.275 无 `nft_map_catchall_activate()` → tracker 假阳性）。结论：phase33b 未漏掉其它「应用进程→宿主 root」且实际可用的公开 LPE 候选；漏的是全量计数与 KVM 类候选；tracker vulnerable 必须源码级核对。
  - 目标内核版本仍 UNKNOWN；0 提权；不把公开/实验机结果写成 BBR 成功。
- 产物：`phase36a/`（REPORT.md、findings.json、applicability_matrix.json、evidence/×2）、`phase36b/`（REPORT.md、findings.json、kernel_candidate_audit.json、evidence/×9）；已同步 `phase33b/kernel_matrix.json`（勘误 + audit_20261219 + excluded_candidates）、HANDOVER 阶段三十六A/B、本节。

### 6.16 phase37a 修订收口 + Node2Shell 同版本隔离验证（2026-12-19）

- **文档同步修订（就地改写，非追加）**：`ROOT_CHAIN_INVENTORY_BBR.md` §6 导语、§6.3（SCTPhantom 自 5.10.272-1 已修；Dirty Wrap 5.10.275-1 未修；98432 已修）、§6.4（Node 锁定 20.19.5–20.20.2）、§6.8、§6.9/§6.10（标历史）、§七（#3b/#9/#13）；`HANDOVER_BBR.md` 阶段三十三B/三十四A/三十四B 标历史结论并修正 SCTPhantom 表述；`phase34b/kernel_patch_status.json`、`phase34b/REPORT.md`、`phase33b/runtime_snapshot.json` 同步勘误；`phase36a/36b` 的 REPORT/findings 加入「运行态事实声明」（本地 ELF / 发行版源码结论 ≠ 目标运行事实，目标运行态全部 UNKNOWN）。
- **同版本隔离验证（phase37a/lab，仅本机回环 127.0.0.1，零生产流量）**：官方 Node **20.19.5 win-x64**（zip sha256 `c4815952…5695` 与官方 SHASUMS256 一致；brotli 1.1.0；`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` **ABSENT**）+ **node-fetch 2.6.7**（`lib/index.js` sha256 `5010821f…5d68`，与 phase36a evidence 逐字节一致）+ 与 `caiji/xianyu` 同构的最小 HTTP 服务（`POST /api/caiji/xianyu → fetch → body.pipe(zlib.createBrotliDecompress()) → 读流 → 200/500`）；对照系统 Node **22.23.4**（常量 `-17`）。结果：合法 br 200/2816B 一致；伪 br 头+明文 `Decompression failed` 一致；**23MB 块长耗尽流（drain23m，23,068,764B）20.19.5 3/3 静默接受（200、66B、sha256 `e2144b54…6519`），22.23.4 3/3 以 `ERR__ERROR_FORMAT_BLOCK_SWITCH`（-17）拒绝 → 同版本+同库+同流式 API 上复现补丁行为差分**；但**未出现 crash/OOB/自旋/代码执行**（8B/13B 短流两版本均 `Z_BUF_ERROR -5`，无差分，不能作 oracle；保持连接不结束也只 15s body-timeout、CPU 0.33–0.48s）。执行平台是 win-x64 PE，linux-x64 官方构建仅静态 ELF 结论（phase36a），本机无 Docker/WSL/QEMU 未执行【已由 §6.17 补齐：linux-x64 官方构建运行时复现，结果与 win-x64 逐项一致】；目标架构/构建类型/补丁号/线程池/进程身份仍 UNKNOWN，不把本机结果写成目标成功。详见 `phase37a/REPORT.md`。

### 6.17 phase38a：Node2Shell 同版本同路径隔离验证——Linux x64 运行时（2026-12-19 02:36–02:45，目标 0 请求）

- **环境**：一次性 DigitalOcean droplet `wb-r147`（id 631477940，sgp1，s-1vcpu-1gb，ubuntu-22-04-x64；Ubuntu 22.04.5，glibc 2.35，5.15 内核，ASLR=2，1 vCPU，cloud-init root）；仅回环 127.0.0.1 实验，零外部目标流量；结果取回后已删除并验证 GET 404 + 同名计数 0（`phase38a/evidence/teardown.json`）。
- **构建**：官方 `node-v20.19.5-linux-x64.tar.xz`（sha256 `31504673…ac0f`，对官方 SHASUMS256 一致；`ET_EXEC` 非 PIE；brotli 1.1.0；`BLOCK_SWITCH` ABSENT）与对照 `node-v22.23.4-linux-x64.tar.xz`（sha256 `1805bcd3…e9ce`；`-17`）；`node-fetch@2.6.7`（`lib/index.js` sha256 `5010821f…5d68`）。
- **结果（与 phase37a win-x64 逐项一致）**：合法 br 200/2816B；伪 br 500 `Decompression failed`；8B/13B 短流两版本均 `Z_BUF_ERROR -5`、保持连接不结束仅 15s body-timeout（CPU 0.16–0.21s，无自旋）；**`drain23m`（23,068,764B）20.19.5 3/3 静默接受（200、66B、sha256 `e2144b54…6519`），22.23.4 3/3 `-17` 拒绝**；直接 zlib sync/stream 同差分。
- **判定**：三档不变——①内存损坏（版本+路径）成立且在 win-x64 / linux-x64 官方构建均复现补丁行为差分；②代码执行 UNVERIFIED（未构造内存破坏原语/偏移）；③稳定执行不成立。**未观察到 crash/OOB/自旋/代码执行**；目标运行态（精确版本、构建来源、架构、线程池、身份、内核）仍全部 UNKNOWN。未做 arm64（该账户无 arm64 规格）。
- **目标可达性**：02:43 计划单点复核时 Clash `127.0.0.1:7897` 连接被拒，未直连、0 请求；上一轮 02:19 复核 HTTP 502 / HTTPS 000。
- **产物**：`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux.sh、lab/×4）。

### 6.18 phase39a：只读运行态快照采集包（给授权方）（2026-12-19 02:52–03:00，目标 0 请求）

- **产物**：工作区根目录 `collect_bbr_runtime_snapshot.sh`（109 行，只读：A 主机/内核/包/模块/sysctl → B Node 进程定位与身份（Uid/CapEff/Seccomp/NoNewPrivs/cgroup/ns/环境变量白名单/systemd Restart）→ C Node 二进制与运行时（`-v`、`process.versions`、`BLOCK_SWITCH`、`readelf -h` 的 ET_EXEC/ET_DYN、NEEDED、ldd、`dpkg -S`、sha256）→ D 容器边界（docker ps/inspect、docker.sock）→ E 可选：package.json/lockfile 的 node-fetch 版本行，不导源码）；`RUNTIME_SNAPSHOT_REQUEST_BBR.md`（给授权方的一页请求与判定映射）。无写操作/无安装/无重启/无网络；不采集用户数据、完整环境变量、token、源码。
- **判定映射**：node∈20.19.5–20.20.2 且 `block_switch=ABSENT` 且 `ET_EXEC` → 版本+路径+构建坐实；`-17` 或已修版本 → 链关闭；`Uid=0` 非容器 → RCE=宿主 root；非 root 非容器 → 内核分支按 A 段（Dirty Wrap 条件候选 / SCTPhantom 视包版本）；容器内 → 看 privileged/docker.sock；`Restart`/restart policy → 能否重试。
- **可达性**：02:54 Clash `127.0.0.1:7897` 端口在监听（pid 4632）但上游超时（经代理访问 nodejs.org 6s 000）→ 未走直连、未对目标发请求；最近成功复核仍为 02:19（HTTP 502 / HTTPS 000）。
- **下一步**：把采集包转授权方执行回传 → 按映射出判定；Clash 恢复后每轮一次单点复核；内存破坏原语/偏移研究需操作者明确批准，本轮未做。

### 6.19 phase40a：Node2Shell 隔离验证 v2——窗口上界 20.20.2 + 流式负载变体（Linux x64，2026-12-19 03:01–03:08，目标 0 请求）

- **环境**：一次性 DO droplet `wb-r148`（id 631484782，sgp1，ubuntu-22-04-x64，1 vCPU，root；已删除，DELETE 204 → GET 404、同名计数 0）。仅回环。
- **窗口闭合**：官方 **20.20.2 linux-x64**（tarball sha256 对官方 SHASUMS256 一致；`ET_EXEC`；brotli 1.1.0；`BLOCK_SWITCH` ABSENT）与 20.19.5 行为一致——`drain23m` **200/66B（sha256 `e2144b54…`）**；22.23.4 仍 **-17**。
- **变体（20.19.5 与 20.20.2）**：`drain23m` 按 1KB/16KB/256KB 分块 → 3/3 200/66B；截断 25/50/75/99%/len-1 → 5/5 `Z_BUF_ERROR -5`；追加 64×0x00 → 200/66B；`trigger8/13` 追加 1/4/16×0x00 → `Decompression failed`；`UV_THREADPOOL_SIZE=1/8` → 200/66B。**47 例全部 exit 0，无 crash/SIGSEGV/超时/自旋** → 未从公开负载形状衍生出内存破坏原语。
- **可达性**：03:01 Clash 恢复（nodejs.org 200）后单点复核：HTTP 502（10.59s）/ HTTPS 000（10.17s）；目标仍不可达，0 完成请求。
- **产物**：`phase40a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_*.py、lab_linux2.sh、lab/×3）。

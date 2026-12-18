# bbr 线 root 链清单（截至 2026-12-18，phase26 后）

- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 口径：只统计"理论终点为宿主机 root/命令执行"的链；管理员接管、存储型 XSS、license 伪造单列为"非 root 链"。
- 结论：**候选 root 链 14 条，打通 0 条。**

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
| 9 | OpenSSH 8.4p1 / Debian 11 / nginx 组件 CVE | SSHole CVE-2026-123158 实测 `AUTH_REJECTED`（glibc 不符）；CVE-2024-6387 不适用；Debian 11 LTS 2026-08-31 结束；内核版本未知；nginx 版本隐藏（推断 1.20.1） | 精确版本 + 可用未认证 RCE（当前没有） |
| 10 | 本机其它服务直接利用（3306 等） | 公网只开 22/80/443；3000/3306 公网 filtered；3306 仅回环（经 SSRF 观测）；无 Docker API；无其它容器 | 3306 外部不可达，且无 SQL 客户端原语 |

## 三、后渗透提权（依赖"先有执行权"）：4 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 11 | Docker socket → 宿主 root | docker0 存在（172.17.0.1 网关同服务）；2375/2376 关闭；无其它容器；docker.sock 是否存在/权限未知 | 先有 node 执行权 + socket 可写 + Node 进程身份/容器边界 |
| 12 | sudo/cron/systemd 可写点 → root | 纯黑盒不可见 | 先有 shell + `sudo -l`、可写 cron/unit 枚举 |
| 13 | 内核提权（Dirty Pipe / PwnKit / overlayfs） | 内核版本未知（Debian 11 推断 5.10） | 先有 shell + `uname -r` |
| 14 | 容器逃逸 → 宿主 root | Node 是否在容器内未知（docker0 存在，但 172.17.0.1 与 127.0.0.1 服务一致） | 运行态快照（`/proc/<pid>/status`、`uid_map`、`mountinfo`、`capsh --print`） |

## 四、非 root 链（看似但终点不是 root）：3 条

| 链 | 终点 | 说明 |
|---|---|---|
| BBR-25 匿名签发 admin JWT | 管理员会话 | 会话级接管；管理员面没有"写 → 执行"闭环，差最后一跳 |
| 存储型 XSS（BBR-10 / BBR-24 / BBR-26） | 管理员浏览器会话 | 仅会话，不触达文件系统/执行；且已被 BBR-25 取代 |
| license 模块绕过（BBR-28） | 业务授权伪造 | 24 种 nginx 绕过全失败、内部 401；且不是 root |

## 五、汇总

- 14 条全部汇聚到同一个缺失环节：**一个"外部可控 → 服务端代码/命令执行"的原语**。
- 最有希望但被卡住的两条：#1 meeting-app 门禁（差服务端环境条件/源码）、#3 SSRF 入口升级（差能带 Authorization 的入口）。
- 其余 12 条已实测阴性或纯前置依赖，在当前黑盒面下没有可推进的动作。

## 六、按服务逐项查 CVE（2026-12-18）

> 结论先说：**#9 不再是"无可用 CVE"。** nginx 两条未认证 RCE（CVE-2026-123007 / CVE-2026-123633）覆盖目标版本区间，且 Debian 11 已停止 LTS（2026-08-31），两条均无 bullseye 修复；入口侧另有一条 Node.js Brotli 解码 RCE（CVE-2026-111497）。后渗透内核 LPE 有 4 条已核实。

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
| **CVE-2026-64564** | SCTPhantom，SCTP ASCONF UAF LPE + 容器逃逸 | 本地普通用户 + SCTP 模块（多数发行版默认可用） | **无 bullseye 修复**（bookworm 6.1.187-1 / trixie 6.12.101-1） | NGINX2Root 提权环节用的就是它 |
| **CVE-2026-145930** | Dirty Wrap，kTLS splice UAF LPE + 条件性容器逃逸 | 本地普通用户 | **无 bullseye 修复**（bookworm DLA-4991-1） | 2026-12 中旬刚披露 |
| CVE-2026-98432 | IPv4 TCP `inet_opt` UAF | 远程触发有争议（内核团队 9.8 / Red Hat 5.9） | 无 bullseye 修复 | 需进一步确认可利用性 |

**结论**：拿到任意本地执行权（例如 nginx worker）后，有多条公开 LPE 可冲 root；Debian 11 对 2026-09 之后的 CVE 不再提供免费修复。

### 6.4 Node.js / Express（版本未知；`Server`/`X-Powered-By` 无泄露）

| CVE | 类型 | 影响范围 | 前提 | 说明 |
|---|---|---|---|---|
| **CVE-2026-111497**（Node2Shell / Broccoli2Shell，CVSS 4.0 9.2） | Brotli 解码器越界写 → 未认证 RCE | Node 22.x <22.23.4、24.x <24.22.1、26.x <26.12.1；**18.x / 20.x / 25.x 已 EOL，无修复** | 服务端对攻击者可控数据做 Brotli 解码：Imperva 验证了 `fetch()` 消费恶意 Brotli 响应与 **Express 5 + body-parser 解码传入 `Content-Encoding: br` 请求体**两条路径 | 若目标跑 Node 18/20（Debian 11 常见）或未升级的 22/24 → 潜在入口侧 RCE；需先确认 Node 版本与 body-parser 是否解 br |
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
| #11–#14 后渗透 | 需先有 shell | 补齐 4 条内核 LPE（31431/43499/64564/145930）+ Docker 3 类 CVE；仍需先拿 worker shell |
| 入口侧 #1–#8 | 缺执行原语 | 新增候选：Node CVE-2026-111497（若 Node 18/20 或未修 22/24 且解 br） |
| #10 3306 | 不可达 | 不变（MariaDB RCE 需认证） |
| #1/#2/#3/#4/#5/#6/#7/#8 原有 | — | 不变（均为自定义代码逻辑，无 CVE 可套） |

### 6.9 低成本确认结果（phase27，2026-12-18 17:53–18:00，5 次请求）

1. **HTTP/2 指纹**：ALPN `h2`、TLS 1.3 `TLS_AES_256_GCM_SHA384`；remote SETTINGS = nginx 默认值（`maxConcurrentStreams=128`、`initialWindowSize=65536`、`maxFrameSize=16777215`、`headerTableSize=4096`、`enablePush=true`）；响应头 `server: nginx` 无版本。**版本仍无法外部确认**，但 CVE-2026-123007/123633 的 HTTP/2+TLS 前提已确认成立。
2. **br 请求体**：`identity`/`gzip` → 200 并解析出「账号或密码不能为空」；`br`（合法与非法 Brotli）→ **415 `unsupported content encoding "br"`**。判定 body-parser 1.x（Express 4；br 支持在 body-parser 2.0.0/Express 5 才加入）→ **CVE-2026-111497 经 body-parser 请求体路径排除**。
3. **SSRF 客户端 br 解压（phase28 已测）**：`POST /api/caiji/xianyu` 指向 `https://httpbin.org/brotli` → 200 `code:0 采集成功`；伪 `Content-Encoding: br`/`gzip` 头 + 明文体 → 500 `服务器内部错误`（客户端确实按头解压、失败抛错）。**CVE-2026-111497 的 fetch 路径功能可达**，但利用取决于目标 Node 版本（未知：18/20/25 EOL 或 22<22.23.4 / 24<24.22.1 / 26<26.12.1），且需自控恶意 Brotli 服务；未发恶意流。
   - 入口侧 #3 因此从“盲 SSRF”升级为“**条件性 RCE 入口**”（Node 版本命中时），是当前除 nginx 123007 外第二条有实质动作空间的链。

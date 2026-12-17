# 阶段九（tx 专项）：PocketBase 服务端版本定界 + 老组件 CVE 面清点

目标：`txzxkf.com` → `38.55.99.8`（香港 AS42960 VH Global；CentOS 7 代栈）
时间：2026-12-17 19:56–20:25 GMT+8（11:56–12:25 UTC）
出口：**全部对目标请求从 VPS `104.248.156.75` 发出**；本机未直连、未暴露本地 IP。
副作用：**对目标零写入**（全部 GET/HEAD/OPTIONS + 2 次必定失败的校验型 POST）；未调用任何登录接口（tx `fails=6` 未碰）；VPS 本地只运行了下载的 PocketBase 对照二进制（127.0.0.1 临时端口）。

---

## 1. PocketBase 真实版本：能定到区间，定不到具体 patch

### 1.1 为什么拿不到精确版本

| 渠道 | 结果 |
|---|---|
| 响应头 / `/api/health` / 错误 JSON | 无版本串；`/api/health` 回 `{"message":"API is healthy.","code":200,"data":{}}`（各版本一致） |
| 管理端 UI `/_/`（PB 版本指纹最直接：资产 hash 随版本变化） | **被 nginx 404（HTML）拦截**；`/%5F/`、`//_/`、`/._/`、`/_%2f`、`/_/%69ndex.html`、`/_/assets/` 等 12 个编码/路径变体全部 404，无绕过 |
| `/api/settings`、`/api/backups` | nginx 404（原始路径）；百分号编码可绕到 PB，但仍 401（见 §2） |
| 源码/静态/`.map` | 47 条路径在阶段五已全 404 |
| 结论 | 外部**不存在版本号披露**；只能靠「跨版本行为差异」做黑盒定界 |

### 1.2 定界方法：本地跑真实 PocketBase 二进制做对照

在 VPS 上下载 `v0.23.0`、`v0.35.0`、`v0.40.6` Linux 二进制（`/root/pb_bin/`），在 `127.0.0.1` 临时端口起服务，对**同一批只读探针**与目标做 A/B 对比。判定用的探针均先在本地验证过「跨版本结果不同」：

| 探针（只读） | 目标 | PB 0.23.0 | PB 0.35.0 | PB 0.40.6 | 推出 |
|---|---|---|---|---|---|
| 错误信封 `{"data":{},"message":"…","status":N}`（键为 `status`，非 `code`） | ✅ | ✅ | ✅ | ✅ | ≥ 0.23 |
| `GET /api/crons` 无凭据 | 401（路由存在） | 404 `File not found.`（路由不存在） | 路由存在 | 401（路由存在） | **≥ 0.24.0** |
| tickets 列表 `filter=user_id='<V1>' \|\| geoDistance(0,0,1,1) >= 0` | **200，totalItems=7**（函数被求值；顺带复证 TX-01） | 400 `Something went wrong…` | 200 | 200 | **≥ 0.27.0**（geoDistance 于 v0.27.0 新增） |
| tickets 列表 `filter=user_id='<V1>' \|\| strftime('%Y', @now) = '2026'` | **400** `Something went wrong…` | 400 | **400** | **200** | **< 0.36.0**（strftime 于 v0.36.0 新增；本地 0.35/0.40 已先验证区分度） |
| `POST /api/sql` `{}` | 404 `The requested resource wasn't found.`（无路由） | 404 | 404 | 401（路由存在） | < 0.39.0（SQL console v0.39.0） |
| `DELETE /api/logs` 无凭据 | 404（无路由） | 404 | 404 | 401（路由存在） | < 0.40.0（v0.40.0 新增） |

（注：先前对 `strftime('%Y', created)` 的测试在 0.40.6 上同样 400，属字段/语法问题；改用 `@now` 后本地 0.35=400 / 0.40=200 才具备区分度，目标结果 400 有效。）

### 1.3 结论

> **PocketBase 服务端（库版本）∈ `[0.27.0, 0.36.0)`**；不是 0.39+/0.40+（无 `/api/sql`、无 `DELETE /api/logs`），也不是 ≤0.26（有 geoDistance、有 `/api/crons`）。具体 patch 号无外部披露，无法再细分。

**前端打包的 PocketBase JS SDK = `0.28.2`**（npm 发布时间 2026-11-01）：`phase2/js/tx_vendor-db-C2a2cwOk.js`（40711B，整包即 SDK）
- 含 0.27.0 才有的 `dryRunViewQuery` / `getAllOAuth2Providers` / `getScaffolds`（≤0.26.x 没有）→ ≥0.27.0；
- 缺 0.29.0 的 `enableAutoClearAuthStore` / `getTokenPayload`，且含 0.28.1 引入的 `RegExp.escape` 兼容层 → ≥0.28.1；
- 报错 URL 为 `https://ganigeorgiev.com/pocketbase/discussions/7921`（0.28.2 改的；0.28.1 还是 `github.com/pocketbase/js-sdk/issues/21`）→ 精确 **0.28.2**。
- 说明：SDK 版本只是构建期线索（2026-11 之后构建）；它比服务端版本新（SDK 里的 `pb.sql` / `pb.logs.truncate` 方法在目标服务端会 404，App 没调用），不能反推服务端=0.40。App 是自研 Go 程序嵌入 PocketBase 库，所以服务端版本由 `go.mod` 决定，0.27–0.35 的任何版本都合理。

---

## 2. 附带发现（只读）：nginx 管理路径拒绝规则可按原始 URI 编码绕过

nginx 对 `/api/settings`、`/api/backups`、`/api/collections/_superusers/*`、`/_/` 等路径返回它自己的 146B 404 HTML；但把路径里的字母做一次百分号编码，就能绕过拒绝规则到达 PocketBase 后端：

| 请求 | 结果 |
|---|---|
| `GET /api/%73ettings` | **401**（PB：`The request requires valid record authorization token.`）——原路径为 nginx 404 |
| `GET /api/%62ackups` | **401**（PB 鉴权仍生效） |
| `GET /api/collections/%5Fsuperusers/auth-with-password` | 404 `File not found.`（到达 PB；GET 非该路由方法） |
| `GET /api/collections/%5Fsuperusers/auth-methods` | **200**（PB 公开端点，返回超管认证配置） |
| `GET /api/collections/users/auth-methods` | **200** |
| `GET /api/%6cogs` | 401（PB 路由存在） |

**TX-06（低 / 信息）**：拒绝列表本身不牢靠，但 PocketBase 各管理端点自身鉴权仍生效，未形成越权；实际泄露的只是公开的 `auth-methods` 配置：

- `_superusers`：**仅密码**（email 登录），`oauth2.enabled=false`、`mfa.enabled=false`、`otp.enabled=false`、`providers=[]`；
- `users`（PB 默认 auth 集合，TX-04 已见开放注册）：同样仅密码、无 OAuth2/MFA/OTP。

价值：可直接判定 PocketBase 的 OAuth2 系列 CVE（CVE-2024-38351、CVE-2026-44166）**前提不成立**；同时说明若以后 blocked 前缀下出现新的未授权 PB 端点，会被同一编码绕过（纵深风险）。

---

## 3. 老服务 CVE 面清点（按真实暴露的 5 个端口）

### 3.1 暴露面复核（本轮重扫）

- `nmap -sT -Pn -n -p22,80,443,2083,8443 -sV --version-all --script ssh-hostkey,ssh2-enum-algos,ssh-auth-methods,ssl-cert,ssl-enum-ciphers,http-methods,http-headers`
- UDP 常见 15 端口（53/67/68/69/123/137/138/161/162/500/514/1900/4500/5353/11211）快扫：全部 `open|filtered`/`filtered`，**无确定的 UDP 服务**（结论不确定，仅记录）。
- 其余 TCP 1–65535 无新增（阶段七 naabu + 分段 nmap 并集）。

### 3.2 nginx 1.20.1（2021 年 stable；CentOS7/EPEL7 已于 2024-06-30 EOL）

指纹：80 端口 `Server: nginx/1.20.1`（301→https）；443 在 HTTP/1.1 `Connection: close` 下也吐 `nginx/1.20.1`（h2 下隐藏）；2083/8443 隐藏版本。已确认启用：**HTTP/2（三端口 ALPN h2）**、TLS1.3、443 仅 TLS1.2/1.3，2083/8443 仍接受 TLS1.1。

从 nginx 官方安全公告（2026-12-17 抓取）筛出**影响区间覆盖 1.20.1** 的条目（按可达性分层；**均未实测利用**，无 DoS/溢出 payload）：

| 层级 | CVE | 问题 | 适用前提 |
|---|---|---|---|
| **优先（默认面即可达/极可能）** | CVE-2026-123007 | HTTP/2 flow control 内存破坏（1.9.5–1.31.8） | h2 已确认 |
| | CVE-2026-123633 | HTTP/2 use-after-free（1.19.7–1.31.8） | h2 已确认 |
| | CVE-2026-137663 | 丢弃请求体时 use-after-free（0.8.21–1.31.10） | 默认请求体处理 |
| | CVE-2026-9256 / CVE-2026-42945 | `ngx_http_rewrite_module` 缓冲区溢出（0.1.17–1.31.0 / 0.6.27–1.30.0） | 配置使用 rewrite（反代/SPA 站点几乎必用） |
| | CVE-2023-44487 | HTTP/2 Rapid Reset DoS | h2 已确认（仅 DoS，未测试） |
| | CVE-2026-141128 / CVE-2026-118899 | TLS1.3 keep-alive 段错误 / TLS1.3 读请求体死循环（1.13.0–1.31.10 / 1.13.0–1.31.8） | TLS1.3 已确认（DoS） |
| **中（常见配置/模块）** | CVE-2026-42533 | map+regex 溢出（0.9.6–1.31.2） | 配置 map+正则 |
| | CVE-2026-48142 / CVE-2026-42934 | charset 模块越界读（0.3.50–…） | 使用 charset |
| | CVE-2026-141133 | `$document_root` 内存泄露（0.7.44–1.31.10） | 非 root location 使用 `$document_root` |
| | CVE-2026-123634 / CVE-2026-40701 | resolver UAF / resolver OCSP UAF（0.6.18–1.31.8 / 1.19.0–1.30.0） | 配置 resolver |
| | CVE-2025-23419 | TLS 会话复用跨虚拟主机泄露（1.11.4–1.27.3） | 多 server 块共享缓存 + 特定配置 |
| **条件（需配置对应模块/指令，未证实）** | CVE-2026-125283 / CVE-2026-15176 | alias+try_files / alias+rewrite 溢出 | 使用 alias |
| | CVE-2026-42055 / CVE-2026-1642 | grpc/proproxy_v2 溢出 / SSL upstream injection | 使用 grpc_pass 或 https upstream |
| | CVE-2026-60005 / CVE-2026-56434 / CVE-2026-97205 / CVE-2026-27654 | slice / SSI / AIO / dav 模块 | 对应指令启用 |
| | CVE-2026-27784 / CVE-2026-32647 / CVE-2022-41741 / CVE-2022-41742 / CVE-2024-7347 | mp4 模块系列 | 配置 `mp4;` |
| **不影响 1.20.1** | CVE-2021-23017（1.20.1 已修）、CVE-2026-141132（≥1.23.0）、CVE-2026-132779（≥1.21.4）、CVE-2026-97629（≥1.23.2）、全部 HTTP/3 条目（1.25+）、mail/stream 条目（未见配置） | | |

说明：`nginx 1.20.1` 只是 banner；若为发行版打包可能存在 backport，但 CentOS7/EPEL7 已 EOL 两年，未见 backport 可能。上述「优先」条目只说明**版本落在官方公告影响区间且前置条件已确认/极可能**，不代表可直接拿到 RCE——未做任何利用尝试。

另：2083/8443 的响应头 `Strict-Transport-Security: max-age=0`（等于关闭 HSTS），443 为 `max-age=31536000; includeSubDomains`；2083/8443 还接受已废弃的 TLS1.1 与 CBC/RSA 密钥交换套件（弱配置，非 CVE）。

### 3.3 OpenSSH 7.4p1（22/tcp，CentOS 7 代）

枚举（`ssh2-enum-algos` / `ssh-auth-methods`）：
- 认证方式：**仅 `password`**（无公钥）、无键盘交互 → 口令面暴露（本阶段未做任何口令尝试）。
- 弱算法仍然开启：`diffie-hellman-group1-sha1`（1024-bit）、`diffie-hellman-group-exchange-sha1`、`diffie-hellman-group14-sha1`、`ssh-rsa` 主机密钥、`AES-CBC/3DES-CBC/Blowfish/CAST128-CBC`、`hmac-sha1`、`umac-64`。
- 主机密钥：RSA2048 `4d:79:…:32:01`、ECDSA256 `4f:6b:…:b3:88`、ED25519 `a0:5a:…:ef:50`。

CVE 映射（NVD 配置区间核对 + 公告）：
| CVE | 说明 | 对 7.4p1 判定 |
|---|---|---|
| CVE-2023-48795 | Terrapin 前缀截断（MITM 降级） | **受影响**（<9.6；目标提供 chacha20-poly1305 与 CBC-EtM，且 7.4 无 strict KEX） |
| CVE-2018-15473 | 无效认证请求枚举用户名（时间侧信道） | 上游 7.4p1 受影响（7.7 修）；CentOS 补丁级别未知，banner 不显示，未实测 |
| CVE-2024-6387 | regreSSHion 预认证竞态 RCE | **不适用**：NVD 区间为 <4.4 与 8.5p1–9.8（7.4 不在内），CentOS7 亦有厂商结论 |
| CVE-2025-26465 | VerifyHostKeyDNS 客户端 MITM | 仅客户端（6.9–9.8），非 sshd 远程面 |
| CVE-2025-26466 | ping/pong 预认证内存耗尽 DoS | **不适用**（NVD：9.5p1–9.8p1） |
| CVE-2026-123158 | musl 无 PAM 环境口令绕过 | **不适用**（CentOS7 为 glibc+PAM） |

主要风险是**配置/生命周期**而非单个 7.4 的预认证 RCE：CentOS 7 已 EOL，ssh 仍允许超老 KEX/加密、仅口令登录；如后续要做口令面测试需单独授权并注意 lockout/封 IP（本轮未碰）。

### 3.4 PocketBase（服务端 [0.27.0, 0.36.0)）

OSV/NVD 实测查询（2026-12-17）得到 PocketBase 相关全部公告：

| CVE / GHSA | 影响 | 修复 | 目标 |
|---|---|---|---|
| **CVE-2026-82410** / GHSA-84vh-m24q-wjjx / GO-2026-6489 | 内部 worker goroutine panic 未被 recover → 进程退出（DoS）；CVSS v4 `AV:N/AC:L/AT:N/PR:N/UI:N/VA:H` | 0.39.7（0.22 分支 0.22.48） | **版本在影响区间内**（0.27–0.35 < 0.39.7）。公告未给出可远程触发的 panic 路径；未实测 |
| CVE-2026-44166 / GHSA-pq7p-mc74-g65w | OAuth2 自动关联预劫持（0.30.0–0.37.3 及 <0.22.42） | 0.37.4 / 0.22.42 | **不适用**：目标 OAuth2 关闭（`auth-methods` 实测 enabled=false, providers=[]） |
| CVE-2024-38351 / GO-2024-2936 | 密码+OAuth2 并存时的账号接管（<0.22.14） | 0.22.14 | **不适用**（无 OAuth2，且 0.23+ 重写了认证） |

结论：只有 CVE-2026-82410 在版本层面命中，但它是**需要触发内部 panic 的 DoS**，价值低、公开可利用性未知；不建议在没有明确触发器的情况下尝试（且 DoS 违背本轮只读约束）。

---

## 4. 结论

1. **PocketBase 服务端版本无法精确到 patch**（无版本披露、管理端 UI 被 nginx 挡住且无编码绕过）；用本地真实二进制 A/B 定为 **`[0.27.0, 0.36.0)`**，前端打包 SDK 为 **0.28.2**。
2. **OAuth2/MFA/OTP 全关、仅密码**（编码绕过 nginx 拿到 `_superusers`/`users` 的 `auth-methods` 实证）→ OAuth 类 PB CVE 全部排除；只剩 CVE-2026-82410（worker panic DoS）在版本区间内，低价值。
3. **真正的 CVE 富矿是 nginx 1.20.1**：官方 2026 公告中大量溢出/UAF/内存破坏条目影响 1.20.1，其中 HTTP/2 与 rewrite/请求体相关条目前置条件已确认或极可能，理论上优先级高；但**本轮只做只读确认，没有任何利用/DoS 尝试**，实际可利用性需要进一步授权验证。
4. **OpenSSH 7.4p1**：无适用的一击式预认证 RCE（regreSSHion 等不适用），风险集中在 Terrapin（MITM）、可能的用户名枚举（补丁级未知）、仅口令+弱 KEX/CBC 的过时配置与 EOL。
5. **TX-06（低）**：nginx 管理路径拒绝规则可被百分号编码绕过到 PB，但 PB 自身鉴权未失效；当前仅泄露公开认证配置。

## 5. 副作用与证据

- 目标：**零写入、零登录调用**；新增请求全部为只读探测（约 70 次，含 2 次校验型 POST `/api/sql`、`auth-methods` GET 等）。
- VPS 本地：`/root/pb_bin/{0.23.0,0.35.0,0.40.6}` 二进制与 `/tmp/pb*` 临时数据目录（仅 127.0.0.1 对照用，不在目标侧）；`/root/phase9_tx/` 脚本与原始输出。
- 证据：
  - `evidence/pb_markers.json` — 版本定界方法与各版本 A/B 结果汇总
  - `evidence/target_pb_corpus.json` — 目标 PB 未认证端点 28 项响应语料
  - `evidence/local_0.23.0.json` / `evidence/local_0.40.6.json`（及 `.out`）— 本地对照
  - `evidence/ver_probe_target.json` — 访客令牌下 geoDistance / strftime / perPage 等版本探针
  - `evidence/nmap_services.txt` — 五端口服务/TLS/SSH 枚举原始输出
  - `evidence/route_matrix.txt` — 编码绕过与管理路径/路由存在性实测
  - `evidence/udp_scan.txt` — UDP 15 端口快扫
  - 脚本：`pb_probe.py`、`ver_probe.py`
- 相关：`findings_phase9.json`、`README.md` §16。

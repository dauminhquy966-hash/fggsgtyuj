# PHASE32-A — BBR Node Runtime / Web Push Boundary Review

- 日期：2026-12-18 22:35–23:05（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 约束：**零生产请求**。仅用现有仓库证据 + 公开上游源码（unpkg 上 web-push 3.0.0 / 3.4.0 / 3.5.0 / 3.6.7 的 `src/web-push-lib.js`）。未取得授权方源码与只读运行态快照 → 相关项全部标为「待授权方输入」，不猜、不盲测。
- 范围：① BBR-33（Web Push endpoint）真实边界；② CVE-2026-111497（Node2Shell）是否具备主机级风险。

> **勘误（2026-12-19，以 `phase33a/REPORT.md` 结论 C 为准）**：本报告成稿时（22:35–23:05）把 Node2Shell 的 SSRF 响应解压路径写成「流式解压 → 公开矩阵只到 crash/DoS」，并据此在 §3.2/§3.3 使用「只到 crash/DoS」的措辞。该判断已被 `phase33a` 推翻：Imperva（官方 Node 24.22.0 linux arm64，内置 `fetch()` 响应解压）与 ELLIO（x86-64 裸 `node:http` / `node:24.22.0-slim` / Express 5.3.0 / Koa 3）公开证明**响应解压（内部即流式 `createBrotliDecompress`）可到 RCE**；目标是否成立取决于 Node 精确版本与补丁状态、二进制构建、运行态（见 phase33a §3、phase34a）。下文已就地把相关句子改为与 phase33a 一致的表述；`runtime_requirements.md` §E 同步重写。

---

## 0. 结论摘要（先回答三个问题）

1. **是否存在目标真实可达的 RCE 路径？** 当前证据下 **没有已证可达的 RCE**。
   - BBR-33：**不能**作为通往内部服务/命令执行的 SSRF。上游 web-push 3.x 的发送实现是 `https.request()` 写死、不按 scheme 切换、不跟随重定向、证书校验默认开启；内部监听里没有"证书对 attacker 可控主机名有效"的 TLS 服务，`:3000`/`:80` 是明文 HTTP（只会收到 TLS ClientHello 后握手失败），`:443` 是单域证书（`127.0.0.1` 主机名校验失败）；VAPID Authorization 不是 Bearer，body 是 aes128gcm 密文，且无响应回读。
   - Node2Shell：**保留为"有条件的应用进程 RCE 候选"**，不写"不可能"。请求体路径 415 结构不可达；SSRF 响应体路径可触发客户端 Brotli 解压（phase28），**该路径不能按 DoS 关闭**（phase33a 结论 C：Imperva/ELLIO 已在 fetch 响应解压路径拿到 RCE，且 node-fetch 内部同样是流式 `createBrotliDecompress`）。精确 Node 版本与补丁状态、二进制是否 PIE、线程池配置、进程身份都未取得 → 这些是**确认或排除它的必要运行态事实**，不靠远程指纹猜（版本不能猜；`process.versions.brotli` 不能单独判补丁；公开成功率/偏移不套用）。
2. **若成立，执行身份是什么？** **未知，必须由只读快照给出**：Node 进程 `Uid/Gid/Groups`、`CapEff/CapBnd`、`Seccomp`、`NoNewPrivs`、cgroup/namespace、是否容器、`/proc/<pid>/uid_map`。即使未来某条解码路径 RCE 成立，也要按「node 用户 / 容器内 root / 宿主机 root」三档分开写；当前无任何证据表明 Node 是宿主 root，也无证据表明它在容器内。
3. **若不成立，缺哪些部署条件？** 见 §3.2 表：请求体 br 解压能力（缺，415）、受影响且未修的精确 Node 版本（未知）、non-PIE 二进制（未知）、`UV_THREADPOOL_SIZE=1` + 单 libuv worker（未知）、精确 app 序列/fd 19/supervisor 重启（未知/不匹配）、以及 BBR-33 侧的：内部 TLS 目标、证书绕过、Bearer 认证满足、明文 JSON body、响应回读（全部不成立）。

---

## 1. 证据边界

| 来源 | 内容 | 状态 |
|---|---|---|
| `phase23/REPORT_p23.md`、`evidence/p23a_push_ssrf_evidence.json`、`findings_p23.json` | BBR-33 实测：订阅 3 个 endpoint；webhook.site 收到 4 次 POST（`urgency: normal`、`authorization: vapid t=…, k=…`、`content-encoding: aes128gcm`、`content-type: application/octet-stream`、`ttl: 2419200`、`content-length: 365–373`）；来源 IP `206.187.201.175` | 已有 |
| `phase17` / `phase20` / `phase22/TARGET_HOST_PROFILE.md` | 回环监听：22 SSH、80 nginx(明文)、443 nginx(TLS)、3000 Express(明文)、3306 非 HTTP；证书为 Let's Encrypt **单域**证书 | 已有 |
| `phase27/REPORT_p27.md` + evidence | 请求体 `br` → **415** `unsupported content encoding "br"`；`identity`/`gzip` 200 | 已有 |
| `phase28/REPORT_p28.md` | `caiji/xianyu` 对 `httpbin.org/brotli` 200 采集成功；伪 CE 头 + 明文体 500 | 已有 |
| `phase31/REPORT_p31.md` | 畸形 JSON 报错属 V8 ≥ 11.3（Node ≥ 20）；公开 PoC 矩阵 | 已有 |
| unpkg `web-push@3.0.0 / 3.4.0 / 3.5.0 / 3.6.7` `src/web-push-lib.js` | 上游发送实现与各版本差异 | 本轮核对 |
| 授权方源码 / `package-lock.json` / 只读运行态快照 | 精确依赖版本、发送调用点、Node 版本/PIE/线程池/UID/容器身份 | **未取得** |

---

## 2. BBR-33 边界复核

### 2.1 上游实现核对（web-push 3.x）

四个版本共同点（逐行核对）：

- 顶部只 `require('https')`，**没有 `http` 模块，没有按 URL scheme 分支**。
- `sendNotification()` 里：
  ```js
  const urlParts = url.parse(requestDetails.endpoint);
  httpsOptions.hostname = urlParts.hostname;
  httpsOptions.port = urlParts.port;      // null → https 默认 443
  httpsOptions.path = urlParts.path;
  ...
  const pushRequest = https.request(httpsOptions, function (pushResponse) { ... });
  ```
  → **永远走 TLS**。`http://host:3000/x` 的结果是"向 host:3000 发 TLS ClientHello"，不是明文 HTTP 请求。
- `httpsOptions` **没有 `rejectUnauthorized`** → Node 默认 `true`，证书链 + 主机名（或 IP SAN）必须匹配；不匹配在握手阶段就失败，HTTP 请求不会发出。
- **不跟随 3xx**：`https.request` 原生行为；3xx 走 `WebPushError('Received unexpected response code', statusCode, …)`。
- 3.6.7 的 `options.proxy` / `options.agent` / `options.timeout` 只有在应用显式传入时才生效（默认无）。

版本差异（用于推断线上版本）：

| 版本 | 默认 `Content-Encoding` | `Urgency` 头 | Authorization 形态 | 发送 |
|---|---|---|---|---|
| 3.0.0 | `aesgcm`（带 `Encryption`/`Crypto-Key`） | 无 | `vapid …` | `https.request` |
| 3.4.0 | `aes128gcm` | **无** | `vapid t=…, k=…` | `https.request` |
| 3.5.0 | `aes128gcm` | **有**（`supportedUrgency`） | `vapid t=…, k=…` | `https.request` |
| 3.6.7 | `aes128gcm` | 有 | `vapid t=…, k=…` | `https.request` |

phase23 实测头集含 `urgency: normal` 且 `content-encoding: aes128gcm` → **目标 web-push 版本 ≥ 3.5.0**（3.5.x 或 3.6.x；截至 2026-12 最新 3.6.7）。精确版本仍以 `package-lock.json` / `node_modules/web-push/package.json` 为准。

### 2.2 对 phase23「http→https 升级」的勘误

phase23 观察到：订阅 `http://webhook.site/<uuid>` 后，POST 落在 `https://webhook.site/<uuid>`，当时写成「http 端点被升级/重定向到 https」。按上游实现，这**不是重定向**：

- `url.parse('http://webhook.site/<uuid>')` → `hostname=webhook.site`、`port=null` → `https.request` 默认连 **443 并做 TLS** → 请求天然到达 webhook.site 的 HTTPS 入口。
- 另一种同样无法排除的解释：应用在保存订阅时自己把 `http://` 归一成 `https://`（需要源码确认）。两种解释的结论一致：**明文 HTTP 内部服务打不到**。

> 注：按 3.5+/3.6.7 代码，若 endpoint 原样是 `http://webhook.site/...`，VAPID JWT 的 `aud` 应为 `http://webhook.site`；phase23 记录为 `aud=https://webhook.site`（JWT 已脱敏，无法逐条回看）。这正好是上面第二种解释的旁证，需源码确认 `subscribe` 是否改写 endpoint。

### 2.3 endpoint 形态 → 实际行为（web-push ≥3.5.0，默认无 proxy/agent，默认校验证书）

| 订阅 endpoint | 实际发生 | 是否产生 HTTP 请求 |
|---|---|---|
| `http://host:3000/api/x`（内网明文 Express） | 向 host:3000 发 TLS ClientHello；Node http 服务解析失败回 400/断开；客户端 TLS 报错 | **否** |
| `http://host:80/...`（内网 nginx 明文） | 同上 | **否** |
| `https://127.0.0.1:443/...`（内网 nginx TLS） | TLS 握手；证书为单域 `yjkftzczczc.yjkft.bbroot.com`（无 `127.0.0.1` IP SAN，待证书快照确认）→ 主机名校验失败 `ERR_TLS_CERT_ALTNAME_INVALID` | **否**（默认校验下） |
| `https://<rbndr 域名>/...`（重绑定到 127.0.0.1） | TLS 按 rbndr 域名校验证书 → 不匹配 → 握手失败 | **否** |
| `http://127.0.0.1:3306` / `:22` | TLS ClientHello 打到 MySQL/SSH 明文协议 → 握手失败 | **否** |
| `https://<公网主机>/...`（证书对主机名有效） | TLS + POST 发出（VAPID 头 + aes128gcm 体） | 是（仅公网） |
| 任何返回 3xx 的 endpoint | 不跟随，`WebPushError` | — |

### 2.4 与内部监听的对照（phase17/20/22）

| 内部监听 | 协议 | BBR-33 能否到达并送达请求 | 依据 |
|---|---|---|---|
| `127.0.0.1:3000` Express | 明文 HTTP | **否**（TLS 握手失败） | https.request 写死 |
| `127.0.0.1:80` nginx | 明文 HTTP | **否** | 同上 |
| `127.0.0.1:443` nginx | TLS，单域证书 | **否**（主机名不匹配；除非全局关闭证书校验） | 证书单域；`rejectUnauthorized` 未覆盖 |
| `127.0.0.1:22` SSH | 非 HTTP | **否** | 协议不符 |
| `127.0.0.1:3306` MySQL | 非 HTTP | **否** | 协议不符 |

### 2.5 VAPID Authorization 与内部接口认证

- 实测头：`Authorization: vapid t=<ES256 JWT>, k=<65B 公钥>`；`aud` 是 endpoint origin，`sub=mailto:admin@yujiweb.com`。
- 内部 Express 认证：`Authorization: Bearer <HS256 JWT>`（`iss=YujiWeb`）。方案名、签名算法、载荷语义都不同 → **不满足**任何 Bearer 鉴权；不能伪造内部 JWT。
- 即便内部某路由无鉴权，请求体也是密文（见 2.6），且是 POST + `application/octet-stream`，不是这些路由期望的 JSON。

### 2.6 正文与回读

- body = `aes128gcm` 密文（365–373B 级），`Content-Type: application/octet-stream`；攻击者持有订阅私钥可解密，但**线上传输的是密文**，内部接口拿不到可控明文 JSON。
- 响应回读：**无**。`sendNotification` 的 resolve/reject 结果只留在应用侧；触发者是匿名 `chat/send`，订阅返回只是 `subscribed:true`。

### 2.7 修正后的 BBR-33 定性

| 项 | 旧描述（phase23） | 修正后 |
|---|---|---|
| 原语 | 「任意 HTTPS URL 的盲 POST-SSRF」 | 「**盲 HTTPS POST 到证书对 endpoint 主机名有效的公网主机**；host/path 可控；头固定（VAPID/TTL/Urgency/CE/CT）、体为加密负载；不跟随重定向；无回读」 |
| 能否打内网 | 表述为"未发现可用 HTTPS 目标" | **结构性打不到**：明文 HTTP 收到 TLS；内网 TLS 主机名校验不过；重绑定域名同样校验不过（除非 `NODE_TLS_REJECT_UNAUTHORIZED=0`） |
| 风险等级建议 | 中 | **低**（出站滥用/对公网目标的滥用请求/资源消耗；仍需做 endpoint 白名单） |
| 待确认 | — | 应用是否传 `options.proxy/agent`；是否全局关闭 TLS 校验；subscribe 是否归一化 endpoint；web-push 精确版本 |

---

## 3. Node2Shell（CVE-2026-111497）边界复核

### 3.1 已有证据

- 请求体 `Content-Encoding: br` → **415**（Express 4 + body-parser 1.x；br 解压能力在 body-parser 2.x / Express 5 才引入）→ 该路径**结构不可达**。
- `caiji/xianyu` 对 `httpbin.org/brotli` 200 采集成功；伪 CE 头 + 明文体 500 → 客户端确实按 `Content-Encoding` 解压。错误串 `network timeout at: <url>` + `request to <url> failed, reason: …` 属 **node-fetch v2 家族**（v2 的 `timeout` 选项专属报错；v3 已移除 `timeout` 选项）→ 走 `zlib.createBrotliDecompress()` **流式**解压。**注意（phase33a 勘误）：流式解压不等于只到 DoS——node-fetch/undici 内部都是流式，Imperva/ELLIO 已在响应解压路径拿到 RCE。**
- Node ≥ 20（V8 ≥ 11.3 JSON 报错集）；精确小版本未知。

### 3.2 公开 RCE 条件 vs 目标现状

| 公开 RCE 条件（dimasma0305 PoC 3 个 profile） | 目标现状 | 证据 / 待查 |
|---|---|---|
| 请求体 br 解压（Express 5.3.0 + body-parser 2.4.0） | **不满足**：415，Express 4 + body-parser 1.x | phase27 |
| Node 精确版本命中未修区间（如 v24.22.0 / v24.9.0） | **未知**（仅知 ≥20） | 待 `node -v` / `process.versions` |
| 非 PIE 的 Node 二进制 | **未知** | 待 `readelf -h $(readlink -f $(which node))` |
| Debian bookworm 用户态 | **不匹配**（Debian 11 bullseye） | phase13/22；不等于不能，但 profile 不匹配 |
| `UV_THREADPOOL_SIZE=1` + 单 libuv worker | **未知**；dashboard `threadCount: 8` 只是应用自报弱线索，不能当结论 | 待 `/proc/<pid>/environ`、`/proc/<pid>/status` |
| 精确 app 序列、fd 19、supervisor 重启、ASLR 猜中 | **未知/不匹配**（触发路径是 node-fetch 流式解压，不在 3 个 profile 里） | 待源码 |
| 解压调用路径与 PoC 一致 | 目标可达路径是 node-fetch 流式 `createBrotliDecompress`（响应体，数据 attacker 可控）；**流式路径本身已被 Imperva/ELLIO 证明可 RCE**（phase33a），不再写「只到 crash/DoS」；需按目标精确版本做隔离复现 | phase28 + phase33a |

### 3.3 结论

- **当前不是"已找到 RCE"，也不写"完全不可能"**：分类为**有条件的应用进程 RCE 候选**，由授权方运行态信息优先排除。
- 需要的最小运行态事实集（只读，见 `runtime_requirements.md`）：`node -v` / `process.versions`（含 brotli）/ `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 常量（-17=已修）/ 二进制 PIE 与动态链接 brotli 情况 / `UV_THREADPOOL_SIZE` / Node 进程 `Uid,Gid,CapEff,Seccomp,NoNewPrivs` / cgroup 与 mountinfo（是否容器）/ 源码里所有 `zlib.brotliDecompress*`、`fetch`、`node-fetch`、`axios` 的调用点。
- **不向生产目标发送恶意 Brotli 数据**（8B/13B/23MB 触发均不发）。
- **（2026-12-19 勘误）**：最终定性以 `phase33a` 结论 **C** 为准——应用进程 RCE 条件性存在（架构与公开复现支持），缺部署与运行态证据；既不是「已证 RCE」，也不是「仅 DoS」。

---

## 4. 本轮动作与副作用

- 对目标：**0 请求**（未探测、未写入、未发任何 Brotli 触发流）。
- 外部：只读取了 unpkg 上 `web-push@3.0.0 / 3.4.0 / 3.5.0 / 3.6.7` 的 `src/web-push-lib.js`（公开源码，非目标）。
- 副作用：无。

## 5. 产物

- `phase32a/REPORT.md`（本文件）
- `phase32a/findings.json`
- `phase32a/runtime_requirements.md`

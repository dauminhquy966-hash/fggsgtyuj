# 阶段二十三（bbr 专线）：交接复核 + 前端 bundle 外联输入点复查 + 枚举覆盖缺口 + 修复建议交付

- 日期：2026-12-18 03:20–05:00（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`（`168.144.131.3`），全程未用本机出口
- 凭据：`kftzc` 管理员 token（`phase15/admin_token.txt`，BBR-25 签发）；低权 `@xk5520` token（`phase19/token_xk5520_p19.txt`）
- 前置：`HANDOVER_BBR.md`（2026-12-18 03:15 交接）
- 本轮线上请求：**前段 8 次只读 GET**（基线复核）+ **操作者批准后执行候选 A/B/C**（A：3 订阅 + 4 触发 + 3 退订；B：4 次 upload-remote-image + 1 次图片 GET；C：28 子树 × 51 词 POST `{}` 枚举）。VPS 临时探针已清理、webhook.site token 已删除、push 订阅已全部退订

---

## 0. 结论

1. **交接核对通过**：目标在线；管理员 token 仍有效（`/api/auth/me` → 200，`kftzc` / `role=admin`）；低权 token 仍有效；`GET /api/settings` 200。GitHub 远端 `main` = 本地 HEAD = `17585f2`（已含 `HANDOVER_BBR.md`）。
2. **勘误一条**：`HANDOVER_BBR.md` §7 第 3 条写的「`GET /`=200 33,752B、`GET /api/health`=200」是 **tx 线（PocketBase）** 的基线，不适用于 bbr。bbr 实测：`GET /` = **200 / 2,999B**（`ETag: W/"bb7-…"`，与 phase18 记录一致）、`GET /api/health` = **404**（Express `Cannot GET /api/health`，149B）、`GET /api/license/info` = **404**（nginx 原生 548B）。
3. **离线 bundle 复查**（2,211,895B，sha256 `6ac5a97f…`，与线上所服文件逐字节一致）：172 个 `/api` 路径。服务端出网输入点仍只有 `caiji/xianyu`、`caiji/jiaoyiyou`、`order/upload-remote-image`（已证，BBR-27）。**新识别 2 个从未验证的服务端出网候选**：
   - **候选 A**：`POST /api/push/subscribe` 的 `endpoint` 字段 —— Web Push 订阅；服务端 settings 持有 `vapid_private_key`，新消息触发时由服务端向订阅 endpoint 发 **POST**。若 send 时不做内网/协议校验，即「可发 POST 的 SSRF」——正是交接 §3.5 的 P1 方向。
   - **候选 B**：`order/upload-remote-image` 抓取内容会落盘到 `/uploads` 并返回可匿名读取的 `imagePath` —— 若重绑定命中 `127.0.0.1:3000`，可把内部响应体存成公开文件，成为内网响应回读 oracle（phase17 只测到 timeout/被拦，从未命中回环）。
4. **枚举覆盖缺口**：phase19 的 POST 隐藏路由枚举只覆盖 4 个前缀（`/api/`、`/api/admin/`、`/api/auth/`、`/api/meeting-app/`）；其余 **28 个 depth-2 子树**从未做过 POST 隐藏路由枚举（清单见 §3）。
5. **交付 P3 修复建议**：`phase23/REMEDIATION_BBR.md`（BBR-01..32 + WS-01 + 基础设施加固 + 12 条回归验收断言 + 残留清理清单）。
6. **操作者批准「继续」后执行候选 A/B/C**（详见 §7）：**新增 BBR-33（中）** —— `POST /api/push/subscribe` 的 `endpoint` 未校验，任意登录用户可订阅任意外部 URL，匿名 `chat/send` 触发新消息后服务端向该 URL 发起 **POST**（VAPID `Authorization: vapid t=…`、`aes128gcm` 加密体），webhook.site 实测收到 4 次 POST（来自 `206.187.201.175`，触发后 1–2 秒内）；**候选 B 阴性**（`upload-remote-image` 按远端 Content-Type 校验，仅图片可落盘，无 HTML 托管/无内网回读 oracle）；**候选 C** 28 子树 POST 枚举结果见 §7.3。

---

## 1. 交接复核（8 次只读 GET，全部经 Clash）

| 检查 | 结果 | 说明 |
|---|---|---|
| `GET /` | **200 / 2,999B** / md5 `01e78f4e6a8332f48f679ee8a10cff07` | `ETag: W/"bb7-1a278e01cca"`，`Last-Modified: Tue, 15 Dec 2026 08:44:43 GMT`；引用 `main-qt99bf9e09.js?v=20261215-bugfix2` 与 9 个 `kft-*.js` 补丁脚本；已存 `evidence/root_index_20261218.html` |
| `GET /api/health` | **404 / 149B** | Express `Cannot GET /api/health`；交接文档此项为 tx 线基线，bbr 无此路由（勘误） |
| `GET /api/license/info`（外部） | **404 / 548B** | nginx 原生 404 页，与 phase18 一致 |
| `GET /api/auth/me`（admin token） | **200 / 363B** | `account=kftzc, role=admin, balance=1314451` → 管理员 token **仍有效** |
| `GET /api/auth/me`（低权 token） | **200 / 356B** | `account=@xk5520, role=user` → 低权 token **仍有效** |
| `GET /api/settings`（admin token） | **200 / 2,775B** | 管理员面可读 |
| `GET /assets/main-qt99bf9e09.js` | **200 / 2,211,895B** | sha256 `6ac5a97f74f6c63f6df98bb970220c2ea414a0e746fef7e382d03ef0970e771c`，与本地 `phase2/js/bbr_main.js` **完全一致** → 前端未更新，旧分析仍有效 |
| GitHub 同步 | 远端 `main` = 本地 HEAD = `17585f2` | 工作树干净，`HANDOVER_BBR.md` 已入库 |

证据：`phase23/evidence/baseline_20261218_032529.json`、`phase23/evidence/root_index_20261218.html`、`phase23/evidence/p23_offline_audit.json`。

---

## 2. 离线前端 bundle 复查（零请求 + 1 次哈希核对）

脚本：`phase23/p23_offline_audit.py` → `phase23/evidence/p23_offline_audit.json`。

### 2.1 外联/URL 输入点分类（bundle 语义）

| 分类 | 字段 / 入口 | 判定 |
|---|---|---|
| **服务端抓取（已证，BBR-27）** | `POST /api/caiji/xianyu {url}`、`POST /api/caiji/jiaoyiyou {url}`、`POST /api/order/upload-remote-image {url}` | 同一套「解析后校验 → fetch 再解析」守卫；仅 GET、不带 `Authorization`、caiji 只回显 title/price/image/description；`upload-remote-image` 限图片后缀并落盘 `/uploads` 返回 `imagePath` |
| **服务端出网候选（未验证）** | `POST /api/push/subscribe {endpoint, p256dh, auth}` | 见 §2.2 候选 A |
| **服务端出网候选（未验证）** | `POST /api/order/upload-remote-image` 的**落盘回读** | 见 §2.2 候选 B |
| 纯前端拼接（非 SSRF） | `channel.interfaceUrl`（`/api/channel/add`）、`custom-anti-red.apiUrl`（`/api/custom-anti-red/add|update`） | bundle 内仅 `interfaceUrl.replace(/\/$/,"")+btoa(target)` 客户端拼链接；服务端只存不取 |
| 纯前端（非服务端） | `ai_config`（localStorage：provider/apiKey/model） | AI 配置只存浏览器 localStorage，由浏览器直连服务商 |
| 仅入库 | `api-links url/urls`、`chat/cards link`、`domain/bind domain`、`admin/domains landingFile` | 无服务端抓取语义（landingFile 穿越已在 phase16 阴性） |

### 2.2 候选 A：Web Push 订阅 endpoint → 服务端 POST 出网

- **机制**：`/api/push/vapid-key` 公开返回 VAPID 公钥，settings 里有明文 `vapid_private_key` → 服务端确有 Web Push 发送能力（`web-push` 类库）。订阅对象由 `endpoint + p256dh + auth` 三字段组成，全部由客户端提交。
- **已观察**：phase6 曾用 token 提交 `{"endpoint":"https://example.invalid/pp","keys":{...}}` 被接受并入库（id 34）→ **订阅写入时不做可达性/内网校验**（至少未拒绝非法域名）。
- **未验证点**：① 服务端发送时是否校验 endpoint（`web-push` 库默认不校验内网，`http://` 也支持）；② 是否支持 `http://` 明文 endpoint；③ 触发点（bundle 文案「消息推送通知 / 在后台接收新消息通知」→ 新客服消息触发推送给该 `agentAccount` 的订阅）。
- **若成立**：得到「任意 URL 的 POST 原语 + 可控路径 + 固定头（`TTL`、`Content-Encoding: aes128gcm`、`Authorization: vapid t=…, k=…`）+ 加密二进制 body」。仍不能伪造 Bearer JWT，但可直打内部 `:3000` 的 POST 路由（含被 nginx 屏蔽的 `/api/license/*`、`/api/admin/license*` 的 POST 面），属交接 §3.5 的 P1「能带 POST 的 SSRF 入口」。
- **验证设计**（需批准，见 §5-A）：自有 VPS 起临时 :80 探针 → 用 admin token 订阅 `http://<VPS>/pp`（合法 P-256 密钥）→ 匿名 `/api/chat/send` 给 `kftzc` 会话发一条消息触发 → 观察 VPS 是否收到 POST；命中后再测 `http://127.0.0.1:3000/...`。
- **回滚**：`POST /api/push/unsubscribe {endpoint}` 删除订阅；VPS 探针用完即停（同 phase17 纪律）。

### 2.3 候选 B：`upload-remote-image` 落盘内容回读

- **机制**：phase4 已证该接口会下载远程图片并落盘到 `/uploads`，返回 `imagePath`，随后 `GET /api/order/image/<imagePath>` 匿名可读（BBR-19 同源问题）。
- **未验证点**：① 抓到的响应体是否只限图片（仅后缀校验还是魔数/Content-Type 校验）；② 经 DNS 重绑定命中 `http://127.0.0.1:3000/api/...` 时，401/404/200 的响应体是否被原样落盘成可读文件（phase17 只观测到 `network timeout`/`不允许访问内网地址`，从未命中回环）。
- **若成立**：内网 HTTP 响应回读 oracle（可读 `/api/license/info` 401 JSON、内部 SPA、盲枚举内部路由响应体），并可验证「上传内容类型校验」是否缺失。
- **验证设计**（需批准，见 §5-B）：先用自有 VPS 托管一张小 PNG + 一个「`.png` 后缀但内容是 HTML/JSON」的响应，观察返回与落盘文件类型；再用 rbndr 重绑定打 `:3000`。

### 2.4 枚举覆盖缺口（28 个 depth-2 子树）

phase18 的 GET 矩阵 = 171 个已知端点 + 45 个顶层隐藏词；phase19 的 POST 隐藏路由 = 4 个前缀 × 286 词。以下 **28 个 depth-2 子树从未做过 POST 隐藏路由枚举**（phase19 脚本原样未覆盖）：

`/api/announcement/`、`/api/caiji/`、`/api/cardkey/`、`/api/channel/`、`/api/chat-page-config/`、`/api/chat-room-product/`、`/api/chat/`、`/api/custom-anti-red/`、`/api/domain/`、`/api/files/`、`/api/kakou-card/`、`/api/landing/`、`/api/license/`、`/api/loan-officer/`、`/api/meeting/`、`/api/order/`、`/api/pangxie/`、`/api/panzhi/`、`/api/payment/`、`/api/phrases/`、`/api/push/`、`/api/recharge/`、`/api/redirect/`、`/api/registerkey/`、`/api/renew/`、`/api/settings/`、`/api/user/`、`/api/zagent/`

高价值候选举例：`/api/payment/notify|callback`、`/api/recharge/notify|callback`、`/api/push/send|test|broadcast`、`/api/channel/test`、`/api/domain/verify`、`/api/files/download|list`、`/api/license/activate|verify`（内部 401 遮盖，但 POST 面可判 404/401 差异）。

---

## 3. 交付：P3 修复建议

`phase23/REMEDIATION_BBR.md`：
- P0（24h）：BBR-25、BBR-07、BBR-27、BBR-10
- P1（7d）：BBR-01/02/16/19/20/24/26
- P2（30d）：BBR-03/04/05/06/08/09/11–14/17/18/21/22/23/29/32、WS-01
- P3（治本）：nginx 非唯一边界（BBR-28）、上传域隔离、网络暴露收敛、Debian 11 EOL 升级/SSH 改密钥、JWT/VAPID 密钥轮换、默认拒绝的鉴权中间件、统一 DTO 校验与错误处理、风控审计
- §5 残留清理清单（运营移交）；§6 12 条回归验收断言

---

## 4. 本轮副作用

- 无写入、无上传、无配置变更、无会议/订单/消息创建。
- 8 次只读 GET 经 Clash 出口；无封禁/限速迹象（全部 200/404 正常响应）。
- 无 VPS 探针启动；VPS 保持无监听状态。

---

## 5. 待批准的线上动作（按价值排序）

> 均需操作者明确批准后执行；目标、载荷、预期副作用、回滚方式已列。

### A. 验证 push 订阅 endpoint SSRF（P1，预计 8–12 次请求 + 1 次 VPS 临时探针）
- 前置：VPS `104.248.156.75` 临时起 `:80` HTTP 探针（`ufw allow 80/tcp`），记录收到的请求方法与头；用完 `systemctl stop` + 删 ufw 规则 + 复核。
- 载荷：
  1. 生成合法 P-256 `p256dh` + 16B `auth`；
  2. `POST /api/push/subscribe`（admin token）`{endpoint:"http://104.248.156.75/pp", p256dh, auth}`；
  3. 触发：匿名 `POST /api/chat/send` 向 `kftzc` 的一个新合成会话发一条随机 base36 消息（如 `k7f2q9m`）；
  4. 轮询 VPS 日志 30s，看是否收到 web-push POST；
  5. 若命中：改订阅 endpoint 为 `http://127.0.0.1:3000/api/license/info`、`http://127.0.0.1:3000/api/admin/license` 等，观察响应差异/耗时。
- 副作用：push 订阅 +1（可用 `POST /api/push/unsubscribe` 撤销）；合成会话消息 +1（无删除接口，用随机 base36 命名，入残留清单）；VPS 临时探针（用完清理）。
- 回滚：`POST /api/push/unsubscribe {endpoint}`；VPS 停服删规则。

### B. 验证 `upload-remote-image` 成功形态与落盘内容（P1，预计 4–6 次请求）
- 载荷：VPS 探针托管 `/q7k2.png`（真 PNG）与 `/q7k2h.png`（响应体为 HTML）；admin token `POST /api/order/upload-remote-image {url:"http://104.248.156.75/q7k2.png"}` → 看 `imagePath` 与 `GET /api/order/image/<imagePath>` 响应；再测 HTML 响应体是否被落盘。
- 副作用：1–2 个上传文件（无删除接口，入残留清单）；VPS 探针同 A（可复用同一轮）。
- 回滚：无删除接口，记清单交运营。

### C. 28 个 depth-2 子树 POST 隐藏路由枚举（P1/P2，需 10–20 分钟低频率请求）
- 方法：复用 phase19 词表（286 词）精选 120–150 词 × 28 前缀分批；单线程、间隔 0.6–0.8s；`POST {}` + admin token；以 Express 404（`Cannot POST`）vs 非 404 判命中；命中项逐条人工确认副作用。
- 风险：空 body 命中路由可能自动建记录（如 `meeting-app/generate {}` 先例）；命中即停并评估。
- 回滚：命中项按 §5 记录并清理可清理部分。

### D. 零请求离线项（可随时做）
- 主机层新 CVE 检索（OpenSSH 8.4p1 / Debian 11 / 隐蔽 nginx / Node.js 版本特征）；BBR-15 仍待第二客服凭据或真实卡扣记录（不读真实 PII）。

---

## 6. 产物

- `phase23/p23_baseline.py` → `phase23/evidence/baseline_20261218_032529.json`
- `phase23/evidence/root_index_20261218.html`
- `phase23/p23_offline_audit.py` → `phase23/evidence/p23_offline_audit.json`
- `phase23/REMEDIATION_BBR.md`
- `phase23/findings_p23.json`
- `phase23/REPORT_p23.md`（本文件）
- 待批准动作脚本（已就绪，**未执行**；`py_compile` 通过，P-256 密钥生成离线自测 65B 0x04 点通过，`p23c --dry-run` = 28 前缀 × 106 词 = 2,968 组合）：
  - `phase23/p23a_push_ssrf.py`（`--mode subscribe|trigger|unsubscribe`，P-256 由 `openssl` 生成，p256dh=base64url(65B 未压缩点)、auth=16B）
  - `phase23/p23b_remote_image.py`（`--url <URL>`，打印上传响应 + `GET /api/order/image/<imagePath>` 的类型/长度/头部）
  - `phase23/p23c_subtree_enum.py`（单线程、0.7s 间隔、可续跑 JSONL、命中即记 `p23c_subtree_hits.jsonl`；`--dry-run` 只算数量）

---

## 7. 候选 A/B/C 执行结果（操作者「继续」= 批准后执行）

### 7.1 候选 A → **BBR-33（中）Web Push 订阅 endpoint 未校验：服务端向任意 HTTPS 地址发起 POST（盲 POST-SSRF）**

- **步骤与实测**：
  1. 用 `openssl` 生成 P-256 密钥（`p256dh` = base64url(65B 未压缩点)，`auth` = 16B 随机），admin token 调 `POST /api/push/subscribe`：
     | id | endpoint | 结果 |
     |---|---|---|
     | 36 | `http://104.248.156.75/pp` | 200 `订阅成功 subscribed:true` |
     | 37 | `https://webhook.site/<uuid>` | 200 `订阅成功` |
     | 38 | `http://webhook.site/<uuid>` | 200 `订阅成功` |
     → 订阅写入时**不做任何 endpoint 校验**（不校验域名/协议/内网地址/可达性）。
  2. 匿名 `POST /api/chat/send` 向 `kftzc` 名下合成会话发消息（id 33955–33958，4 次触发），1–2 秒内 **webhook.site 收到来自 `206.187.201.175` 的 POST**（共 4 次：19:41:04、19:42:00、19:45:26×2 UTC）：
     ```
     POST https://webhook.site/<uuid>
     host: webhook.site
     urgency: normal
     authorization: vapid t=<ES256 JWT: aud=https://webhook.site, sub=mailto:admin@yujiweb.com, exp>, k=<65B 公钥>
     content-encoding: aes128gcm
     content-type: application/octet-stream
     content-length: 365–373
     ttl: 2419200
     ```
     body 为 aes128gcm 加密的 Web Push 负载（订阅密钥由攻击者自持，可解密）。
  3. **协议行为**：`http://webhook.site/<uuid>`（id 38）触发后，webhook.site 记录到的 POST 落在 `https://` URL（同一触发产生 2 条 POST = id 37 + id 38）→ http 端点被升级/重定向到 https。`http://104.248.156.75/pp` 端点 0 次 POST，但同一时段目标对 VPS `:80` 的直连抓取（caiji）也全部 `network timeout`（目标当前不可达 VPS IP），**该端点结果不可用于判断协议限制**。
- **判定**：任意登录用户（phase6 已证 `@xk5520` 低权 token 也可订阅）+ 任意匿名访客（`chat/send` 触发）→ 服务器以 **POST** 访问攻击者指定的任意 HTTPS URL（host/path 可控；头与 body 固定/加密；无响应回读）。属**盲 POST-SSRF**。内网未发现可用 HTTPS 目标（`:443` nginx 需域名证书匹配、`:3000` 为明文 HTTP、`:3306` 非 HTTP），**未升级为 RCE/root**。
- **清理/回滚**：3 个订阅全部 `POST /api/push/unsubscribe` → `unsubscribed:true removed:1`（3/3）；webhook.site token `DELETE` → 204；VPS `q7k2probe` 停服 + 删 unit + 删 `/tmp/q7k2srv` + `ufw delete allow 80/tcp`（复核 `listen80=0`、`ufw80=0`）。
- **证据**：`phase23/evidence/p23a_push_ssrf_evidence.json`（VAPID JWT 已脱敏）、`p23a_push_sub.json`、`p23a_push_trigger.json`；脚本 `phase23/p23a_push_ssrf.py`。

### 7.2 候选 B → 阴性：`upload-remote-image` 按远端 Content-Type 校验图片

| URL | 结果 |
|---|---|
| `http://httpbin.org/image/png` | 200 `远程图片下载成功` `imagePath=/uploads/1797536674972-cb5f0b7f.png` `size=8090`；匿名 GET 该路径 200 `image/png`，md5 `5cca6069f68fbf739fce37e0963f21e7` |
| `http://httpbin.org/anything/q7k2h.png`（`.png` 后缀 + JSON 响应体） | 200 `code 1 远程地址不是允许的图片类型` → 拒绝 |
| `http://104.248.156.75/q7k2.png` / `q7k2h.png` | 500 `network timeout at: http://104.248.156.75/...`（目标当时不可达 VPS） |

- **判定**：校验基于远端响应的 Content-Type（`http://httpbin.org/image/png` 无 `.png` 后缀也通过；`.png` 后缀 + JSON 被拒）→ **phase14 旧结论「非图片后缀先被拒」勘误**。非图片内容不会落盘 → 不构成 HTML 托管，也不构成内网响应回读 oracle。仅新增 1 个公开可读的上传文件（8090B PNG，无删除接口，入残留清单）。
- **证据**：`phase23/evidence/p23b_remote_image_20261218_034435.json`、`..._034440.json`、`..._034239.json`、`..._034258.json`。

### 7.3 候选 C：28 个 depth-2 子树 POST 隐藏路由枚举

- 脚本 `phase23/p23c_subtree_enum.py`：单线程、`POST {}` + admin token、`--sleep 0.35`（实测请求间隔约 1.5–1.9s，满足 ≥0.5s 纪律）、可续跑（JSONL 去重）；词表 51 个高价值词 × 28 前缀（首轮 106 词跑了 53 条后按速率收敛为 51 词）。进度与命中：`phase23/evidence/p23c_subtree_enum.jsonl`、`p23c_subtree_hits.jsonl`。
- 结果：见下方「C 结果」小节（枚举完成后回填）。

#### C 结果

- **规模**：去重后实发 **2,162 条** `POST {}`（28 个 depth-2 前缀 × 77 词表；首轮 106 词跑了 53 条后收敛词表续跑，JSONL 去重）；结果 **404 × 2,067，200 × 95**；单线程、实测间隔约 1.3–1.9s。
- **误报 155 条**（已剔除）：`/api/license/*` 77 条 = nginx 原生 404（548B，非 Express 路由，被脚本按「404 非 Cannot POST」归为 hit）；`/api/chat-room-product/<任意词>` 77 条 = `/api/chat-room-product/:id` 参数路由 catch-all，统一回 `{"code":1,"msg":"商品不存在"}`。
- **真实命中 18 条**：其中 14 条为 bundle 已知端点（`channel/add`、`chat/send`、`chat/heartbeat`、`custom-anti-red/add`、`domain/bind`、`loan-officer/send|create|update`、`meeting/create|verify`、`order/create`、`payment/create`、`recharge/create`、`renew/purchase`）。
- **新增 4 条隐藏路由 → BBR-34（低/信息）**（bundle 无、前 22 阶段无记录）：
  | 路由 | 行为 | 判定 |
  |---|---|---|
  | `POST /api/files/upload` | 任意登录用户（admin 与低权 `@xk5520` 均成功），字段 `file`；严格白名单（`.html` / `.xhtml` 均被拒 `不支持的文件类型`）；落盘 `/uploads/common/<ts>-<32hex>.<ext>`，返回 `filename/path/url/size/mimetype` | 与 BBR-29 的 `/api/upload` 同一实现族（隐藏的第二条通用上传路由）；白名单严格、随机名，不构成 RCE/XSS |
  | `POST /api/pangxie/create` | `{}` 即创建群聊记录：id=7，productName=新群聊，productCode=`PX1797538504601`，username=kftzc | 隐藏建单路由，数据写入；admin token 调用成功（低权是否可用未测，避免再产生记录） |
  | `POST /api/panzhi/create` | 同上：id=8，productCode=`PZ1797538584414` | 同上 |
  | `POST /api/user/renew` | `{}` → `请选择续费套餐` | 隐藏续费路由；属资金相关写接口，未继续测（红线） |
- **C 的副作用与清理**：
  - `meeting/create {}` 自动建会 id=13 `xwjgyew2jr67` → 已 `POST /api/meeting/end` 结束，`GET /api/meeting/my-active` = `[]`；
  - `pangxie/create` id=7、`panzhi/create` id=8 无删除接口，残留（入清理清单，交运营）；
  - `/api/files/upload` 落盘 2 个 txt：`1797555235545-983d802036cf4e14bf3b29fed672641b.txt`、`1797555242763-48695aa660fb4225af263693a64385c5.txt`（`.xhtml` 被拒未落盘）；
  - 其余 28 子树全部 404，无隐藏路由。
- **证据**：`phase23/evidence/p23c_subtree_enum.jsonl`（全量 2,162 条）、`p23c_subtree_hits.jsonl`（172 条原始 hit）、`p23c_run.log`。

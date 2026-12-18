# 安全缺陷披露与残留数据清理移交（BBR / phase23）

- 披露日期：2026-12-18
- 涉及系统：`yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）、`txzxkf.com`（38.55.99.8）及其后端 API
- 用途：向系统运营方移交已确认的缺陷、复现条件与需要清理的残留数据
- 说明：本文档只描述缺陷机理、影响与修复方式，不含可直接复用的攻击载荷；技术细节以运营方内部复核为准

---

## 1. 已确认缺陷

### 1.1 BBR-33（中）Web Push 订阅 endpoint 未校验 → 服务端向任意 HTTPS 地址发起 POST（盲 POST-SSRF）

- **位置**：`POST /api/push/subscribe`（订阅写入）；`POST /api/chat/send` 触发新消息推送
- **现象**：
  - 任意已登录用户均可提交任意 `endpoint`（含外部域名与 `http://`），服务端写入订阅时不做域名、协议、内网地址或可达性校验，返回 `subscribed:true`。
  - 会话产生新消息时，服务端向该 endpoint 发出 `POST`，携带 `Authorization: vapid t=<ES256 JWT>`、`Content-Encoding: aes128gcm`、`TTL` 等固定头与加密负载；来源为服务器出口 IP。
  - `http://` endpoint 会被升级/重定向到 `https://` 后再发出。
  - 服务端 `settings` 中存有明文 `vapid_private_key`，VAPID JWT 的 `sub` 为个人邮箱。
- **影响**：
  - 任意登录用户（配合任意匿名访客触发消息）即可让服务器以 POST 方式访问其指定的任意 HTTPS URL，host/path 可控。
  - 属盲 SSRF（无响应回读）。当前环境内网未发现可直接利用的 HTTPS 服务，未进一步升级。
  - 可用于对内部服务发起 POST 探测，或借服务器 IP 访问第三方地址。
- **修复建议**：
  1. `endpoint` 采用严格白名单：仅允许已知 Web Push 服务域名（如 `fcm.googleapis.com`、`*.push.apple.com`、`*.mozilla.org` 等），强制 `https`。
  2. 拒绝私网、环回、链路本地、云元数据地址（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`::1` 等），并对解析后的 IP 做二次校验，防 DNS 重绑定。
  3. 对 `subscribe` 限频、按用户限制订阅数量，订阅记录加审计日志。
  4. VAPID `sub` 改为不含个人邮箱的通用地址；轮换 `vapid_private_key` 并改为加密存储/密钥管理服务。
  5. 服务端出站增加 egress 白名单，作为纵深防御。
- **验收**：提交非白名单 endpoint 返回 400；提交内网/环回地址被拒；触发推送时日志可审计；`vapid_private_key` 不再明文存于 settings。

### 1.2 BBR-34（低）隐藏 depth-2 路由 4 条（前端 bundle 无记录）

| 路由 | 行为 | 判定 |
|---|---|---|
| `POST /api/files/upload` | 任意登录用户可上传（字段 `file`）；严格扩展名白名单（`.html`/`.xhtml` 被拒）；落盘 `/uploads/common/<ts>-<32hex>.<ext>` | 与既有 `/api/upload`（BBR-29）同族，隐藏的第二条通用上传路由；随机文件名，未发现 RCE/XSS 路径 |
| `POST /api/pangxie/create` | 空 body 即创建群聊记录（id=7，productCode `PX1797538504601`，username `kftzc`） | 隐藏建单路由，可造成数据写入/污染 |
| `POST /api/panzhi/create` | 空 body 即创建记录（id=8，productCode `PZ1797538584414`） | 同上 |
| `POST /api/user/renew` | 空 body 返回「请选择续费套餐」 | 隐藏续费路由，属资金相关写接口 |

- **鉴权现状**：上述 4 条路由匿名访问均返回 401；低权账号 `@xk5520` 实测对 4 条路由均可达：`files/upload` 上传成功、`user/renew` 返回「请选择续费套餐」、`pangxie/create` 与 `panzhi/create` 空 body 各创建 1 条记录（id=8 `PX1797575666072`、id=9 `PZ1797575668119`，username `@xk5520`）。
- **`files/upload` 白名单实测（低权账号）**：`.json` / `.pdf` / `.csv` / `.webp` / `.txt` 允许；`.svg` / `.js` / `.xml` / `.htm` / `.shtml` / `.css` / `.html` / `.xhtml` 拒绝（`不支持的文件类型`）。落盘文件响应带 `X-Content-Type-Options: nosniff`，无同源脚本执行路径（`.webp` 响应 `image/webp`，但内容不做魔数校验）。
- **离线复核证据**（仅基于已存盘的历史响应，未新增任何对目标的请求）：
  - 子树枚举共 2,162 条路径：404 × 2,067、200 × 95；命中 172 条 = 77 条 `/api/license/*`（nginx 404，548B 非 JSON）+ 76 条 `/api/chat-room-product/<word>` 兜底（`商品不存在`）+ 15 条 bundle 已知接口 + 4 条新增隐藏路由。
  - 前端 bundle `phase2/js/bbr_main.js` 中 `pangxie/create`、`panzhi/create`、`user/renew`、`files/upload` 引用数均为 0；`/api/files/` 仅在 `/api/admin/upload` 后的图片 URL 拼接处出现 1 次。4 条路由确属前端未使用的隐藏接口。
  - 同类路由对照：bundle 仅引用 `/api/pangxie/detail/`（1 次）、`/api/panzhi/detail/`（3 次）；`/api/user/*` 下只存在 `api-links` 系列（`available`、`apply/`、`cancel/`、`paid-price`、`purchase/`、`purchased`、`toggle`、`detail`），不存在 `renew`。说明这 4 条是前端已下线/未接线的遗留接口，后端仍注册可访问。
  - 隐藏路由空 body 实测响应：
    - `POST /api/files/upload` → 200，49B：`{"code":1,"msg":"未接收到文件","data":null}`
    - `POST /api/meeting/create` → 200，212B：创建 id=13、`meetingId=xwjgyew2jr67`、`title=""`、`status=active`、`createdAt=2026-12-18 04:11:42`、`endedAt=null`
    - `POST /api/pangxie/create` → 200，582B：创建 id=7、`productCode=PX1797538504601`
    - `POST /api/panzhi/create` → 200，603B：创建 id=8、`productCode=PZ1797538584414`
    - `POST /api/user/renew` → 200，52B：`{"code":1,"msg":"请选择续费套餐","data":null}`
  - 76 条 `商品不存在` 误报来源：`/api/chat-room-product/:id` 参数路由吞掉所有子路径（如 `/public`、`/my?pageType=` 之外的任意词），枚举时统一返回业务层「商品不存在」而非 404，造成 200 假阳性。修复时应对 `:id` 做格式校验并让未知子路径直接 404。
- **修复建议**：
  1. 下线未使用的隐藏路由，或合并到受控入口并加管理员权限与参数校验。
  2. `pangxie/create`、`panzhi/create` 增加必填参数校验与权限控制，禁止空 body 建单。
  3. `/api/chat-room-product/:id` 增加 id 格式校验，避免参数路由吞掉子路径造成误报与越权面。
  4. `/api/*` 默认拒绝，显式白名单公开路由（默认拒绝的鉴权中间件）。
- **验收**：匿名与低权账号调用上述路由返回 401/403；空 body 创建返回 400；路由清单与前端 bundle 引用一致。

### 1.3 相关既有项（详见 `phase23/REMEDIATION_BBR.md`）

- **BBR-29**：`/api/upload` 上传策略问题，与本轮 `/api/files/upload` 同实现族。
- **BBR-27**：`caiji/xianyu`、`caiji/jiaoyiyou`、`order/upload-remote-image` 服务端抓取；本轮复核确认 `upload-remote-image` 已按远端响应 `Content-Type` 校验图片类型，非图片内容被拒且不落盘（候选 B 阴性）。
- **BBR-25**：管理员 token 签发与凭据管理问题，建议一并复核。
- **P0 优先项**：BBR-25、BBR-07、BBR-27、BBR-10。

### 1.4 BBR-35（信息/低）隐藏 GET 路由 3 条（前端 bundle 未引用）

- **位置**：`GET /api/pangxie/list`、`GET /api/panzhi/list`、`GET /api/user/info`（均不在前端 bundle 的 172 个 `/api` 路径中，前 23 轮记录亦未出现）。
- **现象**：28 个 depth-2 子树 × 36 词共 1,008 条 `GET` 枚举（管理员 token）后确认：匿名访问均 401；低权 `@xk5520` 与管理员均 200。
  - `/api/pangxie/list`：低权仅返回本人记录（id=8），管理员仅返回本人记录（id=7）。
  - `/api/panzhi/list`：低权仅返回本人记录（id=9），管理员仅返回本人记录（id=8/4/3/2）。
  - `/api/user/info`：只返回登录账号本人资料（`@xk5520` / `kftzc`）；附加 `?id=7`、`?account=kftzc`、`?username=kftzc`、`?uid=<kftzc uid>` 均被忽略，未观察到 IDOR。
- **影响**：鉴权与归属过滤正常，未发现数据越权；属前端已下线/未接线的遗留接口，增加隐藏攻击面与维护负担。
- **修复建议**：从路由表下线；若业务仍需保留，纳入统一鉴权与 DTO 校验并补审计日志。
- **同类参数路由 catch-all（建议一并修）**：`/api/landing/:domain` 对任意词返回 200 `{"allowed":true}`；`/api/order/:id` 对任意词返回 200「订单不存在」；`/api/loan-officer/:token` 对任意词返回 200「链接无效或已过期」。应校验参数格式，未知路径直接 404。
- **验收**：匿名调用 3 条路由返回 401/404；低权仅能读取本人数据；参数路由对非格式化参数返回 404。

---

## 2. 需要运营方清理的残留数据

以下数据为测试过程中产生，部分无删除接口，请运营方在后台核查清理：

| 类型 | 标识 | 状态 / 说明 | 建议处理 |
|---|---|---|---|
| 会议记录 | id=13，会议号 `xwjgyew2jr67`，agentAccount `kftzc` | 已通过 `POST /api/meeting/end` 结束，`GET /api/meeting/my-active` 返回空 | 后台删除/归档该会议记录 |
| 群聊记录（pangxie） | id=7，productCode `PX1797538504601`，username `kftzc` | 无删除接口，残留 | 后台删除 |
| 群聊记录（pangxie） | id=8，productCode `PX1797575666072`，username `@xk5520` | 低权账号空 body 创建，无删除接口，残留 | 后台删除 |
| 群聊记录（panzhi） | id=8，productCode `PZ1797538584414`，username `kftzc` | 无删除接口，残留 | 后台删除 |
| 群聊记录（panzhi） | id=9，productCode `PZ1797575668119`，username `@xk5520` | 低权账号空 body 创建，无删除接口，残留 | 后台删除 |
| 聊天消息 | id 33955–33958 | 位于 4 个合成会话：`pz2026_k7f2q9m_kftzc`、`pz2026_r8m3k2_kftzc`、`pz2026_q9w2e5_kftzc`、`pz2026_t3v8n1_kftzc`；无删除接口 | 后台清理消息与合成会话 |
| 上传文件 | `/uploads/1797536674972-cb5f0b7f.png`（8,090B） | 公开可读，无删除接口 | 删除文件 |
| 上传文件 | `/uploads/common/1797555235545-983d802036cf4e14bf3b29fed672641b.txt` | 经隐藏 `/api/files/upload` 上传 | 删除文件 |
| 上传文件 | `/uploads/common/1797555242763-48695aa660fb4225af263693a64385c5.txt` | 同上 | 删除文件 |
| 上传文件 | `/uploads/common/1797575678161-81a055af20e847a881feed334d70baa3.json`、`1797575683376-304e61d9568346878decb6b6197856bc.pdf`、`1797575692294-e129abae558e4960b2cab25cf8cd69ef.csv`、`1797575695731-d1c0e463166e4e32a866089adcf2f0dc.webp` | 经 `/api/files/upload` 低权上传 | 删除文件 |
| Push 订阅 | id 36、37、38 | 已全部通过 `POST /api/push/unsubscribe` 撤销（`removed:1` ×3） | 核对数据库无残留订阅 |
| 测试探针 | VPS `q7k2probe`、webhook.site token | 已停服、删 unit、删目录、删 ufw 规则；webhook token 已删除 | 无需处理 |
| 凭据 | 管理员 token（`kftzc`）、低权 token（`@xk5520`） | 测试中持有 | 建议轮换/吊销相关凭据，审计签发与使用记录 |

---

## 3. 建议运营方立即执行的加固动作

1. **限制入口**：修复前临时限制或下线 `/api/push/subscribe`、`/api/files/upload`、`/api/pangxie/*`、`/api/panzhi/*`、`/api/user/renew` 的外部访问。
2. **轮换密钥**：`vapid_private_key`、JWT 签名密钥、管理员与低权账号凭据。
3. **出站收敛**：服务器出站只放行业务必需域名，屏蔽内网与云元数据地址。
4. **审计日志**：检查 2026-12-18 03:20–09:00（UTC+8）期间的访问日志与数据变更，确认来源 IP 及是否存在其他异常写入。
5. **默认拒绝**：`/api/*` 统一鉴权中间件，显式白名单公开路由；统一 DTO 校验与错误处理。

---

## 4. 披露与后续

- 本文件可与 `phase23/REMEDIATION_BBR.md`、`phase23/REPORT_p23.md` 一并作为修复依据。
- 修复完成后，请按 `REMEDIATION_BBR.md` §6 的回归断言逐条验收，重点覆盖 BBR-33、BBR-34。
- 建议在运营方确认清理完成后，再核对第 2 节残留清单，确保全部条目已处理。

---

## 5. 无源码黑盒复核记录（2026-12-18 下午，phase24 / phase25）

以下项已实测为**正常防护**，修复时无需重复投入，可作为回归基线保留：

| 复核项 | 结果 |
|---|---|
| `POST /api/user/renew` 参数篡改（price/amount/days/负数/`__proto__`/对象/数组） | 价格与天数只取服务端套餐表，低权余额 0 时一律「余额不足」；无免费续费 |
| PUT/DELETE/PATCH 参数路由（32 前缀 × id=999999） | 9 条命中均为前端已知路由，无新增隐藏写路由 |
| 低权调用 announcement / cardkey / registerkey / admin users / domains / api-links / channel / recharge admin 写接口 | 全部 403「仅管理员可操作」 |
| 跨账号改删（自建 payment / custom-anti-red / chat card / 合成会话） | 全部被归属校验拦截（403 或「无权操作」），数据按登录账号隔离 |
| `POST /api/chat/pinned` 伪造 `agentAccount` | 参数被忽略，置顶只落在 token 本人账号 |
| `POST /api/order/upload-remote-image` 传 `image/svg+xml` | 拒绝（白名单 png/jpg/gif/webp），无 SVG 存储型 XSS |
| `/api/files/<name>` 与 nginx 静态路径穿越（`/uploads../`、`%2e%2e`、`/.env` 等 15 条） | 全部 404/400 |
| 低权读 `/api/settings`、`/api/admin/users/my-permissions` | 403 |
| `DELETE /api/auth/devices/:id` 跨账号 | 按本人过滤（「设备不存在或无权操作」） |
| `storage_type=oss` + `oss_endpoint` 指向外部观测地址后触发 6 个上传路由 | 仍全部落本地 `/uploads`，观测端 0 请求（OSS 存储未接入上传链路） |
| `telegram_bot_token` + `telegram_proxy_host/port` 指向外部观测地址 | 无出站（功能未启用） |
| `caiji/xianyu` 跟随 302 重定向到 `127.0.0.1` / `169.254.169.254` / `10.0.0.1` | 逐跳校验，统一返回 403 拦截；公网重定向正常跟随 |
| `file://` / `gopher://` / `dict://` 协议 | 被拒（仅 http/https） |

**结论**：当前黑盒面内，除本文件 §1 已列的 BBR-25 / BBR-33 / BBR-34 / BBR-35 及 `REMEDIATION_BBR.md` 既有项外，未发现新的可利用缺陷。进一步突破需要新的「可携带 `Authorization` 或可控 body/Content-Type 的 SSRF 入口」，或授权方提供源码/运行态快照做静态执行边界审计。

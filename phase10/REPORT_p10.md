# 阶段十（bbr 专线）：放款客服 token 泄露 / 聊天会话元数据越权 / 剩余攻击面复核

- 目标：`yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）
- 时间：2026-12-17 12:19–12:33 UTC（北京时间 20:19–20:33）
- 出口：Clash `http://127.0.0.1:7897`（出口 IP `168.144.131.3`），未使用本机 IP
- 凭据：`@xk5520`（role=user）重新登录 1 次（device 107）；收尾已踢出并复查 401。口令不写入任何文件
- 速率：单线程顺序，除登录外每次请求间隔 1.35s；登录/失败探测共 4 次（Remaining 19→16）
- 命名：新建测试数据一律 6–9 位随机 base36（`b7ma4nx`、`cb6ofjk9k`、`q1tgew` 等）

---

## 1. 摘要

| 编号 | 级别 | 结论 | 状态 |
|---|---|---|---|
| **BBR-16** | **高** | **放款客服（loan-officer）token 泄露 + 归属校验缺失**：匿名 `public/by-product?productId=N` 直接返回 24 位 `token`、`agentAccount`、完整 `product`（含客户昵称/头像 base64）；低权 token 可用 `?id=N` 遍历全部客服记录；拿到的 token 可匿名调 `info/sessions/messages/send`，实现跨客服读取会话并冒充“放款客服”发言 | **已实测（只读 + 自有账号内发送验证；第三方会话未写入）** |
| **BBR-17** | **低** | `GET /api/chat/session/<sessionKey>` 无归属校验：低权 token 可读其他客服会话详情（`senderIp`、`deviceInfo`、内部 `note`、`isOnline`、`isBlocked`、`unreadCount`、`lastMessage`） | 已实测（只读） |
| BBR-18 | 低（观察） | `GET /api/meeting/exists?meetingId=` 匿名可查任意会议的存在性/状态/是否加密/`agentAccount`/创建时间 | 已实测（只读） |
| — | — | 跨号写卡片（`agentAccount` 参数）、API 链接未购买 apply、登录限速 XFF 绕过、meeting-app 下载路径穿越、充值状态 IDOR、跨号建放款客服 | 均阴性/被服务端正确拦截 |

产物：`phase10/REPORT_p10.md`、`phase10/findings_p10.json`；证据 `phase10/evidence/`；脚本 `phase10/p10_*.py`。

---

## 2. BBR-16（高）放款客服 token 泄露链

### 2.1 数据模型与页面流程（离线分析 `phase2/js/bbr_main.js`）

- 客服在控制台“放款客服”中为某商品创建放款客服：`POST /api/loan-officer/create {productId, officerName, officerAvatar, expiresAt}`；每个记录有 24 位随机 `token`。
- 对外分享的聊天链接为 `/hxzc?x=` + `btoa(token)`；页面用 `token` 调：
  - `GET /api/loan-officer/info?token=`
  - `GET /api/loan-officer/sessions?token=`
  - `GET /api/loan-officer/messages?token=&sessionId=...&limit=200`
  - `POST /api/loan-officer/send {token, sessionId, content, customerName}`
- 前端还会从 `info` 读取 `data.jwt` 存入 localStorage；**当前后端 `info` 只返回记录体，不含 `jwt` 字段**，故这些 token 的直接能力就是上述放款客服聊天接口（不是代理登录 JWT）。

### 2.2 入口一：匿名 `GET /api/loan-officer/public/by-product?productId=N` 直接泄露 token

不带任何 cookie/token，实测（`evidence/p10_more.json`、`p10_pub_byprod_114_redacted.json`）：

| productId | id | agentAccount | token 长度 | expiresAt | 返回内嵌 product |
|---|---|---|---|---|---|
| 114 | 18 | `nsyw` | 24 | 2027-01-15T00:54:23 | 有（customerName、productImage base64 等） |
| 79 | 12 | `bbnb886` | 24 | 2027-01-12T13:11:04 | 无（null） |
| 94 | 13 | `keke1` | 24 | 2027-01-13T09:01:39 | 有 |
| 54 | 8 | `yu` | 24 | null（无过期） | 无 |
| 58 | 9 | `keke1` | 24 | 2026-12-12T10:57:52（已过期） | 无 |
| 37 | 2 | `@kftcb` | 24 | 2026-12-04T22:25:04（已过期） | 有 |
| 102 | 14 | `xjxj` | 24 | 2026-12-15T14:58:52（已过期） | 无 |

- 响应字段：`id, agentAccount, productId, officerName, officerAvatar(base64), token, expiresAt, status, createdAt, updatedAt, product{...}`。
- productId 为自增整数，可遍历；`productId=9`（自有）同样返回记录与 token。
- **快照时仍有 4 个未过期 token 可被匿名取得**：id=18(nsyw)、12(bbnb886)、13(keke1)、8(yu，无过期时间且 active)。

### 2.3 入口二：低权 token `GET /api/loan-officer?id=N` 遍历全部记录

- 带 `@xk5520`（role=user）token 实测 `GET /api/loan-officer?id=2` → 200 `code=0` 返回 id=2 记录：`agentAccount=@kftcb, productId=37, officerName=害死吧, token(24), expiresAt, product{id:37, productNo=GVO56U, productName=测试, tradeAmount=999, ...}`。
- 枚举 id 1–30（每请求 1.35s；`evidence/p10_lo_enum.json`）存在记录：`1,2,3,4,6,8,9,10,11,12,13,14,18`，涉及 `@xk5520, @kftcb(2,3,4), xy123(6), yu(8), keke1(9,13), 1234(10,11), bbnb886(12), xjxj(14), nsyw(18)`；不存在的 id 返回 `code=1 代理不存在`，**存在但不属于本账号的记录不会返回 403，直接返回完整记录**。
- 匿名请求 `?id=12` 返回 401（该入口需要任意已登录低权 token）。

### 2.4 token 可匿名使用（无需 Authorization）

| 请求（全部不带 Authorization） | 结果 |
|---|---|
| `GET /api/loan-officer/info?token=<id=8/12/13/18 的 token>` | 200 `code=0`，返回对应记录（agentAccount、product 等）；过期记录（id=1/2）返回 `code=1 链接无效或已过期` |
| `GET /api/loan-officer/sessions?token=<id=12 token>` | 200 `code=0`，返回 `officer-12-default`（访客）会话 1 条 |
| `GET /api/loan-officer/sessions?token=<id=18 token>`（经匿名 public 接口取得） | 200 `code=0`，返回 `officer-18-default` 会话 1 条 |
| `GET /api/loan-officer/messages?token=<id=18 token>&sessionId=officer-18-default&limit=5` | 200 `code=0`，`data: []`（接口可达，当前无消息） |
| `POST /api/loan-officer/send`（自有记录 id=20 的 token，匿名调用）`{token, sessionId:"officer-20-default", content:"cb6ofjk9k", customerName:"访客"}` | 200 `code=0 已发送`，返回 `sender=officer, senderName=b7ma4nx`；随后匿名 `messages` 读回同一条 |

→ 用泄露的 token 可**匿名读取该放款客服的会话列表与消息**，并可**匿名以该放款客服身份发送消息**（senderName 为 officerName，可用于冒充放款客服对客户社工/钓鱼）。

### 2.5 影响评估

- 未授权攻击者遍历 `productId`（1 起）即可批量收集多个真实客服（`nsyw`、`bbnb886`、`keke1`、`yu` 等）的未过期放款客服 token；配合 `send` 可冒充“财务放款客服/放款客服”向对应客户会话发消息；`sessions/messages` 可读取已有聊天记录。
- 同时匿名返回 `product` 对象，含 `customerName`（如 id=18 的 `岜仔`）、`tradeAmount`、`customerAvatar/productImage`（base64 图片）、`gameName`、`contractStatus` 等经营/客户数据；`?id=` 低权入口还可一次拿到全部客服的上述信息。
- 低权（任意 role=user）登录用户即可经 `?id=` 横向遍历 13 条放款客服记录，突破租户隔离。
- 说明：未用泄露 token 向任何第三方会话发送消息、未修改/删除任何第三方记录；仅对 id=12/18 的 token 做了 `sessions`（列表占位 `officer-*-default`）与 id=18 的 `messages`（空）只读验证。

### 2.6 修复建议

1. `GET /api/loan-officer/public/by-product` 仅返回展示字段（`officerName/officerAvatar/expiresAt` 或最少字段），**移除 `token` 与 `product` 明细**；
2. `GET /api/loan-officer?id=`、`POST /api/loan-officer/update`、`DELETE /api/loan-officer?id=` 统一按 token 的 agentAccount 做归属校验（管理员才允许跨号），越权返回 403；
3. `info/sessions/messages/send` 增加速率限制与 token 绑定（token 只用于单个 officerId，短 TTL，一次性/签名，可轮换），`send` 需防滥用；
4. 轮换已暴露的全部放款客服 token（至少 id 2/3/4/6/8/9/10/11/12/13/14/18）；
5. 审计 `product.customerName/productImage` 等字段是否必须随公开接口返回。

---

## 3. BBR-17（低）`GET /api/chat/session/<sessionKey>` 跨客服会话详情泄露

- 带 `@xk5520` token（role=user）请求 `GET /api/chat/session/pz2026_wbxskft_kftzc`（kftzc 名下合成会话）→ 200 `code=0`，`data` 含：
  `id, sessionKey, agentAccount("kftzc"), customerName, platform, xy, lastMessage, lastMessageTime, isOnline, isBlocked, senderIp, deviceInfo, note, createdAt, updatedAt, unreadCount`。
- 对照：`GET /api/chat/sessions?agentAccount=kftzc` → 403（前轮），说明同族列表接口有归属校验，但单会话详情接口未校验。
- 另 `GET /api/chat/block/status?sessionKey=...` 带低权 token 可跨号查询 `isBlocked`（返回 `{"isBlocked":false}`）。
- 影响：低权账号凭已知 sessionKey 可读其他客服会话的客户 IP、设备信息、内部备注、在线/拉黑状态；sessionKey 形如 `pz2026_<客户标识>_<agent>` 或 `officer-<id>-default`，具备一定可枚举性。
- 修复：`/api/chat/session/:sessionKey` 与 `block/status` 按 token 的 agentAccount 校验归属；`note/senderIp/deviceInfo` 仅对归属客服或管理员返回。
- 证据：`evidence/p10_chat_session_detail.json`。

---

## 4. BBR-18（低/观察）`GET /api/meeting/exists?meetingId=` 匿名信息泄露

- 匿名请求 `GET /api/meeting/exists?meetingId=vqdef2ttjw5c`（phase4 遗留测试会议）→ 200 返回 `{exists:true, meetingId, status:"ended", ended:true, hasPassword:false, title:"", agentAccount:"@xk5520", createdAt}`；`meetingId` 为 12 位随机串，不易枚举，但会议链接分享后任意人可查归属客服与状态。属低危信息暴露。
- 建议：匿名只返回 `exists/hasPassword`，其余字段需鉴权。
- 证据：`evidence/p10_ro.json#meeting_exists_old`。

---

## 5. 其余复核（阴性/正常）

| 测试 | 结果 |
|---|---|
| 跨号写卡片模板 `POST /api/chat/cards {agentAccount:"kftzc", ...}`（带 @xk5520 token） | 服务端强制写入 token 账号（返回 `agentAccount:"@xk5520"`，id=26），已 DELETE 删除 → 无跨号写 |
| 未购买付费 API 链接 `POST /api/user/api-links/apply/1826` | `code=1 未找到该 API 链接购买记录`；`paid-price` 返回 0/0/0 |
| 登录限速绕过（`X-Forwarded-For: 203.0.113.7` / `198.51.100.9`） | 响应头 `RateLimit-Remaining` 连续 18→17→16，服务端未按 XFF 分桶 → 未绕过 |
| meeting-app 下载路径穿越 `download/..%2f..%2fpackage.json`、`%2e%2e%2f...`、`..%252f..%252f...` | nginx 404 / 业务 `尚未生成会议APP配置`，未读到文件 |
| 充值状态越权 `GET /api/recharge/status/1`（带 token） | `充值订单不存在`（未返回他人订单） |
| 跨号创建放款客服 `POST /api/loan-officer/create {productId:34(kftzc 商品)}` | 服务端绑定 token 账号 `@xk5520`（id=19，已删）→ 未达成跨号归属 |
| `GET /api/chat-room-product/my?pageType=pz&agentAccount=kftzc` | 忽略参数返回自有 `[]` |
| `/api/chat-page-config/my`、`/api/auth/blocked-redirect`、`/api/domain/list`、`/api/renew/user-info|packages` | 均返回本账号数据/正常配置，无异常 |
| 公开商品接口 `chat-room-product/public?agentAccount=kftzc&pageType=pzds` | 匿名返回 kftzc 商品 id 34/28/14/4…（业务公开页字段）；其中 `productImage` 为 base64 大字段。非新漏洞，但与 BBR-16 的 product 泄露叠加暴露客户名/图片 |

---

## 6. 副作用与清理

- **登录**：1 次成功（device 107，`RateLimit-Remaining` 19），已 `POST /api/auth/devices/107/kick`，复查 `GET /api/auth/me` → 401，token 已失效。
- **失败登录探测**：3 次不存在账号（Remaining 18/17/16），未触发锁定/未消耗成功配额。
- **新建放款客服**：
  - id=19（`productId=34`，kftzc 商品，随机名 `pevm7i6`）→ 创建后已 `DELETE /api/loan-officer?id=19`，复查 `代理不存在`；
  - id=20（`productId=9` 自有，随机名 `b7ma4nx`）→ 匿名 send 自测 1 条后已删除该记录；其占位会话 `officer-20-default` 下遗留 1 条随机内容消息（id=5，`cb6ofjk9k`），无对外展示、无删除接口，属最小残留。
- **卡片模板**：id=26 创建后已删除。
- **第三方数据**：未向任何第三方客服的记录/会话写入或发送消息；未删除/修改任何第三方记录；未记录明文 token 到报告（证据文件中的 token 字段已脱敏；仅 `p10_lo_send.json` 等自测记录含已删除记录的脱敏占位）。
- **管理员 XSS 收集器**：`kftzc` 仍 `isOnline=false`（12:33 UTC 复查），`phase6/collector_hit.json` 未生成，`monitor.log` 最后记录停在 11:17:37 UTC（第二阶段监控进程疑似已随会话结束），XSS payload（msg 32466）仍在。

---

## 7. 下一步建议

1. **立即处置 BBR-16**：轮换/失效已暴露 token（至少 13 条记录）；修复 public/by-product 与 `?id=` 的越权；给 `update/delete` 补归属校验（未实测，避免破坏他号记录）。
2. 若要继续深挖同族面：可测试 `POST /api/loan-officer/update` 与 `DELETE /api/loan-officer?id=` 对第三方记录的越权（需先明确授权，当前未做写入）；检查 `info?token=` 历史版本返回 `jwt` 的原因（若某环境重新启用即升级为账号接管，优先复核）。
3. 剩余未测/低优先：`/api/meeting/verify` 密码爆破限速、`/api/chat/sessions/batch-note`、`/api/chat/session/note` 跨号写、`/api/recharge/create` 金额边界、`/api/payment/update|delete` 跨号（均涉写/资金，未盲测）。
4. XSS 收集器：如仍需等 `kftzc` 打开客服工作台，请重新拉起 `phase6/monitor_collector.py 7200`。

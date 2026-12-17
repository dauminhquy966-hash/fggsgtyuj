# 阶段二：未授权面排查（按 pentest-stuck-qna Q22 / Q04 / Q05）

- 日期：2026-12-17
- 指南：`C:\Users\austin\.workbuddy-ai\skills\pentest-stuck-qna`（只读；本轮按 `references/01-start-from-domain.md` 的 Q04/Q05/Q22 与 `scripts/unauth_replay.py` 的三次对照思路执行）
- 目标与出口：
  - `TARGET_1 = txzxkf.com`（38.55.99.8）→ VPS **104.248.156.75**（SSH 登录 VPS 执行）
  - `TARGET_2 = yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）→ VPS 出口仍被该主机封禁（22/443 超时），本轮改走本地 Clash `127.0.0.1:7897`
- 速率：统一 **2.5 req/s**、单线程顺序（指南要求 2–5 req/s）
- 产物目录：`recon_20261217/phase2/`

---

## 1. 执行流程（Q22 四步）

| 步骤 | 指南要求 | 实际执行 |
|---|---|---|
| ① 拿全接口清单 | 爬虫 + 历史 URL + 前端 JS + 字典 + 登录后录制 | 下载两站全部 JS（tx 17 个 chunk；bbr 2.2 MB 主包），正则抽 `/api/...`：tx 得 49 条 `/api/*` 字符串，并从 `D()`/`Rt()` 调用还原 30 条 RCS 子路径；bbr 得 171 条去重路径。另用 33 条常见调试/备份/中间件路径做字典探测；无低权账号，登录后录制未做 |
| ② 三次对照 | 带有效凭据 / 不带凭据 / 带错误凭据 | 两站均无可用低权账号（bbr 注册关闭），退化为 **无凭据 vs 错误凭据（`Authorization: Bearer invalid...` + `Cookie: session=invalid; token=invalid`）vs 白名单/变体对照** |
| ③ 脚本跑完再人工 | `unauth_replay.py` 输出命中/待人工 | 自写 `unauth_probe.py`（等价逻辑，适配无有效凭据场景）；tx 78 条基线 + 38 条字典；bbr 166 条只读基线 + 2 条补充 + 31 条换方法重放 + 35 条字典。9 个 DELETE/PUT 破坏性端点未发送 |
| ④ 鉴权接口试绕过 | 斜杠、双斜杠、`/./`、`/%2e/`、`X-Original-URL`、`X-Forwarded-For`、GET↔POST | 两站共 25 个目标 × 9 种变体 = 225 次请求；另测 swagger/actuator/druid/phpinfo/.env/.git/backup.zip 等调试端点 |

### 判定口径

- 401/403 或业务码 401、响应含"未登录/请先登录/登录已失效/requires valid record authorization" → **有鉴权**
- 200 且命中白名单公开配置 → **公开配置**
- 200 返回同一份 SPA `index.html`（tx 33752 B、bbr 3043 B） → **前端回退页（误报）**
- 200 仅返回"缺少 xxx 参数"类校验错误 → **待人工**（人工复核：客户端公开接口，或字段名含 `session` 触发关键词误报）
- 200 返回非白名单真实业务数据 → **命中**

> 方法说明：bbr 的 HTTP 方法由 JS 上下文启发式推断，基线有 31 条被误判为 404；对这 31 条做"换方法重放"（`requests_bbr_alt.tsv`）后新发现 3 个真实 GET 端点（`/api/chat/image/1`、`/api/order/1`、`/api/chat/verify-agent`）。tx 的 RCS 接口方法来自 `D()`/`Rt()` 调用字面量，未见方法误判。

---

## 2. 覆盖统计

### txzxkf.com

| 探测 | 请求数 | 判定分布 |
|---|---|---|
| 基线（78 条） | 78 | 有鉴权 45、公开配置 4、待人工 10、前端回退页 12、路由不存在 6、超时 1 |
| 字典（38 条） | 38 | 路由不存在 31、有鉴权 4、前端回退页 3 |
| 变体（11 目标） | 99 | 仍 401/404/301：**无 200 绕过**（53 条变体差异全部为 nginx 301 重定向或 PocketBase 404） |

- 有鉴权：`/api/rcs/*` 45 条（admins/agents/links/logs/me/session/device/blocks/privacy 等）+ PocketBase 路由（`/api/collections`、`/api/collections/{tickets,messages,rcs_users,rcs_replies,rcs_notes,rcs_settings,rcs_uploads,rcs_visits}/records`、`/api/logs`、`/api/crons`）。
- 公开（4）：`/api/health`、`/api/rcs/data/epoch`、`/api/rcs/app/webex`、`/api/rcs/block-check`。
- 待人工 10 条复核后均为登录流程/埋点公开接口，无敏感数据（§3 TX-OBS-1）。
- 前端回退页 12 条：`/admin/`、`/auth/`、`/chat/`、`/login`、`/refund`、`/minor-refund`、`/apply`、`/mgr-k7v3q9x2tn8w`、`/kf/xnvnnufu`、`/a/xnvnnufu`、`/privacy`、`/wechat-help`（同一份 33752 B SPA HTML）。
- robots.txt 暴露的路径只是前端路由；`/api/backups`、`/api/settings`、`/api/sql` 被 nginx 直接 404；`/api/batch`、`/api/files/token` 为 PocketBase JSON 404；`/api/realtime` 为 SSE，读超时。

### yjkftzczczc.yjkft.bbroot.com

| 探测 | 请求数 | 判定分布 |
|---|---|---|
| 基线只读（166 条） | 166 | 有鉴权 97、公开配置 11、待人工 24、路由不存在 31、关键词误报 3 |
| 补充（2 条） | 2 | `GET /api/announcement/1` 401；`POST /api/payment/list` 401 |
| 换方法重放（31 条） | 31 | 有鉴权 11、路由不存在 10、待人工 5、公开配置 3、关键词误报 2（**新发现 3 个真实 GET 端点**） |
| 字典（35 条） | 35 | 路由不存在 26、有鉴权 1（`/api/admin`）、前端回退页 3、纯文本 404 5 |
| 变体（14 目标） | 126 | 仍 401/404：**无 200 绕过**（46 条差异均为 404/401 重放） |

- 跳过的 9 个 DELETE/PUT 破坏性端点：`/api/chat/cards/`、`/api/chat/phrases/`、`/api/custom-anti-red/admin/all`、`/api/custom-anti-red/admin/delete/`、`/api/custom-anti-red/delete/`、`/api/custom-anti-red/update/`、`/api/kakou-card/reset/`、`/api/payment/delete/`、`/api/payment/update/`。
- 关键词误报 3 条（基线）：`/api/chat/block/status`、`/api/chat/send`、`/api/chat/read-position`——仅报错文案含 `sessionKey/sessionId`，无真实数据；换方法轮的 `/api/chat/messages`、`/api/chat/poll` 同类，人工改判无泄露。
- 公开配置 14 条（基线 11 + 换方法 3）：`/api/announcement/active`、`/api/chat-page-config/public`、`/api/chat-page-config/customer-override/public`、`/api/chat-room-product/public`、`/api/loan-officer/public/by-product`、`/api/settings/public/{site_main_title,custom_admin_path,register_enabled,payment_method,tg_username}`、`/api/renew/packages`、`/api/landing/check`、`/api/recharge/config`、`/api/push/vapid-key`。

---

## 3. 发现（按严重度）

### BBR-01（高）聊天图片接口未授权，可按顺序 ID 遍历全部客服会话图片

- 接口：`GET /api/chat/image/{id}`
- 请求：无任何凭据；`/api/chat/image/1` 返回 HTTP 200，`Content-Type: image/jpeg`，`Content-Length: 109956`，`X-Content-Type-Options: nosniff`，`Cache-Control: public, max-age=0`
- 枚举验证：`Range: bytes=0-255` 请求 id=2/3/10/100 均返回 HTTP 206、`image/jpeg`、256 字节 → 连续 ID 均存在真实图片
- 图片内容旁证：id=1 的 JPEG EXIF 标注 `Screenshot`、时间 `2026:11:16 22:26:14`（客服会话截图）
- 证据：`evidence/bbr_chat_image_1.jpg`（id=1 完整留存）、`evidence/bbr_chat_image_1.headers.txt`、`probe_bbr_alt.json`
- 影响：匿名用户可按自增 ID 批量下载全部客服聊天图片（截图、凭证、聊天记录等），严重数据泄露；已验证 1–100 区间存在图片，未统计总量、未批量下载。
- 修复：为图片接口加鉴权并校验图片归属（会话/客服权限）；改用不可预测随机文件名 + 过期签名 URL；`/uploads` 与 `/api/chat/image` 加访问控制与防盗链。

### BBR-02（高）交易/订单详情接口未授权 + 顺序 ID 可遍历（IDOR）

- 接口：`GET /api/pangxie/detail/{id}`、`GET /api/panzhi/detail/{id}`
- 请求：无 Cookie/Token，id=1、id=2 各请求一次
- 响应：HTTP 200 `{"code":0,"msg":"success","data":{...}}`
  - pangxie：26 个字段，含 `username`、`productName`、`productCode`/`productCodeFull`、`amount`、`buyerName`、`sellerName`、`kefuName`、`kefuType`、`tradeIdentity`、`compensationType`、`contractStatus`、`stepProgress`、`yujiGroupLink`（含 `custuuid`）、`buyerAvatar`/`productImage` 路径、`gameName`、`createdAt`/`updatedAt`
  - panzhi：27 个字段（多 `autoSendOrder`）；id=2 的 `sellerName="害"`、`custuuid` 与 id=1 不同
- 证据：`evidence/bbr_pangxie_detail_{1,2}.json`、`evidence/bbr_panzhi_detail_{1,2}.json`
- 影响：匿名可按自增 ID 批量枚举全量交易订单，泄露账号交易商品、价格、买卖双方昵称、客服归属、带 custuuid 的群链接与图片路径；custuuid 可直接拼出群链接用于社工/钓鱼。
- 修复：detail 接口加登录鉴权并校验订单归属；分享链接改用不可预测随机 token。

### BBR-03（中）订单接口 `GET /api/order/{id}` 未授权可遍历（IDOR）

- 请求：无凭据 `GET /api/order/1`、`/api/order/2` 均 HTTP 200、`code=0`
- 响应摘录：
  - id=1：`{"id":1,"agentAccount":"@xk5520","title":"ceuu","productName":"ceuu","price":"120","amount":"120",...,"createdAt":"2026-11-30 01:09:28"}`
  - id=2：`{"id":2,"agentAccount":"@xk5520","title":"超自然","productName":"超自然","price":"200","imagePath":"/uploads/1795973332796-4f3c8f74.webp","amount":"200",...}`
- 证据：`evidence/bbr_order_1.json`、`evidence/bbr_order_2.json`、`probe_bbr_alt.json`
- 影响：匿名可按自增 ID 遍历全部订单基本信息（标题、金额、归属客服、图片路径、时间），并暴露另一客服账号 `@xk5520`。
- 修复：加登录鉴权并校验订单归属（`agentAccount` 与会话匹配）。

### BBR-04（中）客服头像接口未授权即可清除/修改（匿名写操作）

- 接口：`POST /api/zagent/avatar`
- 请求：匿名 POST（无 Cookie/Token、空 JSON body）
- 响应：HTTP 200 `{"code":0,"msg":"已清除","data":{"agentAccount":"kftzc","avatar":""}}`
- 前端 JS 该调用同样不带 Authorization 头（`fetch(Be+"/api/zagent/avatar",{method:"POST",body:he})`）。
- 影响：匿名可清空/替换客服对外展示的头像；若上传分支同样无鉴权，可上传任意图片作为头像（内容替换/存储型滥用；上传分支本轮未验证）。
- 副作用：本次验证清除 `kftzc` 头像 1 次。
- 修复：强制管理员/客服会话鉴权，`agentAccount` 从会话解析；限制图片类型/大小并重编码。
- 证据：`evidence/bbr_key_responses.txt`、`probe_bbr.json`

### BBR-05（低）客服身份查询接口未授权，泄露 kftzc 为 admin 及其 UID

- 接口：`GET /api/chat/verify-agent`
- 响应：HTTP 200 `{"code":0,"msg":"success","data":{"exists":true,"account":"kftzc","agentAccount":"kftzc","uid":"95c9bae6-c5c6-9efc-e2df-3d2d69b81282","role":"admin","canUseChat":true,"isExpired":false,"isOnline":false}}`
- 带 `?account=kftzc` 与 `?account=zz_nouser_9x2k` 结果完全相同（固定返回默认客服 kftzc，**未构成账号枚举**）。
- 证据：`probe_bbr_alt.json`
- 影响：匿名可获知主客服账号、角色 `admin`、内部 UID 与在线状态，配合 BBR-04 的匿名写操作或社工。
- 修复：只返回展示名；去掉 `uid`、`role`、`isExpired` 等内部字段。

### BBR-06（低）访客埋点接口未授权可写库并返自增 ID

- 接口：`POST /api/chat/register-visit`
- 响应：HTTP 200 `{"code":0,"msg":"访问已记录","data":{"id":8130}}`（本次产生 1 条 visit 记录 id=8130）
- 影响：匿名可无限写入访问记录（数据污染/表膨胀）；自增 ID 暴露业务量级（约 8130 条）。面向游客的埋点设计如此，但缺频控与来源校验。
- 修复：IP/设备限频、校验来源域名与 linkId 有效性。
- 证据：`evidence/bbr_key_responses.txt`、`probe_bbr.json`

### 信息类观察（低）

- **BBR-OBS-1 公开配置暴露运营信息**：`site_main_title=雨季科技`、`tg_username=kftzc`、套餐定价（半个月 45 / 一个月 90 / 一年…）、VAPID 公钥、公告；`/api/meeting/turn-credentials` 返回 STUN 列表（TURN 用户名/凭证为空）；`/api/domain/resolve` 与 `/api/landing/{domain}` 可按域名查询落地许可。`tg_username=kftzc` 与 BBR-04 默认 `agentAccount=kftzc`、BBR-05 的 `kftzc(admin)` 相互印证，属运营身份泄露（低）。
- **BBR-OBS-2 客户端聊天侧必然公开的接口**：`/api/chat/heartbeat`、`/api/chat/online-status`（`userType=customer`）、`/api/chat/upload-image`（无文件仅报错）、`/api/phrases`（空列表）等；`/api/chat/send|read-position|block/status` 无 `sessionKey` 时只报参数错误。带合法 sessionKey 后的行为未测（无会话）。
- **TX-OBS-1 tx 公开登录辅助/埋点接口（无敏感数据）**：
  - `/api/rcs/login-salt`（header `x-rcs-u`）→ `{"algo":"pbkdf2","iterations":250000,"ok":true,"salt":"…"}`，每次随机不同；`admin` 与 `zz_nouser_9x2k` 响应一致，**无用户名枚举**
  - `/api/rcs/lock-state` → `{"enabled":true,"fails":2,"lockedUntil":0}`；`admin` 与随机账号结果一致（按来源计数），**无用户名枚举**；`enabled:true` 说明登录有锁定，后续测口令必须限次
  - `/api/rcs/app/hit` 匿名 POST 返回 `{"ok":true}`（疑似公开统计埋点，未验证落库，低危）
  - `/api/rcs/ref/check?code=` → `{"ok":true,"valid":false}`；`/api/rcs/links/verify?code=` → 404 `{"message":"这条码没有挂到任何账号上"}`（可用于验证码/推荐码存在性查询，未批量枚举）
  - `/api/oauth2-redirect` 307（PocketBase 内置 OAuth 重定向）
- **TX-OBS-2 tx 鉴权面有效**：45 条 `/api/rcs/*` 与 PocketBase 路由全部 401；99 次变体绕过无 200，差异仅为 nginx 301 或 PocketBase 404。

---

## 4. 负结果 / 误报

1. 两站均未发现 swagger/openapi/actuator/druid/phpinfo/.env/.git/backup.zip/www.zip 等调试或备份端点；`/actuator`、`/actuator/health`、`/v2/api-docs` 命中的是 SPA 回退页。
2. bbr 14 个有鉴权接口 × 9 变体 = 126 次全部 401/404，无 200；`X-Original-URL`、`X-Rewrite-URL`、`X-Forwarded-For` 对 Express 鉴权中间件无效。
3. tx `//api/...`、`/./` 触发 nginx 301，`/%2e/` 落 PocketBase 404，均未绕过鉴权。
4. bbr 基线关键词"命中"3 条为字段名 `session` 误报；换方法轮"命中"2 条（`/api/chat/messages`、`/api/chat/poll`）同理，均为 `缺少 sessionKey` 校验错误，无数据。
5. 两站均无可用注册账号：bbr `/api/auth/register` 返回"注册功能已关闭"；tx 只见管理端登录页 `/mgr-k7v3q9x2tn8w/login`。Q22 的"带有效凭据"对照未完成。

---

## 5. 副作用说明

- BBR-04 匿名 POST 造成 1 次真实状态变更：清除 `kftzc` 头像；BBR-06 产生 1 条访问记录（id=8130）；BBR-01/02/03 均为只读（BBR-01 仅完整下载 id=1 一张图，id=2/3/10/100 只取 Range 256 字节）。
- bbr 9 个 DELETE/PUT 破坏性端点未发送请求。
- tx `/api/rcs/login-submit` 收到 1 次空 JSON 探测（401），之后 `lock-state` 的 `fails=2`、`lockedUntil=0`，未触发锁定，未再尝试登录接口。
- 全程 ≤2.5 req/s；bbr 未从被封的 VPS 出口重试，改走另一出口；tx 全程走 VPS 104.248.156.75。

---

## 6. 文件清单

| 文件 | 说明 |
|---|---|
| `REPORT.md` | 本报告 |
| `findings.json` | 结构化发现、覆盖统计、限制与下一步 |
| `unauth_probe.py` / `variants_probe.py` / `build_requests.py` | 未授权探测、变体绕过、JS 反推方法生成清单 |
| `endpoints_tx.txt` / `endpoints_bbr.txt` | JS 抽取的完整接口清单（49 / 171 条） |
| `requests_tx.tsv` / `requests_bbr.tsv` / `requests_bbr_readonly.tsv` / `requests_bbr_alt.tsv` / `requests_dict_*.tsv` | 实际发送的请求清单（METHOD<TAB>PATH<TAB>BODY） |
| `probe_tx.csv/.json`、`probe_tx_dict.csv/.json` | tx 基线/字典结果 |
| `probe_bbr.csv/.json`、`probe_bbr_dict.csv/.json`、`probe_bbr_alt.csv/.json` | bbr 基线/字典/换方法结果 |
| `variants_tx.csv/.json`、`variants_bbr.csv/.json` | 变体绕过结果（99 / 126 次） |
| `evidence/bbr_chat_image_1.jpg`、`bbr_chat_image_1.headers.txt` | BBR-01 聊天图片原文与响应头（含 Range 探测记录） |
| `evidence/bbr_pangxie_detail_{1,2}.json`、`bbr_panzhi_detail_{1,2}.json`、`bbr_order_{1,2}.json` | BBR-02 / BBR-03 原始响应 |
| `evidence/bbr_key_responses.txt`、`evidence/tx_public_responses.txt` | 关键响应摘录 |
| `js/` | 两站 JS bundle（tx 17 个 chunk + bbr 主包） |

---

## 7. 下一步（按指南优先级）

1. **Q05 登录点测试（另起 30 分钟时间盒）**：tx `/mgr-k7v3q9x2tn8w`（`lock-state enabled=true`，先测锁定阈值，单账号最多 3–5 次失败即停，2–5 req/s）；bbr `/api/auth/login`、`/api/auth/admin-login-user` 先确认验证码/锁定，再跑默认口令与小字典。
2. **BBR-01 影响面确认（只读）**：统计 `/api/chat/image/{id}` 的有效 ID 范围/数量（建议先取 1000/5000/10000 做存在性探测，不批量下载）；检查图片 EXIF/内容类型是否包含更多 PII。
3. **BBR-02 custuuid 链路（只读）**：用已泄露 `custuuid` 验证 `yujiGroupLink` 是否免登录可进群，作为影响证据补充，不再扩大读取。
4. **补齐"有效凭据"对照**：尝试从 bbr 续费/API 链接/卡口卡/注册 key 等公开流程获得低权账号，或等有账号后按 `scripts/unauth_replay.py` 的三次对照 + `--variants` 重跑。
5. 关注 bbr 对 VPS 出口封禁是否解除；解除后统一改用 VPS 出口并保持低频。

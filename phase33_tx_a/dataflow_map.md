# PHASE33-TX-A — dataflow_map.md（应用层数据流与危险 sink 映射）

目标：`txzxkf.com` / `38.55.99.8` ｜ 生成：2026-12-18T15:10:00Z ｜ 本轮目标请求：0
目的：回答"已有 TX-01/TX-02/messages 注入/上传 等数据能否进入服务端高权限处理流程（任务消费、模板渲染、文件处理、日志处理、管理功能二次解释）"。

## 1. 总体架构（已确认 + 推断标注）

```
[访客浏览器 SPA] --(x-rcs-visitor / x-rcs-epoch)--> nginx 1.20.1 --/api/*--> Go 网关(内嵌 PocketBase)
[管理端 SPA /mgr-k7v3q9x2tn8w] --(x-rcs-gate [+x-rcs-visitor])--> 同一 Go 进程 --> PocketBase(SQLite)
[静态资源/上传文件] nginx -> SPA 静态；/api/files/* -> Go/PB 文件处理器
```
- 已确认：`/api/*` 由同一 Go 服务处理（自定义信封 `{code,message,data}` 与 PB 信封并存）；PB 集合 `tickets/messages/rcs_*` 可经 `/api/collections/...` 直读（受网关过滤/鉴权）。
- 推断（需源码）：管理端对 PB 集合的请求只带 `x-rcs-gate`，不带 PB token → 网关以服务端权限（PB superuser 或等价）代管；访客请求以 `x-rcs-visitor` 做行级过滤。
- **未发现**：模板引擎、脚本执行、命令调用、SQL 拼接、文件解压/转码、后台任务/队列 的任何外部可见证据。

## 2. 已知应用层缺陷的数据流

### DF-1 TX-01：`tickets` filter 注入
```
访客 GET /api/collections/tickets/records?filter=user_id='<V>' || 1=1
  -> 网关过滤校验（子串/正则）被 || 1=1 绕过（phase5；2026-12-18 复测 2→7）
  -> PB 查询返回全库工单（5 真实 + 2 测试；仅元数据被观察）
  -> 响应 JSON -> 访客端 React 文本渲染
sink 评估：客户端文本节点（React 转义），无 innerHTML/eval；无服务端二次解释。
```
### DF-2 PH10-MSG-INJ-01 / IMPACT-01：`messages` filter 注入
```
访客 GET /api/collections/messages/records?filter=ticket='<自有>' || 1=1
  -> 网关对 filter 中 ticket 做归属校验（非自有单/1=1 → 401），但 || 1=1 在自有 ticket 前提下放行
  -> 返回全库消息（9 条，全为测试数据） -> 访客端渲染
sink 评估：同 DF-1；消息 `content` 为纯文本，`attachment_url` 为 /api/files/... 链接。
```
### DF-3 TX-02：空绑定工单接管
```
访客 POST/PATCH /api/collections/tickets/records/<id> {user_id: <自有访客id>}   (客户端 skipGuard)
  -> 网关允许访客改 user_id 字段（TX-03 mass assignment 同源）
  -> 工单归属变为攻击者访客
  -> POST /api/rcs/privacy/ticket?id=<ticket>  返回明文手机号（e1: 解密/回退明文）
sink 评估：数据面越权 + 明文 PII 泄露；不涉及代码执行。
```
### DF-4 TX-03：访客对自有工单任意字段赋值
```
访客 PATCH tickets/<id> {admin_note, status, handled, approved_amount, ...}
  -> 字段进入 PB -> 管理端 AdminChatPage/AdminDashboard 通过 PB(gate) 读取并渲染
  -> 管理端 React 文本渲染（自动转义）；搜索/筛选在客户端拼 filter 字符串（U() 转义 \ 和 '）
sink 评估：可污染管理端展示数据/统计；未发现模板、日志解释或命令拼接。管理端 `logs.detail` 为服务端生成（客户端只读展示）。
```
### DF-5 TX-05：上传
```
访客 POST /api/collections/rcs_uploads/records (multipart file)
  -> PB 文件存储（服务端净化文件名、按内容判定 Content-Type、非图片强制 attachment+nosniff+CSP）
  -> URL /api/files/rcs_uploads/<id>/<file>（匿名可读）
  -> 被 messages.attachment_url / 工单附件引用 -> 管理端/访客端 <img>/<a> 渲染
sink 评估：无服务器解释执行；无内联 XSS（attachment+nosniff）；无解压/转码/缩略图证据。
```
### DF-6 管理端 gate 数据流
```
login-submit -> gate(服务端签发, exp≈30d) -> localStorage+cookie -> 每个管理请求 x-rcs-gate
  -> 网关校验 gate -> 推导 admin{id,role} -> 处理 /api/rcs/* 或代管 PB 集合
  -> 管理端以本地 role 做 UI 守卫（Z()），服务端角色强制 UNVERIFIED
sink 评估：若 gate 泄露（XSS/本地窃取）可重放至 exp；管理端未发现数据驱动 XSS sink。
```
### DF-7 配置写入（`rcs_settings` / `app/webex`）
```
admin POST /api/rcs/app/webex {config{...}}  (gate + 服务端应限 super_admin)
  -> 配置存库 -> GET /api/rcs/app/webex 公开返回 -> 访客/管理端渲染下载链接（href）
admin PATCH /api/collections/rcs_settings/records/<id> {value} (gate, 客户端 Z())
  -> key 例：login_lock
sink 评估：若管理员凭据泄露可改下载 URL 做钓鱼/改登录锁定策略；当前无未授权写证据；URL 校验逻辑 UNKNOWN。
```

## 3. Sink 清单（前端可证部分）

| Sink 类型 | 是否存在 | 说明 |
|---|---|---|
| `dangerouslySetInnerHTML` / `innerHTML` 渲染业务数据 | 否 | 全 49 chunk + `index` 仅两处 `innerHTML`：封禁页清屏（常量空串）、React 内部（常量 `<script>`） |
| `eval` / `new Function` | 否 | 未出现 |
| 动态 `script`/`iframe` 注入 | 否 | 未出现；CSP 含 `script-src 'self' 'unsafe-inline'` |
| 链接 `href` 来自数据 | 是（webex 下载 URL） | 仅管理员可写（需 gate）；属配置面 |
| 文件 URL → `<img src>` / 下载 | 是（`/api/files/...`） | 非图片强制 attachment + nosniff |
| 服务端模板/命令/文件处理 sink | **未观察到** | 无外部证据；需 Go 源码与主机进程清单 |

## 4. 服务端（Go/PB）数据流缺口

无法从外部确认的环节（缺源码）：
1. 网关把 `x-rcs-gate` 映射为 PB 权限的实现（是否 PB superuser token、是否直接绕过规则）。
2. `x-rcs-visitor` 过滤重写逻辑（TX-01 根因）——是字符串拼接还是 PB filter AST；是否存在二次注入到 `sort`/`fields`/`expand`/`@collection`（`@collection` 已被 PB 403 拦截）。
3. PB hooks（`OnRecordCreate/Update` 等）是否存在对 `content`/`admin_note`/`attachment_url` 的处理（日志、通知、模板、外发 HTTP）。
4. 是否存在后台 goroutine/ticker 消费 `messages`/`rcs_visits`/`rcs_uploads`（如清理、统计、通知推送）。
5. `login_lock` 设置项被哪些代码路径读取（`/login-submit` 是否强制执行）。

## 5. 结论

- 现有应用层缺陷（TX-01/02/03、messages 注入、TX-05）全部停留在 **数据面**：越权读、越权改、PII 明文、匿名托管；没有一条能证明到达服务端代码执行 sink。
- 客户端不存在把业务数据当 HTML/JS 执行的 sink；服务端是否存在危险消费点，**没有证据**，需 Go 源码/主机进程清单才能确认或排除。
- 因此"应用层缺陷 → Go/PB 服务端执行上下文"当前判定：**未证实（NO EVIDENCE）**，不是"已排除"。

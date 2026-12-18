# PHASE33-TX-A — TX 自定义 RCS 管理面与服务端入口专项

- 目标：`txzxkf.com` → `38.55.99.8`（仅 tx 线；未引用 BBR/Node/Express/Brotli 任何材料）
- 生成时间：2026-12-18T15:10:00Z（23:10 CST）
- 本轮目标请求：**0**（全部结论来自工作区已有前端 bundle、黑盒证据与报告；未登录、未上传、未写任何业务数据）
- 交付物：`phase33_tx_a/REPORT.md`、`endpoint_matrix.json`、`authz_matrix.md`、`upload_storage_audit.md`、`dataflow_map.md`、`findings.json`、`build_endpoint_matrix.py`

## 0. 最终结论（A–E）

| 问题 | 回答 | 依据 |
|---|---|---|
| **A. 有没有真正的匿名远程执行入口？** | **没有发现。** 匿名可达仅：只读 JSON（`/api/health`、`data/epoch`、`app/webex`、`netinfo`、`block-check`、`ref/check`）、公开文件读取（`/api/files/rcs_uploads/...`）、未测的 POST 埋点（`app/hit`、`meet/hit`）、以及 `rcs_uploads` 匿名上传（仅存储、不执行）。37 条管理路由匿名全 401；无模板/命令/任务/文件写执行面 | `endpoint_matrix.json` 61 条；`panel_api_matrix` 27；`post_auth_matrix` 19；`gw_disc` 386 |
| **B. 有没有认证后远程执行入口？** | **现有证据里没有。** 管理功能全是 PB 记录 CRUD / 配置覆盖（`app/webex`）/ 日志 / 统计 / 计数 / 清空（`data/purge`，高危破坏性但非 RCE）。未见命令执行、任务调度、备份恢复、SQL 控制台、模板渲染端点。角色强制（agent vs super_admin）服务端未验证 | `index-CPFBfXs3.js` 全部 `D()`/`H()` 调用点；`panels` purge 逻辑；`authz_matrix.md` §4 |
| **C. 能否从应用层缺陷进入 Go/PocketBase 服务端执行上下文？** | **未证实（NO EVIDENCE），也不能排除。** TX-01/TX-02/TX-03/messages 注入/TX-05 全部止于数据面：越权读、越权改、PII 明文、匿名托管；前端无危险 sink（无 `dangerouslySetInnerHTML`/`eval`/`new Function` 渲染业务数据）；服务端是否存在 hooks/后台任务二次消费，缺 Go 源码无法判断 | `dataflow_map.md` DF-1..DF-7、§3 sink 清单、§4 缺口 |
| **D. 最可能的第一阶段入口是哪一个，证据是什么？** | **没有新的第一阶段入口。** 唯一有本地实证的仍是 nginx worker 内存破坏 RCE（PoolSlip×Rift 在 1.20.1 本地拿到 worker `system()`），但线上 4 个受控触发全部不命中（`/api/*` 直连 PB、其余 SPA 回退、16KB 头 400）。应用层最接近的是"管理 gate/口令泄露→管理 API"，但没有任何泄露路径证据（无未授权访问、无数据驱动 XSS sink、登录锁定 `fails=6` 不允许爆破） | `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、`evidence/online_trigger_20261218.txt`、本报告 §3–§4 |
| **E. 当前还缺哪一个关键证据才能确认？** | **Go 服务端源码**（gate 校验/TTL/吊销、角色 403、摘要校验、访客 filter 重写、上传处理、后台 goroutine）+ **PB collection rules / `pb_migrations`** + **`nginx -T` 与 Go 进程/unit** + **主机运行态快照（见 PHASE33-TX-B）**。缺这四类材料，任何"服务端逻辑"结论都只能是客户端契约推断 | §5 缺失清单 |

## 1. 输入盘点（不是只读 REPORT.md）

| 类别 | 文件 | 用途 |
|---|---|---|
| 前端主 chunk（6 个） | `phase10_tx/evidence/recon_panel/{index-CPFBfXs3.js(111KB), admin-shell-CMpDjB45.js, AdminLoginPage-Dguk3Udm.js, AdminChatPage-CS8MYa_0.js, admin-auth-BNd2ArA-.js, index.html}` | API 客户端、认证流程、gate 存储、会话轮询、登录页逻辑 |
| 前端全量 chunk（49 个） | `phase10_tx/evidence/recon_panel_all/*.js`（含 `panels-DRnY2gnf.js`、`reads-DdIKXFUX.js`、`visits-Bz39YcbB.js`、`chat-CRRdiUej.js`、`vendor-db-C2a2cwOk.js` 等） | 管理页调用点、`data/purge` 逻辑、PB SDK 端点 |
| 黑盒证据 | `panel_api_matrix_20261218.json`（27 GET）、`post_auth_matrix_20261218.txt`（19）、`edge_probe2_20261218.txt`（15）、`gw_disc_20261218.json`（386）、`pb_route_diff_20261218.txt`（14）、`msg_leak_confirm_20261218.txt`、`msg_impact_20261218.txt` | 实测状态码/响应 |
| 历史报告 | `phase5/REPORT.md`（TX-01..04）、`phase6_tx/REPORT.md`（TX-05 上传）、`phase8_tx/REPORT.md`（文件穿越/无 PHP）、`phase10_tx/REPORT.md` §3.24–§3.26、`phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md` | 既有结论与证据索引 |
| 服务端源码 | **不存在**：工作区 0 个 `.go`，无 `go.mod`/`go.sum`/`pb_migrations`/nginx vhost/unit | 决定 §5 缺失清单 |

## 2. 方法

1. 解析 `index-CPFBfXs3.js`：提取 `D()`（网关 `/api/rcs/*`）、`H()`（PB `/api/collections/*`）、`fetch()` 全部调用点 → 路径、方法、header、body 字段、响应字段、前端函数名。
2. 解析 49 个页面 chunk：把 `admin.*` 方法映射到页面（Accounts/Settings/Security/Logs/Maintenance/Replies/Share/Stats/Visitors/Webex/AgentLinks/Reads/Chat）与 `panels`/`admin-shell`/`reads`/`visits`/`chat`。
3. 合并黑盒证据：按路径+方法匹配实测状态码；未测的写/埋点路由明确标 `not_tested`（共 11 条），不编造。
4. 产出 `endpoint_matrix.json`（脚本 `build_endpoint_matrix.py` 可复现，纯本地读取，零网络）。

## 3. 关键分析

### 3.1 端点矩阵（61 条，`endpoint_matrix.json`）
- 按面：`gateway_admin` 37、`gateway_public` 9、`gateway_auth` 3、`gateway_visitor` 2、`pb_collection` 9、`pb_files` 1。
- 实测只读覆盖 50 条；11 条未测：`login-submit`（锁定红线）、`data/purge`（破坏性）、`links/request`、`app/webex POST`、`app/hit`、`presence/bye`、`device/read`、`meet/hit`、`blocks/add`、`blocks/remove`、`ref/claim`。
- 每条含：路径、方法、访问角色（客户端守卫 + 实测）、认证头、输入字段、服务端动作、返回字段、前端调用位置、证据文件。

### 3.2 登录/认证（`authz_matrix.md`）
- 流程：`POST login-salt(x-rcs-u)` → 客户端 PBKDF2-SHA256(250000 轮, 16B 盐) → `POST login-submit(x-rcs-u, x-rcs-digest)` → `{gate, exp, admin}`；后续 `x-rcs-gate`。`POST lock-state` 返回服务端 `{fails, lockedUntil, enabled}`。
- **客户端防护不是边界**：验证码、1200ms 节流、UA 黑名单、`navigator.webdriver`、本地失败计数、`sensitive-gate`、隐藏路径 `/mgr-k7v3q9x2tn8w` 全是前端逻辑。绕过它们 ≠ 登录绕过（本轮不宣布任何登录绕过）。
- **gate 是 ~30 天 bearer**：存 `localStorage` + 非 HttpOnly cookie；客户端无 per-request 绑定；服务端 TTL/吊销/IP 绑定 UNKNOWN。管理端渲染无数据驱动 XSS sink，但一旦 gate 泄露即可重放。
- **admin 身份 = gate 推导**；`x-rcs-id` 只是对象 id。角色守卫 `Z()` 在前端；服务端对 agent 的 403 未验证（无凭据、不碰登录）。
- 未认证：37 条管理路由全 401（`/blocks` 35B 独立信封，其余 48B 统一信封）；11 条 POST 空体全 401；8 个候选 gate 值全 401；路径/头绕过全 401。

### 3.3 管理功能与危险面
- 账号：`admins`、`admins/update`（改密/封禁 `x-rcs-seal`）、`agents/*`、`assign/options`、`tickets/transfer`、`customers/delete`、`notify/*`。
- 链接：`links/{overview,generate,mine,request,requests,requests/decide,verify}`。
- 运维：`logs`、`stats`、`app/stats`、`app/webex`（GET 公开配置 / POST 覆盖配置）。
- 数据：`data/counts`、**`data/purge`**（`scope ∈ messages/tickets/visits/users/uploads`，客户端循环 3000 条/次清空并 bump epoch——高危破坏性、受 gate 保护、未测）、`reads`、`presence`、`device/read(s)`、`blocks/*`、`privacy/key`、`privacy/ticket`、`ref/*`。
- 未发现：命令执行、任务调度、备份/恢复、SQL、模板、路径写入、任意文件读。PB superuser 面（`/api/settings`、`/api/collections/_superusers`）被 nginx 404；`/api/collections` 401。

### 3.4 上传（`upload_storage_audit.md`）
- 前端白名单仅客户端：图片 jpg/png/webp≤10MB；文件 pdf/docx/xls(x)/ppt(x)/txt/csv/zip/rar/7z/图片≤20MB；视频 mp4/m4v/mov/webm≤200MB。
- 服务端实测（阶段六）：`.html`、`.svg`、HTML 伪装 `.png` 全部 200 → **无服务端扩展名/MIME 白名单**；文件名穿越被净化；匿名 `GET /api/files/...` 200；记录读/删 401；非图片强制 `attachment` + `nosniff` + CSP → 无内联 XSS；无 PHP → 无执行。
- 阶段八：`/api/files/...` 编码穿越只返回 SPA index（同 md5），无任意文件读。存储目录/服务端大小上限 UNKNOWN。

### 3.5 数据流（`dataflow_map.md`）
- TX-01、PH10-MSG-INJ-01、TX-02、TX-03、TX-05、gate 流、配置写入共 7 条流：全部止于 PB 记录 + React 文本渲染；未发现服务端二次解释（模板/命令/解压/后台任务）的外部证据。`logs.detail` 服务端生成；`rcs_settings.login_lock` 的读取路径未知。

## 4. 对"应用层缺陷 → 执行上下文"的判定逻辑

| 需要的前提 | 现状 |
|---|---|
| 数据进入服务端命令/模板/解释器 | 无证据（Go 二进制；无 PHP；无模板端点；前端无 eval/innerHTML 数据 sink） |
| 数据进入文件处理（解压/转码/缩略图） | 无证据（上传后无衍生文件、无任务接口） |
| 数据进入日志被二次解释 | 无证据（`logs` 只读展示，`detail` 服务端生成） |
| 数据进入 PB hooks / 后台 goroutine | **无法判断（缺 Go 源码）** |
| 管理端凭据泄露路径 | 无未授权访问；无 XSS sink；`fails=6` 不允许爆破；gate 仅存本地 |

→ 结论：**未证实**；要确认或排除，必须拿到 §5 的源码/规则/主机材料。

## 5. 缺失的服务端/部署材料（具体清单）

**P0（决定认证/授权/执行面）**
1. Go 网关源码树：入口 `main.go`/router、`/api/rcs/*` handlers（login-salt/login-submit/lock-state/session/me、admins、agents、links、logs、stats、app/webex、data/counts、data/purge、privacy/*、blocks/*、ref/*）、中间件（`x-rcs-gate` 校验、角色检查、`x-rcs-visitor` filter 重写、`x-rcs-epoch` 检查）、`rcs_uploads` 处理、任何 goroutine/ticker。
2. `go.mod` + `go.sum`（PocketBase 精确版本；此前仅由行为定界 `[0.27.0,0.36.0)`）。
3. PocketBase `pb_migrations/` 或导出 schema：`tickets`、`messages`、`rcs_users`、`rcs_admins`、`rcs_uploads`、`rcs_replies`、`rcs_notes`、`rcs_settings`、`rcs_visits`、`users`、`_superusers` 的 list/view/create/update/delete rules 与字段定义。
4. 是否有 PB hooks（Go `OnRecord*` / JS hooks）消费 `content`、`admin_note`、`attachment_url`、`login_lock`。

**P1（部署与运行态）**
5. `nginx -T` 全量（location 规则：`/api/`、`/api/files/`、`/mgr-*`、`/app/`、静态根、`try_files`）。
6. Go 进程的 systemd unit / 启动脚本 / 环境变量（脱敏）/ 运行用户；`ps -eo user,label,args`；数据目录 `pb_data` 与 `storage` 路径。
7. 主机只读快照（见 `phase33_tx_b/` 的 9 字段采集脚本）。

**P2（可选）**
8. 数据库只读副本或 schema dump（确认索引/触发器/扩展）。
9. 反向代理/CDN/WAF 配置（确认是否有前置层改写头）。

## 6. 本轮未做（红线遵守）

- 未对目标发任何请求（0）；未调用 `login-salt`/`login-submit`/`lock-state`（`fails=6` 未触碰）；未上传任何文件；未调用 `data/purge` 及任何写/删除路由；未做口令猜测或爆破。

## 7. 产物

| 文件 | 内容 |
|---|---|
| `phase33_tx_a/REPORT.md` | 本报告 |
| `phase33_tx_a/endpoint_matrix.json` | 61 条端点矩阵（路径/方法/角色/头/输入/动作/返回/调用点/证据/实测状态） |
| `phase33_tx_a/authz_matrix.md` | 认证模型、客户端 vs 服务端边界、角色矩阵、gate 生命周期/重放/绑定 |
| `phase33_tx_a/upload_storage_audit.md` | 上传链路、服务端实测、校验评估、存储/执行判定 |
| `phase33_tx_a/dataflow_map.md` | DF-1..DF-7 数据流、sink 清单、服务端缺口 |
| `phase33_tx_a/findings.json` | 7 条结论（PH33A-01..07）+ A–E 回答 + 缺失证据 |
| `phase33_tx_a/build_endpoint_matrix.py` | 矩阵生成脚本（纯本地、可复现） |

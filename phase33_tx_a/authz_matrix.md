# PHASE33-TX-A — authz_matrix.md（TX 自定义 RCS 管理面认证/授权矩阵）

目标：`txzxkf.com` / `38.55.99.8` ｜ 生成：2026-12-18T15:10:00Z ｜ 本轮目标请求：0
证据来源：`phase10_tx/evidence/recon_panel/index-CPFBfXs3.js`（API 客户端）、`recon_panel_all/admin-shell-CMpDjB45.js`、`admin-auth-BNd2ArA-.js`、`panels-DRnY2gnf.js`、`AdminLoginPage-Dguk3Udm.js`；黑盒证据 `panel_api_matrix_20261218.json`（27 GET）、`post_auth_matrix_20261218.txt`（19）、`edge_probe2_20261218.txt`（15）、`gw_disc_20261218.json`（386）、`pb_route_diff_20261218.txt`（14）。

## 1. 认证模型（从客户端代码读出的服务端契约）

```
POST /api/rcs/login-salt   headers: x-rcs-u: <username>
  -> {ok, algo:"pbkdf2", iterations:250000, salt:<b64 16B>}
client: digest = "pbkdf2$sha256$250000$<b64 salt>$<b64 pbkdf2_sha256(password,salt,250000,32B)>"
        fallback（salt 缺失/异常）: hex(sha256("rcs.admin.v2:"+password))
POST /api/rcs/login-submit headers: x-rcs-u, x-rcs-digest
  -> 200 {ok:true, gate:<opaque>, exp:<ms>, admin:{id, username, role}}
  -> 401 {ok:false, message, fails, lockedUntil}
POST /api/rcs/lock-state   headers: x-rcs-u (optional)
  -> {fails, lockedUntil, enabled}
后续管理请求: headers x-rcs-gate: <gate>（+ 写操作时 x-rcs-id / x-rcs-u / x-rcs-pass / x-rcs-current / x-rcs-seal 等对象参数）
```

- **gate 存储**：`localStorage["rcs_admin_gate_v1"] = {"gate":..., "exp":...}` + `document.cookie "rcs_admin_gate"`（`max-age=30 天`、`SameSite=Lax`、https 下 `Secure`；**非 HttpOnly**，由 JS 写入）。`Mt()` 在 `exp` 过期时清除本地 gate。
- **gate 不是 PocketBase token**：管理前端对 PB 集合（`tickets`/`messages`/`rcs_users`/`rcs_replies`/`rcs_settings`/`rcs_notes`/`rcs_visits`/`rcs_uploads`）的请求走 `H()`，只带 `x-rcs-visitor`（访客 id）、`x-rcs-gate`、`x-rcs-epoch`，**不带 `Authorization`**。→ 网关必须在服务端把 `x-rcs-gate` 翻译成 PB 权限（推断；需 Go 源码确认）。
- **访客身份**：`rcs_users` 记录 id 存 `localStorage["rcs_user_token"]`，以 `x-rcs-visitor` 头发送；无签名。服务端按该 id 做归属过滤（TX-01 证明过滤校验有缺陷，而非未鉴权）。
- **admin 身份与对象 id 分离**：`x-rcs-gate` 是唯一身份凭据；`x-rcs-id` 是被操作对象（管理员/客服 id）；`x-rcs-u` 既是登录用户名也是建客服时的目标用户名。`/admins/update` 用 `x-rcs-id + x-rcs-current/x-rcs-pass/x-rcs-seal` 区分改密/封禁。

## 2. 客户端逻辑 ≠ 服务端边界

| 机制 | 位置（chunk / 函数） | 性质 | 结论 |
|---|---|---|---|
| 4 位图形/输入验证码 | `AdminLoginPage-Dguk3Udm.js`（`T`/`A` 状态 + 校验） | 纯前端 | 可绕过不构成登录绕过；服务端是否有独立验证码/限速 UNKNOWN（无法在 `fails=6` 下测） |
| 提交节流 1200ms（"提交太快了"） | `AdminLoginPage` 登录提交处 | 纯前端 | 同上 |
| UA 黑名单正则（curl/python/nuclei/sqlmap/…） | `admin-auth-BNd2ArA-.js` `p` 正则 + `m()` | 纯前端 | 只影响前端是否显示/提交；`m()` 返回 `ua`/`webdriver` 供页面提示 |
| `navigator.webdriver` 检测 | 同上 `m()` | 纯前端 | 非服务端边界 |
| 本地失败计数 `rcs_admin_guard_v2` | `admin-auth` `o()/s()/l()`：`l()` 取 `max(server.fails, local.fails)` | 前端缓存 + 服务端 `fails/lockedUntil` 合并 | 服务端确有锁定状态契约（`lock-state` 返回 `fails/lockedUntil/enabled`）；**执行点在 `login-submit` 还是仅展示，UNKNOWN** |
| `sensitive-gate` 遮罩 | `sensitive-gate-fZTmppVd.js` | sessionStorage 一次性提示 | 非服务端控制 |
| 隐藏管理路径 `/mgr-k7v3q9x2tn8w` | 公开 SPA 路由表 | 隐蔽式安全 | 不是认证；仅降低可见性 |
| 前端角色守卫 `Z()` / `Pa()` | `index-CPFBfXs3.js`：非 `super_admin` 抛 403 "这是主账号才有的权限" | 纯前端 | 服务端是否同规则返回 403 **UNVERIFIED**（无 agent 凭据，且不碰登录） |

## 3. 未认证黑盒实测（已有证据，本轮未发请求）

- 网关 admin 路由（37 条，`endpoint_matrix.json` 中 `surface=gateway_admin`）：除 `GET /api/rcs/blocks` 为 35B `{"code":401,"message":"未登录"}` 外，其余统一 48B `{"message":"登录已失效，请重新登录"}`；POST 11 条空体 `{}` 全 401（鉴权先于入参校验，无副作用）。
- 无 gate 的公开路由 9 条：其中 6 条实测 200（`/api/health`、`/api/rcs/data/epoch`、`/api/rcs/app/webex`、`/api/rcs/netinfo`、`/api/rcs/block-check`、`/api/rcs/ref/check`），`/api/rcs/links/verify` 无 code→400、错码→404，`/api/rcs/app/hit` 与 `/api/rcs/meet/hit`（POST 埋点）本轮未测；另 `/api/files/rcs_uploads/{id}/{file}` 匿名 200。均无用户/管理数据。
- 8 个候选 gate 值（APK token、`gate`、`rcs`、`session`、`dev`、`test`、`debug`、访客 id）→ 全 401（`post_auth_matrix_20261218.txt` 第 12–19 行）。
- 路径归一化/头覆盖（`X-Original-URL`/`X-Forwarded-For` 等 10 头）→ 全 401（`gw_disc` A/B 组）。
- 发现扫描：`D-gw` 207 条 `/api/rcs/<word>` → 401×18（全为已知端点）、404×183、200×5、400×1，**无隐藏端点**；`C-coll` 134 条集合名（含 `zzzznope`）→ 401×133（无存在性 oracle），`_superusers` → nginx HTML 404。

## 4. 角色/权限矩阵（客户端声明 vs 服务端实测）

| 端点 | 客户端守卫 | 未认证实测 | 服务端对 agent 角色 |
|---|---|---|---|
| `GET /admins`、`POST /admins`、`POST /admins/update`（封禁/他人改密） | `Z()` super_admin | 401 | UNVERIFIED |
| `POST /admins/update`（改自己密码 `x-rcs-current`） | `changePassword()` 要求本地 `role==super_admin` | 401 | UNVERIFIED |
| `GET /agents` | 无（任意 gate） | 401 | UNVERIFIED |
| `POST /agents/create|update|delete|notify`、`GET /agents/notify-status` | `Z()` super_admin | 401 | UNVERIFIED |
| `POST /tickets/transfer`、`POST /customers/delete` | 无（任意 gate；客户删除按归属 403） | 401 | UNVERIFIED |
| `GET /links/overview`、`POST /links/generate`、`GET /links/requests`、`POST /links/requests/decide` | `Z()` super_admin | 401 | UNVERIFIED |
| `GET /links/mine`、`POST /links/request` | 无（任意 gate） | 401 / not tested | UNVERIFIED |
| `GET /logs`、`GET /app/stats`、`POST /app/webex` | `Z()` super_admin | 401（`app/webex` POST 未测） | UNVERIFIED |
| `GET /stats`、`GET /notify/policy`、`POST /notify/report`、`GET /me`、`GET /session` | 无（任意 gate） | 401 | UNVERIFIED |
| `GET /data/counts` | 无（403→"没有查看权限"） | 401 | UNVERIFIED |
| `POST /data/purge` | 无 `Z()`，但 403→"没有清空权限，请让主账号开一下" | **未测（破坏性）** | UNVERIFIED |
| `GET /reads`、`GET /presence`、`POST /presence/bye`、`GET /device/reads`、`POST /device/read`、`POST /meet/hit`、`POST /app/hit`、`GET /blocks`、`POST /blocks/add|remove` | 无（任意 gate） | GET 401；POST 未测 | UNVERIFIED |

## 5. 会话生命周期、重放、绑定

| 问题 | 结论 | 依据 |
|---|---|---|
| gate 有效期 | 客户端按服务端 `exp` 判断，cookie `max-age` 30 天（`Tt=30`）；`Nt()` 写入 `exp`，`Mt()` 过期即清 | `index-CPFBfXs3.js` |
| 服务端是否强制 `exp` | **UNKNOWN**（无 Go 源码；未持 gate 无法测） | — |
| 重放 | gate 是 bearer 头，客户端未见 nonce/时间戳签名绑定（`x-rcs-ts` 仅用于 `/device/read` 心跳）；若 gate 泄露（localStorage/cookie/日志）在 `exp` 前可重放 | 客户端代码；服务端绑定策略 UNKNOWN |
| 与 UA/IP 绑定 | 客户端不发送绑定信息；服务端是否绑定 UNKNOWN | — |
| CSRF | 管理 API 用自定义头 `x-rcs-gate`（跨域会触发预检）+ cookie `SameSite=Lax`；未见 CSRF token。GET 类端点无状态变更；写端点未测 | 客户端代码 |
| XSS 窃取 gate | 管理端渲染未发现对数据使用 `dangerouslySetInnerHTML`/`innerHTML`/`eval`（仅 `index` 的封禁页清屏与 React 内部）；数据字段经 React 文本转义 | 全 chunk grep |
| 管理员 ID ↔ gate | 身份完全由 gate 推导；本地 `rcs_admin_profile` 仅缓存，`/session` 与 `/me` 轮询刷新（60s）。客户端用本地 role 做 UI 守卫，**不构成服务端授权** | `index` / `admin-shell` |
| 登录摘要可重放/传递 | `x-rcs-pass`/`x-rcs-digest` 是 `pbkdf2$sha256$<iter>$<salt>$<hash>` 字符串；服务端如何校验（是否把摘要当口令、是否允许 fallback sha256 形式、盐是否每次随机）**UNKNOWN**，需 Go 源码 | 客户端 `E()`/`Lt()`/`Bt()` |

## 6. 判定

- 未认证面：37 条 admin 路由全部 401，9 条公开路由无敏感数据，无默认/静态 gate，无路径/头绕过 → **未发现未授权访问**。
- 客户端验证码/UA/节流/隐藏路径不构成服务端边界，也不构成"登录绕过"证据。
- 真正未验证的三件事（缺 Go 源码/缺合法凭据）：① 服务端对 agent 角色的 403 执行；② gate 的 TTL/绑定/吊销；③ 摘要校验实现。三者列入 `REPORT.md` §7 缺失证据清单。

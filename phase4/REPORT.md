# 阶段四报告：低权账户功能面（Q06）—— 上传 / 出网 / 越权复核

- 日期：2026-12-17（探测时段约 09:30–09:41 UTC，北京时间 17:30–17:41）
- 指南：`C:\Users\austin\.workbuddy-ai\skills\pentest-stuck-qna`（只读，未改动）Q06 低权账号「写/出网/执行功能 + 越权」、Q08 SSRF、Q09 上传
- 目标：`yjkftzczczc.yjkft.bbroot.com`（206.187.201.175）
- 出口：本地 Clash `http://127.0.0.1:7897`（出口 IP `168.144.131.3`；VPS 出口仍被该主机封禁）
- 账号：`@xk5520`（role=user，BBR-07 命中账号；口令不写入任何文件）
- 速率：单线程，除登录外每次请求间隔 ≥1.3 s（约 0.77 req/s）；登录只发 1 次
- 产物：`recon_20261217/phase4/`（脚本、`q06_readonly_results.json`、`q06_stateful_results.json`、`evidence/`、`findings_phase4.json`）

---

## 1. 摘要

| 功能面 | 结果 |
|---|---|
| 会话 | 旧 token（设备 103）已被踢失效；09:30:39 UTC 重新登录一次成功，新设备 **id=104**，`RateLimit-Remaining=19`，token 253 字符 HS256（7 天） |
| 上传 | **匿名可上传**（`/api/chat/upload-image`、`/api/order/upload-image`）；`/api/auth/avatar/upload` 需登录。三处**只检查原始文件名后缀**（jpeg/jpg/png/gif/webp），不校验内容：HTML 内容命名 `.png` 成功落盘为 `/uploads/...png`；但以 `image/png` + `nosniff` 返回，**未形成直接存储型 XSS**。随机文件名，`../` 穿越无效，`/uploads/` 无目录列举 |
| 出网/SSRF | `/api/order/upload-remote-image`（需登录）、`/api/caiji/xianyu`（需登录）都会服务端出网。私网/环回/DNS 解析到 127.0.0.1 的域名、十进制/十六进制/短 IP/八进制/0、`userinfo@`、`file://`/`gopher://`、重定向到内网**全部被拦截**；DNS 重绑定（1u.ms/rbndr.us）4+4 次尝试未命中回环。`upload-remote-image` 遇重定向返回 **HTTP 500 并回显底层 fetch 错误**；`caiji/xianyu` 可抓任意外部 URL 并提取 title/price/description（通用抓取代理） |
| 越权 | `POST /api/auth/admin-login-user` 低权调用 **403**；`phrases/cards/pinned` 跨客服 403；`order/list`、`chat/sessions` 的 `agentAccount` 大小写变体仍 403；**`GET /api/chat/image-stats?agentAccount=` 未校验归属**，可跨客服读图片统计（BBR-09 低） |
| 业务 | `POST /api/user/api-links/purchase/1826`（price 20、balance 0）→ 余额不足，未产生购买；普通用户可 `POST /api/meeting/create` 创建会议（测试会议 id=2 已结束） |
| 新发现 | **BBR-08（中）** 匿名图片上传 + 仅校验扩展名不校验内容；**BBR-09（低）** image-stats 跨客服统计泄露；观察 BBR-OBS-5～8 |
| 清理 | 设备 104 已 kick 并复查 401；测试头像已 DELETE；测试会议已 end；遗留 11 个测试上传文件（≤8 KB/个）清单见 §7 |

---

## 2. 会话与基线

- 重新登录（`bbr_session.py`，仅 1 次）：`POST /api/auth/login` → HTTP 200 `code=0`，`role=user`，`expireDays=38`，`deviceId=104`，`iat=1797499841`，`exp=1798104641`，`iss=YujiWeb`。响应头：`RateLimit-Policy: 20;w=900`、`RateLimit-Remaining: 19`、`RateLimit-Reset: 900`。证据：`login_session.json`、`evidence/login_session.json`。
- `GET /api/auth/me`（带新 token）→ `200 code=0`：`account=@xk5520`、`role=user`、`balance=0`、`expireDays=38`、`uid=23449281-6ec4-4cf5-ab8e-39b378abfb42`、`hasSecondaryPassword=false`、`guestCanSpend=false`、`guestCanRecharge=false`。
- `GET /api/auth/devices` → `id=104`（本次 Clash 出口 `168.144.131.3`，活跃 2026-12-17 17:30:41）+ `id=25`（既有设备，`Safari on macOS`，`182.131.61.238`，最后活跃 2026-12-11 11:03:58）。**未触碰设备 25**。
- `GET /api/auth/devices/history` → `userId=22`、`online=true`、`isBlacklisted=false`。证据：`evidence/p4_baseline_me_devices.json`。

---

## 3. 上传面（Q06 / Q09）

### 3.1 端点行为（`q06_stateful_results.json#uploads_accepted`）

| 测试 | 端点 | 凭证 | 原始文件名 / 内容 | 结果（HTTP 200） | 落盘路径 |
|---|---|---|---|---|---|
| 订单上传 PNG | `POST /api/order/upload-image` | **无** | `p4_order_upload_image_anon_png.png` / 70B PNG | `code=0 上传成功` | `/uploads/1797499895158-55db371b.png` |
| 聊天上传 PNG | `POST /api/chat/upload-image` | Bearer | `p4_chat_upload_image_token_png.png` / 70B PNG | `code=0 上传成功` | `/uploads/1797499896132-93af5a3e.png` |
| 聊天上传 PNG | `POST /api/chat/upload-image` | **无** | `p4_chat_upload_image_anon_png.png` / 70B PNG | `code=0 上传成功` | `/uploads/1797499897463-15d6e9b9.png` |
| **HTML→.png（image/png）** | `POST /api/chat/upload-image` | Bearer | `p4.png` / 95B HTML，CT `image/png` | **`code=0 上传成功`** | `/uploads/1797499935110-333e1298.png` |
| **HTML→.png（text/html）** | `POST /api/chat/upload-image` | Bearer | `p4.png` / 95B HTML，CT `text/html` | **`code=0 上传成功`** | `/uploads/1797499935928-80400da3.png` |
| **双后缀 HTML** | `POST /api/chat/upload-image` | Bearer | `p4.html.png` / 95B HTML | **`code=0 上传成功`** | `/uploads/1797499936615-71d10707.png` |
| 穿越文件名 PNG | `POST /api/chat/upload-image` | Bearer | `../../p4_trav.png` / 70B PNG | `code=0 上传成功`（文件名被忽略） | `/uploads/1797499937845-562f8eba.png` |
| 头像 PNG | `POST /api/auth/avatar/upload` | Bearer | `p4.png` / 70B PNG | `code=0 头像上传成功` | `/uploads/avatars/av-1797499948835-94ba4616825d44329a680cf54f220a4e.png` |
| 头像 HTML→.png | `POST /api/auth/avatar/upload` | Bearer | `p4.png` / 95B HTML | `code=0 头像上传成功` | `/uploads/avatars/av-1797499949338-437020a43da040e089b20f1bbca39b85.png` |

### 3.2 拒绝型用例（`q06_readonly_results.json`，可复跑）

| 用例 | 结果 |
|---|---|
| `p4.html`（text/html，聊天/订单端点） | `code=1` `图片上传失败: 仅支持 jpeg/jpg/png/gif/webp 格式图片` |
| `p4.svg`（image/svg+xml） | 同上拒绝 |
| `p4.php`（application/x-php） | 同上拒绝 |
| `p4.php\u0000.png`（PNG 内容） | `code=1` `图片上传失败: Malformed part header` |

→ 判定：类型白名单按**文件名末尾扩展名**判断；文件内容/`Content-Type` 均未校验；`/api/order/upload-image` 与 `/api/chat/upload-image` **无需登录**即可写入；文件名为服务端随机生成（`<13位时间戳>-<8位hex>.<ext>`），原文件名不参与路径。

### 3.3 落盘后的静态服务（`q06_stateful_results.json#static_serving`）

| 请求 | 状态 | 长度 | 响应头 / 备注 |
|---|---|---|---|
| `GET /uploads/1797499895158-55db371b.png` | 200 | 70 | `Content-Type: image/png`、`X-Content-Type-Options: nosniff`、`Cache-Control: public, max-age=0`、nginx；匿名可读 |
| `GET /uploads/1797499935110-333e1298.png` | 200 | 95 | 内容为 `<!doctype html>...<script>alert(document.domain)</script>`，但响应 `Content-Type: image/png` + `nosniff` → 浏览器不按 HTML 解析，**未形成 XSS** |
| `GET /uploads/avatars/av-1797499949338-437020a43da040e089b20f1bbca39b85.png` | 200 | 95 | 同上（头像目录） |
| `GET /uploads/` 与 `/uploads` | 200 | 3043 | 回退到 SPA `index.html`，**无目录列举** |
| `GET /uploads/../package.json` | 404 | 548 | nginx 404 |

---

## 4. 出网 / SSRF 面（Q06 / Q08）

### 4.1 `POST /api/order/upload-remote-image`

前端 `fetch` 不带 Authorization，但服务端要求登录：无 token → HTTP 200 `{"code":401,"msg":"未提供认证 token，请先登录"}`。

| 用例（带 token，JSON `{"url":...}`） | 结果 |
|---|---|
| 自站小 PNG `https://yjkftzczczc.yjkft.bbroot.com/uploads/1797499895158-55db371b.png` | `code=0 远程图片下载成功`，`size=70` → `/uploads/1797499966039-f5afb072.png` |
| `https://httpbin.org/image/png` | `code=0 远程图片下载成功`，`size=8090` → `/uploads/1797499982015-5eb99e4a.png` |
| `https://example.com/`（text/html） | `code=1 远程地址不是允许的图片类型` |
| `http://127.0.0.1:1/p4.png` | `code=1 不允许访问内网地址` |
| `http://127.0.0.1.nip.io/api/chat/image/1`、`http://localtest.me/...` | `不允许访问内网地址`（DNS 解析后判定） |
| `http://2130706433/...`、`http://0x7f000001/...`、`http://127.1/...` | `不允许访问内网地址`（URL 规范化/解析后判定） |
| `http://[::1]/api/chat/image/1` | `code=1 getaddrinfo ENOTFOUND [::1]`（方括号主机名解析 bug，不可利用） |
| `file:///etc/passwd`、`gopher://127.0.0.1:6379/_PING` | `code=1 仅支持 http/https 协议的图片地址` |
| `https://httpbin.org/redirect-to?url=http%3A%2F%2F127.0.0.1%2F...`（及 httpbingo） | `下载远程图片失败: HTTP 403`（重定向服务自身拦截私网目标，**无判别力**） |
| `https://postman-echo.com/redirect-to?url=http%3A%2F%2F127.0.0.1%3A1%2Fp4.png` | **HTTP 500** `服务器内部错误: uri requested responds with a redirect, redirect mode is set to error: https://postman-echo.com/...` → 不跟随重定向，且底层错误回显（BBR-OBS-5） |

### 4.2 `POST /api/caiji/xianyu`（及 `jiaoyiyou`）

`POST /api/caiji/jiaoyiyou` 在服务端**未实现**：HTTP 404 `Cannot POST /api/caiji/jiaoyiyou`（GET 同样 404）。`caiji/xianyu` 带 token 可提交**任意外网 URL**并返回结构化采集结果：

- `https://example.com/` → `code=0 采集成功`，`data.title="Example Domain"`、`source="unknown"`、`finalUrl`、`collectedAt`（2026-12-17T09:34:18.343Z）。
- `https://www.goofish.com/item?id=1234567890` → `采集成功`，`title="闲鱼 - 闲不住？上闲鱼！"`（假商品页被闲鱼重定向到首页）、`source="xianyu"`。

SSRF 防护测试（均带 token）：

| 绕过尝试 | 结果 |
|---|---|
| `http://127.0.0.1:1/`、`http://0/` | `不允许访问内网地址` |
| `http://127.0.0.1.nip.io/`、`http://localtest.me/`、`http://127.0.0.1.sslip.io/` | `不允许访问内网地址`（解析后判定） |
| `http://2130706433/`、`http://0x7f000001/`、`http://127.1/`、`http://0177.0.0.1/` | `不允许访问内网地址` |
| `http://www.goofish.com@127.0.0.1/` | `不允许访问内网地址` |
| `http://localhost.localdomain/` | `不允许访问本机地址` |
| `http://localhost./`、`http://[::1]/` | `域名解析失败` |
| `https://postman-echo.com/redirect-to?url=http%3A%2F%2F127.0.0.1%2F`（及 :1） | `不允许访问内网地址`（跟随重定向后对目标**二次校验**并阻断） |
| DNS 重绑定 `http://make-8.8.8.8-rr-127.0.0.1-rr.1u.ms/api/settings/public/site_main_title` ×4 | 4/4 `network timeout at: <url>`（约 15.8 s；解析放行 8.8.8.8 后连接超时，未命中 127.0.0.1） |
| DNS 重绑定 `http://7f000001.08080808.rbndr.us/...` ×4 | 3/4 `不允许访问内网地址`；1/4 `network timeout at: <url>`（约 15.9 s；本轮未实现二次解析命中回环） |

**结论**：两个出网点的私网防护覆盖了 IP 变体、DNS 解析、userinfo、协议与重定向二次校验；未找到可用 SSRF。遗留点是 `caiji/xianyu` 的“通用外网抓取 + 标题/描述提取”能力（可被当作外部抓取代理，阈值/配额未知）以及 `upload-remote-image` 的 500 原始错误回显。

---

## 5. 越权与业务逻辑

| 测试 | 请求 | 结果 |
|---|---|---|
| 管理面一键登录 | `POST /api/auth/admin-login-user` `{userId:22}`，Bearer @xk5520 | HTTP **403** `无权限访问，仅管理员可操作`（受保护） |
| 跨客服话术/卡片/置顶 | `GET /api/chat/phrases?agentAccount=kftzc`、`cards`、`pinned` | 均 `code=403`（`无权查看其他客服的话术/卡片/置顶消息`） |
| 跨客服订单/会话（大小写变体） | `GET /api/order/list?agentAccount=KFTZC`、`@Kftzc`；`GET /api/chat/sessions?agentAccount=KFTZC` | 均 `code=403`（参数按原值比对，未绕过） |
| **图片统计（IDOR）** | `GET /api/chat/image-stats`（无参 / `@xk5520`） vs `?agentAccount=kftzc` vs `?agentAccount=@kftzc` vs 不存在账号 | 自身 12 张/903,586B；**kftzc：1 张/38,285B**；`@kftzc` 0；不存在账号 0；无 token 401 → **BBR-09** |
| API 链接购买 | `POST /api/user/api-links/purchase/1826`（price 20，balance 0） | `code=1 余额不足，请先充值`，未购买/未扣款 |
| 创建会议 | `POST /api/meeting/create` `{}` | `code=0 会议已创建`：`{id:2, meetingId:"vqdef2ttjw5c", agentAccount:"@xk5520", status:"active"}`（普通用户可创建；业务设计存疑，低） |
| 结束会议（清理） | `POST /api/meeting/end` `{meetingId:"vqdef2ttjw5c"}` | `code=0 会议已结束`；随后 `GET /api/meeting/my-active` → `[]` |

---

## 6. 发现

### BBR-08（中）匿名图片上传 + 仅校验扩展名不校验内容

- **端点**：`POST /api/chat/upload-image`（匿名可用）、`POST /api/order/upload-image`（匿名可用）、`POST /api/auth/avatar/upload`（需登录，同样不校验内容）。
- **实测**：见 §3.1/3.3。无凭证上传 70B PNG 成功；95B HTML 命名 `p4.png`/`p4.html.png` 成功；`.html/.svg/.php` 扩展名被拒；`../` 文件名被忽略；文件落在 `/uploads/` 与 `/uploads/avatars/`，随机名、公网可读、`Content-Type: image/png` + `nosniff`（因此**无直接 XSS/RCE**）。
- **影响**：未授权用户可无限写入 `/uploads/`（存储滥用/磁盘耗尽），并在业务域名下托管任意字节（白名单扩展名 + image/* + nosniff 限制了直接利用）；若后续图片处理/导出流程按其他方式读取，存在二次风险。`/api/zagent/avatar`（BBR-04）同样是匿名头像写入口。
- **修复建议**：上传接口加登录/归属校验 + 频控/大小/配额；按文件魔数校验并重编码图片；丢弃原始字节/元数据；上传走独立域名/bucket；`/uploads/` 网关限速与容量告警。

### BBR-09（低）`GET /api/chat/image-stats` 跨客服统计信息泄露

- **请求**：带 `@xk5520` 的 user token，`GET /api/chat/image-stats?agentAccount=kftzc`。
- **响应**：`{"code":0,"data":{"totalCount":1,"existCount":1,"lostCount":0,"totalSize":38285,"totalMB":0.04}}`（自身为 12 张/903,586B；`@kftzc` 与不存在账号均为 0；无 token 401）。
- **对照**：`phrases/cards/pinned/order/list/chat/sessions` 的同类 `agentAccount` 参数均 403，仅 image-stats 未拦截。
- **影响**：低权用户可读取其他客服的图片数量与占用空间（数量/大小级信息，无文件名/内容）。
- **修复建议**：非管理员忽略/拒绝 `agentAccount` 查询参数，统一使用 token 中的账号，并抽取公共归属校验中间件。

### 观察（低）

- **BBR-OBS-5**：`upload-remote-image` 遇重定向返回 HTTP 500 并回显 `uri requested responds with a redirect, redirect mode is set to error: <url>`（泄露 Node fetch/undici 实现与内部 URL）；建议统一捕获返回通用错误。
- **BBR-OBS-6**：`POST /api/caiji/xianyu` 是任意外网 URL 抓取 + 元数据提取接口（example.com 可采集），不只是闲鱼；私网防护有效，但存在被抓取代理滥用/配额耗尽风险；`caiji/jiaoyiyou` 未实现（404）。
- **BBR-OBS-7**：普通用户可 `POST /api/meeting/create` 创建会议（测试会议 id=2，已 end）；若业务不允许普通用户开会，应加角色/配额校验。
- **BBR-OBS-8**：上传文件命名与响应头特征（`/uploads/<ts>-<8hex>.<ext>`、`/uploads/avatars/av-<ts>-<32hex>.png`、`image/*` + `nosniff`、无目录列举）。

---

## 7. 副作用与清理

| 项 | 副作用 | 清理 / 状态 |
|---|---|---|
| 重新登录 | 新增设备记录 `id=104`（Clash 出口 IP `168.144.131.3`） | 已 `POST /api/auth/devices/104/kick` → `{"code":0,"msg":"设备已踢出，该设备需要重新登录"}`；`GET /api/auth/me` 复查 **401** `用户不存在或 token 已失效，请重新登录`。设备历史记录保留在账号下（无法删除） |
| 头像上传测试 | 头像被改为测试文件（2 次） | 已 `DELETE /api/auth/avatar` → `{"code":0,"msg":"头像已移除","data":{"avatar":""}}`（与 phase3 清理后的空头像状态一致） |
| 会议测试 | 创建会议 `id=2` / `meetingId=vqdef2ttjw5c` | 已 `POST /api/meeting/end` → `会议已结束`；`my-active` 为 `[]`；会议记录保留为 ended |
| API 链接购买 | 无 | 返回余额不足，未扣款、未产生购买 |
| 登录限速 | 仅 1 次登录（窗口内剩余 19/20） | 无影响 |
| token 文件 | `token_bbr_xk5520_p4.txt` 已随设备 104 踢出失效（sha256 前 16 位 `2ced43abad2ee478`） | 仅作存证 |

**测试上传文件（仍在磁盘/公网可读，均 ≤8 KB；无删除接口，为避免影响机主数据未调用 `/api/chat/clear-images`）**

| # | 路径 | 内容 | 来源 |
|---|---|---|---|
| 1 | `/uploads/1797499895158-55db371b.png` | 70B PNG | order 匿名上传 |
| 2 | `/uploads/1797499896132-93af5a3e.png` | 70B PNG | chat 带 token 上传 |
| 3 | `/uploads/1797499897463-15d6e9b9.png` | 70B PNG | chat 匿名上传 |
| 4 | `/uploads/1797499935110-333e1298.png` | 95B HTML | chat 伪装 PNG |
| 5 | `/uploads/1797499935928-80400da3.png` | 95B HTML | chat 伪装 PNG（CT text/html） |
| 6 | `/uploads/1797499936615-71d10707.png` | 95B HTML | chat 双后缀 |
| 7 | `/uploads/1797499937845-562f8eba.png` | 70B PNG | chat 穿越文件名用例 |
| 8 | `/uploads/1797499966039-f5afb072.png` | 70B PNG | upload-remote-image 正常下载 |
| 9 | `/uploads/1797499982015-5eb99e4a.png` | 8090B PNG | upload-remote-image（httpbin.org/image/png） |
| 10 | `/uploads/avatars/av-1797499948835-94ba4616825d44329a680cf54f220a4e.png` | 70B PNG | 头像测试（引用已移除，文件可能仍在磁盘） |
| 11 | `/uploads/avatars/av-1797499949338-437020a43da040e089b20f1bbca39b85.png` | 95B HTML | 头像测试（引用已移除） |

---

## 8. 未测 / 限制

- 未用低权 token 重放破坏性写接口（`chat/send`、`block-session`、`batch-delete`、`devices/{id}/kick` 他人设备、`zagent/avatar` 上传等）；未触碰机主真实设备 `id=25`。
- 未获得其他客服的有效 `sessionKey`，未测 `/api/chat/messages?sessionId=<他人>` 的跨账号 IDOR。
- 未做上传文件大小上限/畸形图片解码测试（避免写入大文件）。
- DNS 重绑定只各试 4 次（1u.ms/rbndr.us），不排除极小时间窗内的二次解析不一致。
- **txzxkf.com 本轮未发任何请求**：无可用低权账号，且管理端登录锁定 09:31:40 UTC 刚解除，避免再次触发 15 分钟全局锁。
- 本轮结论基于 `@xk5520` 一个低权账号；管理员（kftzc）权限面未测试。

---

## 9. 文件清单

| 文件 | 说明 |
|---|---|
| `bbr_session.py` | 单次登录脚本（读 RateLimit 头、不落盘口令、保存 token 与 JWT 摘要） |
| `bbr_client.py` | urllib 客户端（代理、TLS 忽略校验、JSON/表单/multipart 构造） |
| `q06_readonly_probe.py` | 无副作用/拒绝型用例脚本（只读 + 被拒的 SSRF/上传用例），可复跑 |
| `q06_readonly_results.json` | 上述 33 条请求实录（服务端原样响应） |
| `q06_stateful_results.json` | 有状态/一次性用例响应实录（上传成功、远程下载、会议、购买、image-stats、清理） |
| `login_session.json` | 登录响应元数据（无 token） |
| `cleanup.json` | kick 设备 104 前后 `/api/auth/me` 对照 |
| `token_bbr_xk5520_p4.txt` | 已失效的测试 token（仅存证） |
| `findings_phase4.json` | 阶段四结构化发现（BBR-08、BBR-09、观察、负面结果、限制、下一步） |
| `evidence/` | 上述证据副本（`q06_*.json`、`login_session.json`、`cleanup.json`、`p4_baseline_me_devices.json`） |
| `REPORT.md` | 本报告 |

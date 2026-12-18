# tx 线既有结论反证审计（AUDIT_RECONCLUSIONS_20261219）

日期：2026-12-19 03:18-03:35 CST ｜ 出口 VPS 104.248.156.75 ｜ 目标请求：本轮 9 次只读（lock-state GET、TRACE、CORS、匿名编码 tickets、TX-01 复测）+ VPS 本地 PB 0.27.0 lab（目标零请求）
方法：逐条回查证据 → 能远程/本地重测的直接重测 → 标出「成立 / 需修正 / 新增漏点 / 无法闭合」。

## A. 复核后成立（重测或证据充分）

| 结论 | 复核方式 | 判定 |
|---|---|---|
| nginx 版本 1.20.1 | 80 端口 `Server: nginx/1.20.1`（301→https）；443 隐藏版本 | 成立 |
| PB 服务端 ∈ `[0.27.0, 0.36.0)` | 行为定界：`geoDistance` 可用（≥0.27.0）、`strftime` 被拒（<0.36.0），本地 0.35/0.40 先验区分度 | 成立（区间内具体 patch 不可知） |
| 百分号编码绕过 nginx 过滤直达 PB superuser API | 本轮基线复测 `/api/%73ettings` 401 92B、`/api/%63ollections/_superusers/auth-methods` 200 240B | 成立 |
| PB `users`：公开注册、仅 email+password、oauth2/MFA/OTP 全关、匿名列表空、已认证仅见自己 | PH33B-07/08 实测 + 本轮 auth-methods 复测 | 成立 |
| PB superuser 换不到文件写/命令执行（PH33B-05） | **本轮补测 0.27.0（区间下界）**：备份名穿越 400、备份下载 403、restore zip 仅 db 文件、上传文件名 basename 化（/tmp 无文件）、view 多语句 400 → 与 0.35.0 一致 | 成立（原为 0.35 单点推断，现 0.27+0.35 两端实测） |
| TX-01 访客过滤注入仍有效 | 本轮 `filter=user_id='wvnj5nfobf3u6j2' \|\| id!=''` + `fields=id` → 200，totalItems=7 | 成立（仅数据面） |
| nginx 2026 公告：1.20.1 命中 31 条，无默认配置 RCE | 抓取 nginx.org 公告页 + CHANGES 复核：CVE-2026-137663 明确需「discarding request body 时创建 subrequest」（ssi/auth_request/mirror/addition）；141128/118899 仅 TLS1.3 DoS；其余全部需要 rewrite/alias/map/resolver/ssi/grpc/mail/stream 等指令或非默认模块 | 成立 |
| NGINX2Root：123007 需 2^33 帧（T1），123633 需可控上游（T5） | 公开分析 + 既有 gap map 一致 | 成立 |
| 网关归一化/头绕过阴性 | 本轮 `%61dmins`→401、`//admins`/`./admins`→301、其余 404；PB JWT/id 作 gate→401 | 成立 |
| TRACE 关闭、CORS 无凭据风险 | 本轮 TRACE→405；`/api/rcs/me` 带 Origin→403 且 `access-control-allow-origin: *`（无 credentials，gate 在 localStorage，无影响） | 成立 |

## B. 需修正/精确化的既有记录（不是颠覆，但原表述不准确）

1. **PH33B-07「tickets/messages/rcs_* 由网关按解码路径接管 401」——不准确。**
   本轮实测：匿名 `GET /api/%63collections/tickets/records?perPage=1` → **404 53B** `{"data":{},"message":"File not found.","status":404}`；只有**带 `Authorization: <users token>`** 时才返回 401 48B 网关中文消息。
   修正：编码路径的 RCS 集合匿名访问落 404（PB 风格 JSON），带用户 token 才触发网关 401。两种都无数据访问，原结论（无泄露）不变。
2. **PH33B-07「编码路径可读/删 users 自记录（204）」——路径写错。**
   实测：编码单记录路径 `GET/DELETE/PATCH /api/%63collections/users/records/<id>` → **404**；明文 `DELETE /api/collections/users/records/<id>`（users token）→ **204**。自读/自删能力成立，但走的是明文路径；编码路径只对集合级路由（list/auth/settings 等）生效。
3. **phase9「443 在 HTTP/1.1 Connection: close 下也吐 nginx/1.20.1」——与今日不符。**
   本轮 443 HTTP/1.1 + Connection: close → `Server: nginx`（无版本）。版本号目前只在 80 端口可见。记录按今日证据修正。
4. **PH33B-05「0.27–0.36 行为一致（0.35 为最新代表）」原为推断。** 本轮已用 0.27.0 实测补齐下界；结论保持。

## C. 新发现 / 此前漏测的点（已补）

- PB `users` 明文单记录路由与编码单记录路由行为不一致（见 B2）——路由细节，无权限增益。
- 网关 403 响应带 `access-control-allow-origin: *`（无 `allow-credentials`）——记录为低危信息项，无利用面。
- `netinfo?ip=127.0.0.1` 被忽略（返回客户端真实 IP）——无 SSRF（回查 `edge_probe2.py` 记录确认）。
- Wayback 2026-12-09 旧构建 `index-CN2p3oiy.js` 的 26 个 `/api` 路径全部是当前矩阵子集，无下线端点。
- PB 0.27.0 与 0.35.0 备份下载均对 superuser 头返回 403（非仅 0.35 行为）。
- `GET /api/rcs/lock-state` → 404（该路由为 POST，未触碰 login-submit，符合「不碰登录」约束）。

## D. 仍无法远程闭合的残余（不是错误，是边界）

- 隐藏端点无法证明不存在：仅 207 词字典扫描阴性，未做全量 fuzz。
- 主机侧事实（worker SELinux 域、polkit/PackageKit/sudo 版本、nginx 构建与回补、SELinux boolean、sysctl）全部 UNKNOWN。
- nginx 配置指令（subrequest/rewrite/alias/map/resolver 等）不可见，Stage I 条件无法确认；崩坏类 CVE 不在共享线上盲测。
- 登录锁定状态（fails）本轮未复核（lock-state 为 POST，不碰登录）。

## E. 总判定

- 未发现会改变「Stage I = 0、root 链 = 0、公开面无新增入口」的错误结论。
- 发现 3 处表述需修正（B1/B2/B3）与 1 处推断已补实测（B4）；补齐 6 个漏测点（C）。
- 下一步仍只有：主机普通用户只读入口（跑 `phase32b/collect_host_snapshot_noroot.sh`）或新无条件 CVE 情报。

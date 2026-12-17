# Phase 17（bbr）· DNS 重绑定绕过 SSRF 守卫 → 目标本机端口探测与内部 Express :3000 触达

- 日期：2026-12-17（UTC+8 23:35–23:58）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash 代理 `http://127.0.0.1:7897`（出口 IP `168.144.131.3`），全程未用本机 IP 直连目标
- 凭证：`kftzc` 管理员 token（`phase15/admin_token.txt`，来自 BBR-25）
- 产物：`phase17/p17_rebind_scan.py`、`phase17/p17_rebind_ports2.py`、`phase17/p17_rebind_internal_paths.py`、`phase17/evidence/*.json`、`phase17/findings_p17.json`

---

## 1. 新发现

### BBR-27（高 / High）SSRF 守卫可被 DNS 重绑定绕过 → 盲 SSRF 打内网 + 目标本机端口探测

- **受影响入口**（同一套 URL 校验 + fetch 逻辑）：
  - `POST /api/caiji/xianyu`、`POST /api/caiji/jiaoyiyou`（body `{url}`，需登录 token）
  - `POST /api/order/upload-remote-image`（body `{url}`，需登录 token）
- **已有防护（静态绕过全部失败，phase16 已验）**：对字面量/编码 IP、`localhost`、IPv6、userinfo、`nip.io` 等先 DNS 解析后判私网；重定向目标也校验（`httpbingo.org/redirect-to?url=http://127.0.0.1:80/` → `目标返回状态码 403`）。
- **绕过原理**：校验阶段 `dns.lookup()` 一次、`fetch` 阶段再解析一次（TOCTOU）。用 TTL=0 轮换 A 记录的公网域名，让校验命中公网 IP、fetch 命中 `127.0.0.1`。
- **实测工具/域名**：`rbndr.us` 轮换域 `68f89c4b.7f000001.rbndr.us`（`104.248.156.75` ⇄ `127.0.0.1`，本环境自建/使用自有 VPS IP 组合），经 `/api/caiji/xianyu` 反复请求。
- **三类响应可直接判别**：
  | 响应 | 含义 |
  |---|---|
  | `不允许访问内网地址` | 校验阶段解析到 127.0.0.1，被拦 |
  | `network timeout at: http://68f89c4b.../` (~15.5s) | 校验放行（公网 IP），fetch 也落到公网 IP（本环境目标到该 VPS 不可达，超时） |
  | `采集失败，目标返回状态码 404/401/400`、`采集成功`、`Parse Error…`、`ECONNREFUSED 127.0.0.1:<port>` | **校验放行 → fetch 命中 127.0.0.1 端口**，得到内网服务真实响应 |
- **本机端口探测结果**（证据 `p17_rebind_portscan.json`、`p17_rebind_portscan2.json`）：
  | 端口 | 结论 | 依据 |
  |---|---|---|
  | 22 | **开放** SSH | `Parse Error: Expected HTTP/, RTSP/ or ICE/`（收到 SSH banner） |
  | 80 | **开放** nginx | 内部 HTTP 404（Host 未知域名被拒） |
  | 443 | **开放** nginx TLS | 内部 HTTP 400 |
  | 3000 | **开放** Node/Express 应用 | `采集成功 title=官方客服`（SPA index）；`/api/...` 可直达 |
  | 3306 | **开放** 非 HTTP（MySQL 协议特征） | `Parse Error: Expected HTTP…`（二进制握手） |
  | 6379 / 11211 / 2375 / 2376 / 9200 / 5432 / 5432 / 8000 / 5432… | 关闭 | `ECONNREFUSED 127.0.0.1:<port>` |
  | 1 / 25 / 5001 / 5432 / 8000 / 8080 / 9000 / 81 | 关闭 | `ECONNREFUSED` |
  | 3001 / 3002 / 11211 / 9200 / 2375 / 2376 / 8000 | 关闭或未定论（部分仅 blocked/timeout） | 见证据 |
- **内部 Express :3000 探测**（证据 `p17_rebind_internal_paths.json`）：
  - `GET :3000/` → 200，`<title>官方客服</title>`（SPA 首页，说明完全绕过 nginx 的域名/Host 层）
  - `GET :3000/api/settings/public/site_name` → 200 JSON（caiji 解析 title 为空，`code 0`）
  - **`GET :3000/api/license/info` → 401**，而外网 `https://TARGET/api/license/info` 是 **nginx 404** —— 说明 `/api/license/*` 路由在内部 Express 上存在、被 nginx 在外部屏蔽；属于“绕过 nginx 才可见的内部 API 面”。
  - `GET :3000/api/auth/me` → 401；`GET :3000/api/q7k2nonexistent` → 404（路由状态可作盲探测 oracle）。
- **限制**：该 SSRF 只能发 **GET**，且 `fetch` 不携带 `Authorization` 头（实测 `?token=/access_token/auth/jwt/authorization=` 均不认证）；caiji 仅回显解析出的 `title/price/image/description`，不能回读 JSON 响应体。`/api/order/upload-remote-image` 经重绑定可出现 `network timeout`（内部命中未在本轮样本中出现，但守卫相同，风险等价）。
- **影响**：任何登录用户（低权 `@xk5520` 即可，无需管理员）可盲打服务器本机端口，触达被 nginx 屏蔽的内部 API（如 `/api/license/*`）、探测本机服务指纹；若内网存在未授权服务/本机可信接口，可进一步横向。当前不能直接导致命令执行或文件读取。
- **修复**：
  1. 解析与连接使用同一 IP：`dns.lookup` 得到地址后，用 `undici` 的 `Agent`/自定义 `lookup` 固定该地址连接，或直接对 IP 发起请求并设置 `Host`；
  2. 拒绝 TTL 为 0/极短或解析结果变化的域名，二次校验连接对端 IP（`socket.remoteAddress`）；
  3. 对 `caiji`/远程抓取增加出站 egress 白名单/独立代理，禁止访问 `127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`::1` 及本机端口；
  4. 内部 Express（:3000）只监听 `127.0.0.1` 并加独立鉴权，勿把 nginx 屏蔽当唯一防线。

---

## 2. 其余阴性

- **SQLi 探测**（`p17_sqli_probe.json`）：对 `/api/admin/users?search=`、`/api/order/list?agentAccount=`、`/api/chat/sessions?agentAccount=`、`/api/cardkey/list?status=`、`/api/recharge/admin/list?status=`、`/api/chat/messages?sessionId=&viewerType=`、`/api/chat/online-status?agentAccount=`、`/api/domain/resolve?host=`、`/api/landing/check?domain=` 各注入 7 组 payload（含 `'`、`AND 1=1/1=2`、`OR 1=1`、`UNION SELECT`、`randomblob(50000000)` 时间盲测），响应码/数据结构/列表长度/耗时全部与基线一致 → 阴性。
- **OSS 存储配置**：写 `storage_type=oss` + `oss_endpoint=http://127.0.0.1:1`（及 `127.0.0.1:80`、`https://example.com`）+ 假 AK/SK 后，`POST /api/admin/upload` 仍 200 本地落盘、不访问 endpoint → 死配置，阴性。已恢复 `storage_type=local` 并清空 `oss_*`。
- **Nginx 静态 alias 穿越**：`/uploads../`、`/uploads/..%2f`、`%2e%2e`、`....//`、`/assets/..%2f`、`/landing../`、`/paypage/..%2f` 等全部 nginx 400/404，阴性。
- **重定向 SSRF**：`httpbingo/httpbin redirect-to` → 内网地址被二次校验拦成 403，阴性。

---

## 3. 清理 / 副作用

- 新增 4 个上传测试文件（`/uploads/common/`，无删除接口，需运营清理）：
  - `1797521848202-e8a963a12b194d67a781685cb5a30074.txt`
  - `1797521850583-5eee176dd49d44fa8d22be5c9165cf97.txt`
  - `1797521853323-50d323f7cfcd4f5db1371f406d0a4c56.txt`
  - `1797521863913-b214c9b5638d424e82cf20f15eb7d717.txt`
- settings 新增残留 key：`storage_type="local"`、`oss_endpoint=""`、`oss_access_key=""`、`oss_secret_key=""`、`oss_bucket_name=""`、`oss_region=""`（原无这些 key，接口无删除，属无害默认值）。
- 自有 VPS `104.248.156.75`：临时在 `:80` 起 `Q7K2PUB` 探针 HTTP 服务，临时 `ufw allow 80/tcp comment q7k2tmp`；完成后已杀进程、删除 ufw 规则并复核 `port80free` / `norule80`。未在 VPS 留存文件。
- 域名/订单/用户余额/会议等本轮未改动。

---

## 4. root 链影响评估

- BBR-27 把“已持有管理员 token（BBR-25）”进一步升级为“**低权用户即可盲打服务器本机内网**”：确认了 22/80/443/3000/3306 监听，并直达被 nginx 外部屏蔽的 `/api/license/*`（内部 401）。
- 仍未打通到命令执行/文件读：SSRF 只能 GET、无头、无响应体回显；内部 3306 MySQL 无法通过 HTTP 交互；内部 3000 除盲状态码外无已发现的未授权写接口。
- 若继续，最有价值的下一步：① 对内部 3000 做 `/api/license/*` 及常见内部路由的盲状态码枚举（找 200 的无鉴权端点）；② 尝试把 GET SSRF 升级为带数据的 oracle（如通过 caiji 的 title/description 解析点、或其它带 URL 的 GET 侧写点）；③ 3306/SSH 主机层仍缺凭据/本地执行。

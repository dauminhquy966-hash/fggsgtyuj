# Phase 18（bbr）· 内部路由矩阵枚举与隐藏 license 模块确认 / 主机面收尾

- 日期：2026-12-17 23:59 – 2026-12-18 00:30（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`（出口 IP `168.144.131.3`）；VPS 仅用于端口复核（未直连目标 80/443）
- 凭证：`kftzc` 管理员 token（`phase15/admin_token.txt`，来自 BBR-25）
- 前置：BBR-27（DNS 重绑定 SSRF，`phase17/`）
- 产物：`phase18/p18_internal_enum.py`、`phase18/p18_internal_enum2.py`、`phase18/evidence/p18_external_baseline.json`、`phase18/evidence/p18_internal_enum.json`、`phase18/evidence/p18_license_subpaths.json`、`phase18/evidence/p18_consolidated.json`、`phase18/findings_p18.json`

---

## 1. 内部/外部路由状态矩阵（216 条）

**方法**：对 216 条候选路径（171 条前端 bundle 端点去掉 `:param` 占位 + 45 条常见隐藏路由词）做两次 GET：

1. 外部经 nginx：`GET https://yjkftzczczc.yjkft.bbroot.com<path>`（不带 token，记录状态/长度）
2. 内部经 SSRF：`POST /api/caiji/xianyu {url: "http://68f89c4b.7f000001.rbndr.us:3000<path>"}`，丢弃 `不允许访问内网地址` 与 `network timeout`（重绑定未成功的那次），直到出现确定状态码；`采集成功` 记为 200 并取 `<title>`

**结果**（`p18_external_baseline.json` / `p18_internal_enum.json`）：

| 类别 | 数量 | 说明 |
|---|---|---|
| 外部 200 | 40 | 公开业务端点，内部同 200（SPA 回退 `/metrics` `/health` `/status` `/env` `/version` `/debug` 也 200 但为 3043B index，不是 API） |
| 外部 401 | 73 | 需登录端点，内部同 401 |
| 外部 404 | 103 | 其中 **12 条 `/api/license/*` + 1 条 `/api/admin/license` 的 404 为 nginx 原生 404 页（548B）**，其余为 Express `Cannot GET`（150–190B，多为 POST-only 路由的 GET 方法不匹配） |
| **外部 404 → 内部非 404** | **2** | `/api/license/info` → 401；`/api/admin/license` → 401 |
| 内部 500 | 0 | — |

**判据**：nginx 直接返回的 404 固定 **548 字节**（`<html><head><title>404 Not Found</title>...`）；Express 404 为 `<!DOCTYPE html>...<pre>Cannot GET ...` 150–190 字节。因此仅从外部响应长度就能确认「被 nginx 屏蔽的路径前缀」只有 `/api/license`（含 `/api/license/*`）与 `/api/admin/license`（含子路径）。

**结论**：除 license 模块外，**内部 `:3000` 没有隐藏的、可绕开 nginx 直接触达的其它 API**；216 条里 40 条公开 200 与外部一致（含 `/api/chat/messages`、`/api/chat/poll`、`/api/loan-officer/public/by-product` 等已在 phase2–14 记录过的匿名面），未发现新的无鉴权内部端点。

## 2. 隐藏 license 模块（BBR-28，信息/低）

- nginx 对 `/api/license*` 与 `/api/admin/license*` 一律 404（548B 原生页）。
- 内部 Express `:3000` 实际装配了：
  - `GET /api/license/info` → **401**（需鉴权）
  - `/api/admin/license` 及任意子路径（36 个候选词：verify/activate/update/upload/import/install/download/key/generate/machine/bind/status/info/check/refresh/sync/validate/deactivate/reset/backup/apply/file/config/list/auth/login/renew/issue/create/read/save/write/export/node/nodes/heartbeat）→ **全部 401**。说明 `/api/admin/license` 子路由入口处 `router.use(requireAuth)` 先于路由匹配；除 `/api/license/info` 外，`/api/license/<词>` 其余 35 个候选均 404（Express），即该前缀下只有 `info` 一个 GET 路由对外可达（仍需 token）。
- **nginx 侧绕过尝试全部失败**：尾斜杠、`?x=1`、`//`、`/./`、`%2e`、`foo/../`、`license%2finfo`、`license%2f..%2finfo`、`%6cense`、`license%2einfo`、大小写、`;`、`%`、`/.`、`.json`、`%00`、`admin//license`、`ad%6din`、以及 `X-Original-URL / X-Rewrite-URL / X-Forwarded-Uri / X-Accel-Redirect` 请求头重写 → 548B nginx 404/400，或落到 Express 404（`%6c` 不解码，不匹配路由），无 401/200。
- **无法进一步利用**：该模块只在内部可达；SSRF 不带 `Authorization` 头且只回显 `<title>`，`/api/license/info` 返回 401 JSON 无 title；`/api/admin/license/*` 的 36 个词全被 router 级 401 遮盖，无法判定具体子路由。

## 3. 主机面收尾（全部阴性）

| 尝试 | 结果 |
|---|---|
| **云元数据** `169.254.169.254`（rebind `a9fea9fe.08080808.rbndr.us` 169.254.169.254⇄8.8.8.8，GET `/`、`/latest/meta-data/`、`/latest/dynamic/instance-identity/document` 各 10 次） | 仅 `不允许访问内网地址`（解析到 169 被拦）或 15.5s `network timeout`（解析到 8.8.8.8 直连超时）或 fetch 落 169.254.169.254 无响应超时 → **无任何 HTTP 状态码，目标无云元数据服务可达** |
| **内部 nginx :80**（`http://68f89c4b...:80<path>`，Host=rebind 域名） | `/`、`/api/auth/me`、`/api/settings/public/site_name`、`/api/license/info`、`/api/admin/license`、`/api/q7k2none` **全部 404**（nginx 默认 server 拒绝未知 Host）→ SSRF 无法伪造 Host 头，无法经 80 端口命中主站 vhost |
| **自定义域名 vhost** | `ytt30.bxzrfd.icu` DNS 无法解析（Clash 502）；`qcnwrjd9.xxxhhh.ddns.me` → `23.140.244.242`，任何路径 403（非本站 vhost）→ 无旁路 |
| **`custom_admin_path` 设置** | 可写（`q7k2x`）：`/q7k2x`、`/q7k2x/`、`/q7k2x/assets/` 都只回通用 3043B SPA index（与 `/uploads/` 等任意未知路径相同），未注册新路由；`/` 返回 2999B 版 index（注入 `window.__customAdminPath`）。已恢复 `""` |
| **路径参数穿越** 8 个带 `/:id` 路由 × 7 种编码 | `/api/meeting-app/download/`、`/api/order/image/`、`/api/chat/image/`、`/api/order/`、`/api/recharge/status/`、`/api/files/`、`/api/auth/devices/` 全 404/业务错误；仅 `/api/meeting-app/status/<payload>` 200 回显 URL 解码后的 `meetingId` 字符串（如 `../../../etc/passwd`），**无文件读取** |
| **`/api/admin/test-oss`** | 内外部均 404（路由未注册） |
| **外部端口暴露复核** | VPS `104.248.156.75` → 目标 22/80/443/3000/3306 全连接失败（源 IP 被目标防火墙过滤）；Clash `CONNECT` 隧道：22 返回 `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7`，3306 无 MySQL 握手（超时）→ **3306/3000 未对外暴露** |

## 4. 清理与残留

- 本轮仅只读（GET/SSRF 探测）+ 1 次 `POST /api/settings {custom_admin_path}`，已恢复 `""`；未新增上传。
- 复核 settings：`custom_admin_path=""`、`storage_type="local"`、`oss_*=""`、`huobi_*=""`、`telegram_*=""`；admin token 仍有效（`/api/auth/me` 200 role=admin）。
- 残留（phase15–17 遗留，无删除接口）：`/uploads/common/` 约 25 个测试文件（含 2 个活动 `.xhtml`/`.shtml`），recharge 订单 2/3 failed、4 success，meeting-app 配置记录，kftzc updatedAt。

## 5. 结论（对 root 链的意义）

- 管理员 token + 盲 SSRF（BBR-27）组合在本轮已榨干：**内部只有 license 模块是隐藏面，且 401 挡死；无云元数据；无内部无鉴权接口；无 vhost/Host 旁路；无路径穿越**。
- 目前仍未取得 shell / root。剩余理论方向只剩：① 找到能带 `Authorization` 头（或 POST body）的 SSRF 入口——当前 bundle 里 URL 类入口只有 caiji×2 与 upload-remote-image，均只发 GET；② 等 `meeting-app` 打包环境就绪后的命令拼接；③ 主机层 OpenSSH 8.4p1/Debian 11 CVE（SSHole 已因 glibc 不符失败）。

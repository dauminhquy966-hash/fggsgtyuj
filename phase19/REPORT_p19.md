# 阶段十九（bbr 专线）：POST 隐藏路由枚举 + 隐藏 `/api/upload` 接口

- 日期：2026-12-18 00:55–01:10
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（经 `http://127.0.0.1:7897`，出口 `168.144.131.3`）
- 凭据：`kftzc` 管理员 token（`phase15/admin_token.txt`）；`@xk5520` 低权 token（`phase19/token_xk5520_p19.txt`）
- 结论：**未新增 root 链**；新发现 1 个未在前端出现的通用上传接口 `/api/upload`（白名单严格）；POST 方式枚举 1144 条候选路径无隐藏管理员/会议打包路由。

## 1. POST 路由枚举（区分 POST-only 路由）

背景：phase18 的 GET 矩阵无法发现「只注册 POST」的路由（GET 恒 404）。本轮对 `/api/admin/`、`/api/meeting-app/`、`/api/`、`/api/auth/` 四个前缀 × 286 个候选词各发一次 `POST {}`：

- 判别依据：未匹配路由返回 Express 文本 404（`Cannot POST …`，150–190B）；命中路由返回 `200` JSON 业务错误（参数校验）。
- `OPTIONS` 探测无效：全路径统一返回 `204` 空响应（CORS 中间件先处理），无法用作路由存在性判据。

| 扫描 | 前缀 | 请求数 | 404 | 200 | 命中 |
|---|---|---:|---:|---:|---|
| 1 | `/api/admin/`、`/api/meeting-app/` | 572 | 567 | 5 | `/api/admin/upload`、`/api/admin/domains`、`/api/admin/users`、`/api/meeting-app/generate`、`/api/meeting-app/config`（均为已知） |
| 2 | `/api/`、`/api/auth/` | 572 | 570 | 2 | **`/api/upload`（新）**、`/api/settings`（已知） |

- 候选词覆盖 backup/restore/exec/shell/cmd/logs/debug/env/config/plugin/update/install/export/import/queue/cron/system/sql/db/oss/s3/webhook 等 286 个（见脚本 `p19_post_route_scan.py` 内 `WORDS`）。
- 证据：`phase19/evidence/p19_post_route_scan.json`、`p19_post_route_scan2.json`。

## 2. BBR-29（低 / 信息）：隐藏通用上传接口 `POST /api/upload`

- 前端 bundle 中**不存在**该路径（bundle 内上传接口只有 `/api/admin/upload`、`/api/auth/avatar/upload`、`/api/chat/upload-image`、`/api/order/upload-image`、`/api/order/upload-remote-image`）；由 POST 枚举发现。
- 行为：multipart `file` 字段；匿名 `401 未提供认证 token，请先登录`；**任意已登录账号可用**（`@xk5520` 低权上传 txt → `code 0 上传成功`）。
- 落盘：`/uploads/common/<时间戳>-<32hex>.<ext>`，响应 `{filename, originalname, path, url, size, mimetype}`（与 `/api/admin/upload` 同结构，但校验更严——白名单）。
- 白名单实测：
  - 允许：`.png .jpg .jpeg .gif .webp .json .pdf .txt .md .csv .ico .bmp .mp4 .zip` 及**无扩展名**
  - 拒绝（`不支持的文件类型: .xxx`）：`.svg .svgz .html .htm .xhtml .shtml .js .mjs .xml .ejs .pug .php .sh .avif "txt "`（尾随空格也拒）；大小写归一（`.XHTML/.HTML` 同样拒）
  - 无扩展名文件：`Content-Type: application/octet-stream` + `X-Content-Type-Options: nosniff`，不能当 HTML 执行
  - 文件名由服务端随机生成，忽略 `originalname` 中的路径
- 判定：**白名单严格、无活动文档类型、无路径穿越**；比 `/api/admin/upload`（BBR-26，放行 `.xhtml/.shtml`）更安全。仅记录为隐藏接口/攻击面暴露，不构成 root 或 XSS 升级。建议：限制到管理员或删除该遗留路由、按业务仅保留必要类型。

## 3. `/api/meeting-app/generate` 空 body 副作用（信息）

`POST /api/meeting-app/generate {}`（无 meetingId）→ `code 1 打包环境未就绪，配置已保存`，并**自动新建**一条 meeting-app 配置记录：`meetingId=zzbuwi95jrvf`、`agentAccount=kftzc`、`status=failed`、`apkExists=false`。属残留副作用（见 §5）。

## 4. 阴性

- 两次 POST 枚举（1144 条）无其他隐藏路由：无 `/api/admin/exec|shell|backup|system/...`、无 `/api/meeting-app/build|pack|...` 等。
- `/api/upload` 不接受 JSON body / `dir` 等覆盖参数（`未接收到文件`），只认 multipart `file`。
- 重新登录 `@xk5520` 成功（RateLimit-Policy 20/900s，Remaining 19），确认低权上传可用的同时确认限速头正常。

## 5. 残留与清理清单

- phase19 新增 17 个 `/uploads/common` 测试文件（全部为允许类型，无活动文档）：
  `1797527038994-76779b16aae647f19d0df01c93b9d163.txt`、`1797527053141-a8e0b3d848854628a738e2e9c97d678d.png`、`1797527054106-d9481004ffa14b8eab0cafe4318b2de9.jpg`、`1797527055002-6309fc6ac4c2409fad0242fa4269adb2.jpeg`、`1797527056224-06e084d442ff446191efa7b89384b800.gif`、`1797527057327-d92f054c37c2443992d9fbc21a49ece1.webp`、`1797527066511-4b666efa1cb3490db6ad0e93821c4e07.json`、`1797527077262-22c4661f56ea473186adb598d3096918.pdf`、`1797527078115-0053ebdca6ce4e67a97c8b7a29b20f09.txt`、`1797527083312-e34a98eaedb046b988b3f88653271fb6.md`、`1797527084545-71fb88c3b63c4178ac5d7ac4bd0b5bc5.csv`、`1797527085681-13e5d092d7024fe9af3fde8c626265fb.ico`、`1797527086522-352230a63be94fc6886f5192a3593fb0.bmp`、`1797527088316-c531b2a7c48f4179bd0a4237b0e4f209.mp4`、`1797527089218-d6080b585ca942df80ef671ebcc75fee.zip`、`1797527091119-dba1c47bc8c442eeb881a9f83172bba7`、`1797527122727-ada862c89b514f7b86548de1f4374ffd.txt`
- 新增 meeting-app 配置记录 `meetingId=zzbuwi95jrvf`（无删除接口，残留）。
- 新增一次 `@xk5520` 登录（正常用户行为）；`phase19/token_xk5520_p19.txt` 仅本地保存。
- 未改动 settings。

## 6. 结论与剩余方向

- 应用层写接口在管理员 token 下已基本穷尽：隐藏 POST 路由、上传、SSRF（仅 GET/无头/无 body 回显）、配置写入、打包命令拼接（环境未就绪）、SQLi、穿越均无 RCE/提权。
- 当前 root 路径判断不变：**未取得 shell/root**；最后一步卡在主机层（OpenSSH 8.4p1 / Debian 11 CVE 不匹配 glibc、SSRF 不能发 POST/带头、内部仅 3000/3306/22/80/443）。
- 后续若继续，可尝试的方向只剩：为 `meeting-app` 打包环境「造条件」（未知依赖）、找能带 `Authorization` 头或 POST body 的 SSRF 入口（bundle 内已无其它 URL 拉取入口）、或等待目标组件升级出现新 CVE。

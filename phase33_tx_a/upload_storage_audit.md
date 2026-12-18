# PHASE33-TX-A — upload_storage_audit.md（上传与存储面审计）

目标：`txzxkf.com` / `38.55.99.8` ｜ 生成：2026-12-18T15:10:00Z ｜ 本轮目标请求：0，本轮上传：0（无任何线上写操作；历史上传均为阶段六的 7 个无害测试文件，见 `phase6_tx/REPORT.md §4`）

## 1. 上传链路（客户端代码）

| 入口 | 客户端校验（仅客户端） | 请求 | 返回 / 访问 URL | 调用点 |
|---|---|---|---|---|
| 图片 `upload()` | `image/(jpeg|jpg|png|webp)` 且 ≤10MB | `POST /api/collections/rcs_uploads/records`，`FormData: file` | `{url:"/api/files/rcs_uploads/<id>/<file>", key, size, ext}` | `index-CPFBfXs3.js` `upload()` |
| 文件 `uploadFile()` | 扩展名 `pdf|docx?|xlsx?|pptx?|txt|csv|zip|rar|7z|jpe?g|png|webp|gif|heic|heif` 且 ≤20MB | 同上 | 同上 | `index-CPFBfXs3.js` `uploadFile()` |
| 视频 `uploadVideo()` | 扩展名 `mp4|m4v|mov|webm` 且 ≤200MB，XHR 上传进度 | 同上（XHR，带 `x-rcs-visitor`/`x-rcs-gate`/`x-rcs-client`） | 同上 | `index-CPFBfXs3.js` `uploadVideo()` |
| 离线补发 | `data:` URL → `FormData file`，文件名 `photo.jpg` 兜底 | 同上 | 同上 | `index-CPFBfXs3.js` `Kr()`（offline outbox） |

所有上传请求头：`x-rcs-visitor`（访客 id）、`x-rcs-client: web`、`x-rcs-epoch`（+ 管理端存在时 `x-rcs-gate`）。**前端白名单/大小限制不是服务端校验证据。**

## 2. 服务端实测行为（来自阶段六/八已有证据，本轮未重测）

| 用例 | 实测 | 证据 |
|---|---|---|
| 无访客令牌 POST `rcs_uploads/records`（PNG） | `409 STALE_DATA_EPOCH`，未落盘 | `phase6_tx/REPORT.md §4` |
| 访客令牌上传 PNG（1×1, 70B） | `200`，id `9orxnuquh9klv5q`，`p6_104928_zub7htu71f.png` | 同上 |
| 访客令牌上传 `.html`（95B 探针） | `200`，id `dsg1gbk5n0m5am5` | 同上 |
| HTML 内容命名 `.html.png` | `200`，id `afd4c7neaj2yzy1` | 同上 |
| 访客令牌上传 `.svg`（含 script） | `200`，id `s58168v5p4zzhu8` | 同上 |
| 文件名穿越（`../../`、绝对路径、`..\..\`） | 服务端改写为 basename + 随机前缀，落在 uploads 内，无穿越 | `evidence/tx_uploads_traversal.json` |
| 匿名 `GET /api/files/rcs_uploads/<id>/<file>` | 全部 `200`，无需凭据 | `phase6_tx/REPORT.md §4` |
| 访客/匿名 `GET /api/collections/rcs_uploads/records/<id>` | `401` | 同上 |
| 访客 `DELETE /api/collections/rcs_uploads/records/<id>` | `401`（不能自清） | 同上 |
| 响应头 | PNG `image/png` inline；HTML `text/html` + `Content-Disposition: attachment`；SVG `image/svg+xml` + attachment；全部带 `X-Content-Type-Options: nosniff` 与 CSP | 同上 |
| `/api/files/rcs_uploads/<id>/..%2f..%2f..%2f..%2fetc%2fpasswd` | `200`，但内容 md5 与站点 `/` 的 SPA index 完全相同（nginx 回退），**非文件读取** | `phase8_tx/REPORT.md §4.1` |
| `%2e%2e%2f` / `....//` 变体 | `403` nginx；`..%5c` / 双编码 / 单步 `..%2f` → `404` PB；`%00` → `400` nginx | 同上 |
| `/index.php`、`/api/index.php`、`<file>.png/.php` | 全 `404`；无 PHP-FPM/解析器 | `phase8_tx/REPORT.md §4.2` |

## 3. 服务端校验评估

| 维度 | 结论 | 依据 |
|---|---|---|
| 扩展名/MIME 白名单 | **未观察到服务端白名单**：`.html`、`.svg`、`.html.png` 均 `200` 接受 → 前端白名单只是 UX | 阶段六实测 |
| 服务端黑名单（如 `.php`） | **UNKNOWN**（未上传 `.php`，红线禁止上传可执行文件；且目标无 PHP 解析器，黑名单无安全意义） | — |
| 内容嗅探 | 存储/返回时按内容识别：HTML 命名 `.png` 仍按 `text/html` 处理，且强制 `attachment` | 阶段六 |
| 大小上限（服务端） | **UNKNOWN**（客户端 10/20/200MB；未对线上传大文件；阶段十 `raw_upload_target_64m.json` 为 h2 记账实验，非上传测试） | — |
| 文件名处理 | 服务端改写为随机前缀 + basename；穿越被净化 | 阶段六 `tx_uploads_traversal.json` |
| 存储目录 | **UNKNOWN**（无主机快照；推断为 PocketBase `pb_data/storage/rcs_uploads/<recordId>/<file>`，需主机 `find`/`ls` 确认） | — |
| 文件访问规则 | 匿名可读（`/api/files/...` 200）；记录列表/删除 401 | 阶段六 |
| 是否被服务器解释执行 | **否**（无 PHP、上传文件不落在 nginx 静态根下可执行位置；Go 通过 PB 文件处理器返回） | 阶段八；阶段六响应头 |
| 是否存在"上传→处理"型后台任务（缩略图/转码/解压/OCR） | **未观察到任何证据**（无任务接口、无生成物、无延迟状态变化）；需 Go 源码/主机进程确认 | — |

## 4. 与 XSS/RCE 的关系

- 访客可匿名上传任意类型文件并公开托管（TX-05，中），但非图片强制 `attachment` + `nosniff` + CSP（`default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`），**不构成内联存储型 XSS**；`<img src>` 渲染 SVG 亦不执行脚本。
- 后端为 Go + PocketBase，无 PHP/模板执行面；**未发现上传→执行的路径**。
- 风险为：可信域名托管钓鱼/恶意文件（HTML/SVG/压缩包）、存储滥用、社工投递；以及 TX-05 的匿名托管可被用于绕过外部链接扫描。

## 5. 本轮未做的事（红线）

- 未向线上上传任何文件（包括"无害测试文件"）；未创建记录；未删除记录。
- 未上传 webshell/脚本/可执行文件；未做本地同构上传验证（本地无目标同构 PB 实例；如需要，应在隔离副本以无害文件验证，且不得回放线上）。

## 6. 待补证据

1. Go 源码中 `rcs_uploads` 写入/校验逻辑（是否仅依赖 PB 默认文件处理、是否有大小/类型钩子、存储路径）。
2. `nginx -T`（确认 `/api/` 全部 `proxy_pass` 到 Go，uploads 不经 nginx 静态服务）。
3. 主机 `ls -la <pb_data>/storage/` 与挂载（确认存储目录不在可执行路径、无 noexec 例外）。
4. 若存在后台任务/队列：进程清单、cron、systemd timers。

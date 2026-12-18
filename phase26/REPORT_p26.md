# 阶段二十六（bbr 专线）：新 SSRF 入口排查 — OSS 配置 / Telegram 代理 / 重定向逐跳 / 协议白名单（全阴性）

- 日期：2026-12-18 15:17–15:30（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`；观测端 webhook.site 临时令牌 `e787bd54-…`（已删除，204）
- 凭据：`kftzc` 管理员 token；低权 `@xk5520` token
- 前置：`phase25/REPORT_p25.md`（黑盒面全阴性）
- 本轮请求：约 70 次（settings 读 3 + 写 25 + 上传 6 + webhook 轮询 7 + 重定向/协议 15 + 只读 6）

---

## 0. 结论

**本轮仍未找到新的可利用入口。** 把剩余 4 个「服务端可能出网」的假设逐条实测排除：

1. **OSS 存储配置（`storage_type=oss` + `oss_endpoint`/`oss_access_key`/`oss_secret_key`/`oss_bucket_name`）不是 SSRF 入口**：按管理员界面同样的键写入 `storage_type=oss`、`oss_endpoint=https://webhook.site/<token>` 后，逐一触发 6 个上传路由（`/api/files/upload`、`/api/upload`、`/api/admin/upload`、`/api/chat/upload-image`、`/api/order/upload-image`、`/api/auth/avatar/upload`），全部仍落本地 `/uploads/...`，webhook.site 0 次请求。该配置项在当前运行版本中未接到上传链路（`/api/admin/test-oss` 404）。
2. **Telegram 代理配置不是 SSRF 入口**：写入假 token + `telegram_proxy_host=webhook.site` + `telegram_proxy_port=80` 后轮询 16 秒，webhook.site 0 次请求；该功能在当前版本未产生可观测出站。
3. **SSRF 守卫对重定向逐跳校验**：`/api/caiji/xianyu` 跟随公网 302 正常（`finalUrl=https://example.com/`），但重定向到 `127.0.0.1:1`、`127.0.0.1:3000`、`169.254.169.254`、`10.0.0.1` 一律返回「目标返回状态码 403」（合成拦截），公网 `example.com:81` 才报网络错误 → 重定向绕过阴性。
4. **协议白名单**：`file://`、`gopher://`、`dict://` 在 caiji 与 upload-remote-image 均被「仅支持 http/https」拒绝。

**判断不变**：现有黑盒面已无新入口；要突破只能等新 SSRF 原语（能带 `Authorization` 或可控 body）或授权方源码/运行态快照。

---

## 1. OSS 配置 → 上传链路（阴性）

| 步骤 | 结果 |
|---|---|
| 快照原值 | `storage_type=local`，`oss_*` 全空 |
| `POST /api/settings` 写 `storage_type=oss`、`oss_endpoint=https://webhook.site/<token>`、`oss_access_key=p26testkey`、`oss_secret_key=p26testsecret`、`oss_bucket_name=p26bucket`、`oss_region=auto` | 6 次全部 `设置保存成功` |
| `POST /api/files/upload`（低权，txt） | 上传成功，url `/uploads/common/1797578313791-…txt`（本地） |
| `POST /api/upload`（低权，txt） | 上传成功，本地 `/uploads/common/1797578315783-…txt` |
| `POST /api/admin/upload`（管理员，png） | 上传成功，本地 `/uploads/common/1797578317739-…png` |
| `POST /api/chat/upload-image`（低权，png） | 上传成功，本地 `/uploads/1797578378373-…png` |
| `POST /api/order/upload-image`（匿名，png） | 上传成功，本地 `/uploads/1797578380124-…png` |
| `POST /api/auth/avatar/upload`（低权，png） | 头像上传成功，本地 `/uploads/avatars/av-1797578381912-…png` |
| webhook.site 请求列表（轮询 2 次） | **0 条** |
| 还原 | `oss_*=""`、`storage_type=local`，复查通过 |

证据：`phase26/evidence/p26_oss_20261218_151818.json`、`p26_oss2_20261218_151926.json`。

## 2. Telegram 代理配置（阴性）

- 写 `telegram_bot_token=123456789:AAHp26…`、`telegram_proxy_host=webhook.site`、`telegram_proxy_port=80`；4 次轮询 webhook.site 共 16 秒，**0 条请求**。
- 已还原三项为空串，复查通过。
- 证据：`phase26/evidence/p26_tg_20261218_152020.json`。

## 3. 重定向逐跳校验（阴性）

| 入口 | 302 目标 | 结果 |
|---|---|---|
| caiji/xianyu | `https://example.com/` | 采集成功，`finalUrl=https://example.com/`（跟随重定向） |
| caiji/xianyu | `http://127.0.0.1:1/` | `目标返回状态码 403` |
| caiji/xianyu | `http://127.0.0.1:3000/`、`http://127.0.0.1:3000/api/license/info`、`http://127.0.0.1:3000/api/auth/me` | `目标返回状态码 403` |
| caiji/xianyu | `http://169.254.169.254/latest/meta-data/`、`http://10.0.0.1:80/` | `目标返回状态码 403` |
| caiji/xianyu | `http://example.com:81/` | 网络错误（未拦截，非私网） |
| upload-remote-image | `http://127.0.0.1:3000/` | `下载远程图片失败: HTTP 403` |

证据：`phase26/evidence/p26_redirect_probe.json`、`p26_redirect_probe2.json`、`p26_redirect_probe3.json`。

## 4. 协议白名单（阴性）

- caiji：`file:///etc/passwd`、`gopher://127.0.0.1:3000/...` → `url 格式不正确，需以 http:// 或 https:// 开头`。
- upload-remote-image：`file://`、`dict://` → `仅支持 http/https 协议的图片地址`。
- 证据：`phase26/evidence/p26_scheme_probe.json`。

## 5. 副作用与清理

| 项 | 状态 |
|---|---|
| `storage_type` / `oss_*` / `telegram_*` | 全部还原为基线（`local` / 空串），复查通过 |
| webhook.site 令牌 `e787bd54-f7e6-4689-ab80-ca440bbbf4d2` | 已 `DELETE` → 204 |
| 上传文件（无删除接口，入清理清单） | `/uploads/common/1797578313791-b5b2aebcda0146018e1e34b500b787f9.txt`、`/uploads/common/1797578315783-f77f8536ebff42739cec988b3e5f8a2d.txt`、`/uploads/common/1797578317739-ede74892b0cd44c2afe5ab38c2b59ca7.png`、`/uploads/1797578378373-a697401c.png`、`/uploads/1797578380124-609da003.png`、`/uploads/avatars/av-1797578381912-467eb3af4cb94652b47480b3f4d3cb3b.png` |
| 低权 `@xk5520` 头像 | 被本轮头像上传覆盖为该 png（测试账号） |

## 6. 产物

`phase26/p26_oss_ssrf.py`、`phase26/p26_oss_ssrf2.py`、`phase26/p26_tg_proxy.py`、`phase26/evidence/*`、`phase26/findings_p26.json`、`phase26/REPORT_p26.md`。

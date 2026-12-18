# bbr_lab — 本地隔离复现环境（BBR-33 / BBR-34）

在完全隔离的本地环境里复现 phase23 确认的两类缺陷，并对比修复后的行为。只用 Node.js 内置模块，无第三方依赖，数据全部在内存中，不访问任何外部地址（除本机回环上的测试 echo 服务）。

## 运行

```bash
node test.js          # 自测：同时起 vuln 与 fixed 两个实例，27 项断言
MODE=vuln  PORT=3000 node server.js   # 手工起缺陷模式
MODE=fixed PORT=3001 node server.js   # 手工起修复模式
```

`test.js` 会输出每条断言的 PASS/FAIL 与汇总。

## 文件

| 文件 | 作用 |
|---|---|
| `server.js` | 最小 HTTP 服务，实现 `/api/push/*`、`/api/chat/send`、`/api/files/upload`、`/api/pangxie/create`、`/api/panzhi/create`、`/api/user/renew`、`/api/meeting/*`、`/api/chat-room-product/:id`、`/api/upload` 等路由 |
| `test.js` | 自动化断言：vuln 模式下复现缺陷，fixed 模式下验证修复 |
| `PATCH_NOTES.md` | vuln → fixed 修复点对照（行号、前后代码、验收） |
| `README.md` | 本文件 |

## 与真实缺陷的对应关系

### BBR-33：Web Push 订阅 endpoint 未校验（盲 POST-SSRF）

- `MODE=vuln`：`POST /api/push/subscribe` 接受任意 `endpoint`（含 `http://127.0.0.1:<port>`）；匿名 `POST /api/chat/send` 向 `pz2026_<tag>_kftzc` 会话发消息后，服务端向该 endpoint 发出 `POST`，携带 `Authorization: vapid ...`、`Content-Encoding: aes128gcm`、`TTL` 等头。`test.js` 用本机 echo 服务捕获这条请求作为证据。
- `MODE=fixed`：订阅与发送两处都校验 endpoint —— 必须 `https`、host 在推送服务白名单内（`fcm.googleapis.com`、`*.push.apple.com`、`*.mozilla.org`、`*.windows.com`）、解析后的 IP 不能是私网/环回/链路本地地址；不合法返回 400，触发时再次校验。

### BBR-34：隐藏 depth-2 路由（4 条）

- `MODE=vuln`：`/api/files/upload`、`/api/pangxie/create`、`/api/panzhi/create`、`/api/user/renew` 均存在；匿名 401、登录用户可达；`pangxie/create`、`panzhi/create` 空 body 即建记录；`/api/chat-room-product/:id` 参数路由对任意字符串返回 200「商品不存在」（catch-all 误报源）。
- `MODE=fixed`：4 条隐藏路由不注册（404）；`/api/chat-room-product/:id` 校验 id 为纯数字，否则 404；`meeting/create` 要求非空 `title`（空 body 返回 400）；已知上传路由 `/api/upload` 保持可用，并对图片扩展名做魔数校验（伪装 `.png` 的 HTML 被拒）；`/api/push/subscribe` 按账号限速（5 次/分钟，超出返回 429）。

### 未在 lab 复现的部分

- 真实目标的 Web Push 加密负载与 VAPID ES256 JWT 签发（lab 用随机字节和占位头模拟）。
- 真实目标对 `http://` endpoint 的升级/重定向行为（lab 直接向 `http://` 发送，便于本机回环验证）。
- 真实目标的外网可达性与内网服务分布（lab 只有回环 echo 服务）。

## 说明

- 所有数据仅在进程内存中，重启即清空。
- `server.js` 仅监听 `127.0.0.1`。
- 这是用于本地研究与修复验证的复现环境，不连接任何线上系统。

# 阶段二十七（bbr 专线）：HTTP/2 SETTINGS 指纹 + body-parser `Content-Encoding: br` 探测

- 日期：2026-12-18 17:53–18:00（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`（CONNECT 隧道），单线程，请求间隔 2s
- 本轮请求：5 次（1 次 HTTP/2 GET `/` + 4 次 POST `/api/auth/login` 空 body `{}`）
- 前置：`ROOT_CHAIN_INVENTORY_BBR.md` §6（CVE 核对）

---

## 0. 结论

1. **HTTP/2 over TLS 确认可用**：ALPN `h2`、TLS 1.3、`TLS_AES_256_GCM_SHA384`；服务端 SETTINGS 为 nginx 默认值（`maxConcurrentStreams=128`、`initialWindowSize=65536`、`maxFrameSize=16777215`、`headerTableSize=4096`、`enablePush=true`），响应头仅 `server: nginx`（无版本），`/` 仍 2,999B、`ETag: W/"bb7-1a278e01cca"`。**nginx 精确版本仍无法从外部指纹确认**（Debian 回移补丁不改版本号）。
2. **`Content-Encoding: br` 请求体不被支持**：`identity` 与 `gzip` 均 200 并解析出业务错误「账号或密码不能为空」；`br` 返回 **415 `unsupported content encoding "br"`**（合法与非法 Brotli 体均同）。
   - 说明目标使用 **body-parser 1.x（Express 4）**：br 支持是 body-parser **2.0.0（Express 5）** 才加入的（`raw-body@3`），1.20.x 只支持 identity/gzip/deflate。
   - **结论：CVE-2026-111497（Node2Shell）经 Express body-parser 请求体的路径不成立。** 残留路径只剩「HTTP 客户端 `fetch()`/undici 消费恶意 Brotli 响应」——需经 SSRF 入口（`caiji/xianyu`、`caiji/jiaoyiyou`、`upload-remote-image`）另测，尚未执行。
3. 无副作用：空 body 登录仅返回参数校验错误，未触碰任何账号、未产生数据。

## 1. HTTP/2 指纹（1 次 GET `/`）

| 项 | 值 |
|---|---|
| ALPN / TLS | `h2` / TLS 1.3，`TLS_AES_256_GCM_SHA384` |
| remote SETTINGS | `headerTableSize=4096, enablePush=true, initialWindowSize=65536, maxFrameSize=16777215, maxConcurrentStreams=128, maxHeaderListSize=4294967295, maxHeaderSize=4294967295, enableConnectProtocol=false` |
| 响应头 | `server: nginx`（无版本）、`content-length: 2999`、`etag: W/"bb7-1a278e01cca"`、`last-modified: Tue, 15 Dec 2026 08:44:43 GMT`、`x-content-type-options: nosniff`、`referrer-policy`、`x-xss-protection`、`permissions-policy`、`strict-transport-security`、`vary: Accept-Encoding, Origin` |
| 判定 | SETTINGS 为 nginx 默认值，不含版本信息；版本仍未确认（1.18.0 / 1.20.x / 是否打补丁） |

证据：`phase27/evidence/p27_h2_brotli_20261218095359.json`（含 h2 探针）。

## 2. body-parser br 探测（4 次 POST `/api/auth/login`，body `{}`）

| 请求 | Content-Encoding | 状态 | 响应 |
|---|---|---|---|
| identity | 无 | 200 | `{"code":2,"msg":"账号或密码不能为空","data":null}` |
| gzip | gzip | 200 | 同上（解压+解析成功） |
| br（合法 Brotli `{}`） | br | **415** | `{"code":1,"msg":"unsupported content encoding \"br\"","data":null}` |
| br（非法字节 `ffffffff`） | br | **415** | 同上（未进入解压） |

判定：`body-parser` 为 1.x（Express 4）。CVE-2026-111497 的 body-parser 路径排除；`fetch()` 消费恶意 Brotli 响应路径仍待验证（需经 SSRF 指向返回 `Content-Encoding: br` 的地址）。

证据：`phase27/evidence/p27_h2_brotli_20261218095555.json`。

## 3. 操作注记

- 首次运行（20261218095359）中 4 次 POST 探针因客户端 `createConnection` 写法未走隧道、尝试直连 `206.187.201.175:443` 并 `ETIMEDOUT`（未建立 TCP、未发 HTTP）；已改为在 CONNECT 隧道 TLS socket 上手写 HTTP/1.1 重跑（20261218095555），全部经 Clash。无数据外发。
- 脚本：`phase27/p27_h2_brotli_probe.js`（`--post-only` 只跑 POST 探针）。

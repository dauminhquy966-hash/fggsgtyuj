# 阶段二十八（bbr 专线）：SSRF 客户端 Brotli 解压验证（CVE-2026-111497 fetch 路径）

- 日期：2026-12-18 18:03–18:06（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`，单线程，间隔 1.6s
- 本轮请求：5 次（`POST /api/caiji/xianyu`，管理员 token，body 仅 `{"url": ...}`）
- 前置：`phase27/REPORT_p27.md`（body-parser 拒 br，残留 fetch 路径）、`ROOT_CHAIN_INVENTORY_BBR.md` §6

---

## 0. 结论

**目标的 SSRF 抓取客户端会对响应做 Brotli 解压。** 即 CVE-2026-111497（Node2Shell）的「fetch/HTTP 客户端消费恶意 Brotli 响应」路径在**功能上可达**（经 `/api/caiji/xianyu` 的 URL 参数），是否可利用取决于目标 Node 运行时版本（仍未确认）。

| 请求 | 结果 | 判定 |
|---|---|---|
| `https://httpbin.org/json`（对照，无压缩） | 200，`code:0 采集成功`，title 空 | 基线正常 |
| `https://httpbin.org/brotli`（`Content-Encoding: br` + 合法 Brotli 体） | 200，`code:0 采集成功`（1.9s） | **br 响应被成功解压并处理** |
| `https://httpbingo.org/brotli` | 200，`code:1 采集失败，目标返回状态码 501` | 该服务端 501，忽略 |
| `https://httpbin.org/response-headers?Content-Encoding=br`（明文 JSON 体 + 伪 br 头） | **500** `服务器内部错误` | 客户端确实按 `Content-Encoding` 尝试解压，失败抛错 → 反证 /brotli 的成功来自真解压 |
| `https://httpbin.org/response-headers?Content-Encoding=gzip`（明文 + 伪 gzip 头） | **500** `服务器内部错误` | 同上（gzip 同样尝试解压） |

## 1. 影响与适用条件

- 入口：`POST /api/caiji/xianyu`（管理员 token；`/api/caiji/jiaoyiyou` 同族未测）。URL 完全由请求方控制，服务端会 GET 并把响应交给 Node 的 HTTP 客户端解压。
- 适用条件：目标 Node 版本落在 CVE-2026-111497 受影响区间——18.x / 20.x / 25.x（EOL，无修复）或 22.x < 22.23.4、24.x < 24.22.1、26.x < 26.12.1。**目标 Node 版本未知**（响应头无泄露；body-parser 415 只说明是 Express 4 系，不锁 Node 版本）。
- 利用前提：攻击者需自控一个返回恶意 Brotli 流的 HTTPS 地址（VPS 或公网服务），且需针对目标 Node 版本/架构做利用；本次**未执行**任何恶意流尝试。
- 若版本不落在区间，此路径不成立；`caiji` 客户端能解 br 只是必要条件，不是充分条件。

## 2. 证据

`phase28/evidence/p28_caiji_brotli_20261218_180333.json`（5 条完整请求/响应）。

## 3. 副作用

无写入：仅 5 次只读采集请求，未建会话、未改配置、未上传。

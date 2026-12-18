# 匿名埋点路由补测 + nginx 2026 公告面复扫（PHASE33B-06）

日期：2026-12-19（目标侧 UTC 2026-12-18 18:4x）
出口：VPS 104.248.156.75，`curl -sk --path-as-is --resolve txzxkf.com:443:38.55.99.8`
目标状态：`GET /api/health` → 200 `{"message":"API is healthy.","code":200,"data":{}}`（与 PH33B-04 一致，服务在线、指纹无变化）

## 一、两条匿名 POST 埋点补测（61 端点矩阵最后 2 条未测匿名写路由）

| 请求 | 状态/长度 | 响应 | 判定 |
|------|-----------|------|------|
| POST `/api/rcs/app/hit` `{"platform":"probe33b","ticket":"","app_key":"webex"}` | 200 / 12B | `{"ok":true}` | 匿名可写埋点；服务端不回显、不校验 platform 枚举 |
| POST `/api/rcs/app/hit` 体为 `notjson` | 200 / 12B | `{"ok":true}` | 体解析失败也返回 ok（fire-and-forget），无报错泄露、无反射 |
| POST `/api/rcs/meet/hit` `{}` | 200 / 13B | `{"ok":false}` | 匿名可达，缺字段返回 `ok:false`，无报错细节 |

结论：
- 两条均**无需任何 gate/cookie**，匿名可调用；客户端契约 `app/hit = {platform, ticket, app_key}`（见 `phase2/js/tx_index-CPFBfXs3.js` `Qa()`，`keepalive:true`）。
- 仅计数/埋点语义，响应恒为 `ok` 布尔，无数据返回、无 SQL/模板/命令面。`app/hit` 可被匿名刷计数（可忽略的低危：埋点膨胀）。
- 残余写入：`app/hit` 1 条（platform=`probe33b`）；`meet/hit` 1 条 `ok:false` 未落库或空记录。均无敏感内容。

## 二、nginx 2026 公告面复扫（针对 1.20.1）

来源：nginx.org/en/security_advisories.html（2026-12-19 抓取，共 41 条 2026 年公告）；触发条件以 nginx.org/en/CHANGES 交叉核对。

适用 1.20.1 的 RCE/内存破坏类，全部**配置门控**：

| CVE | 模块/触发条件 | 是否需要未知配置 |
|-----|----------------|------------------|
| CVE-2026-137663 | UAF：discarding request body 时创建 subrequest（`auth_request`/`ssi`/`mirror`/`addition` 等） | 是（需子请求指令） |
| CVE-2026-9256 | `ngx_http_rewrite_module` 缓冲溢出（0.1.17–1.31.0） | 是（需 rewrite 指令，与 Rift 同类） |
| CVE-2026-42945 (Rift) | rewrite 模块缓冲溢出（已编目，T4 阻断） | 是 |
| CVE-2026-42533 | `map` + 正则缓冲溢出 | 是 |
| CVE-2026-42055 | `ngx_http_grpc_module` / proxy_v2 缓冲溢出 | 是（需 grpc_pass） |
| CVE-2026-15176 | `alias` + `rewrite` 缓冲溢出 | 是 |
| CVE-2026-125283 | `alias` + `try_files` 缓冲溢出 | 是 |
| CVE-2026-48142 / 42934 | charset 模块越界读 | 是（需 charset 配置） |
| CVE-2026-27654 | dav 模块缓冲溢出 | 是（dav 非默认编译） |
| CVE-2026-27784 / 32647 / 141138 | mp4 模块缓冲溢出 | 是（mp4 非默认编译） |
| CVE-2026-1642 | mail smtp 模块越界读 | 否，但目标无 mail 端口（22/80/443/2083/8443） |
| CVE-2026-123007 / 123633 | HTTP/2 oracle / UAF（已编目，分别卡 104 GiB 单连接与可控上游） | 否（但前置条件不可满足） |
| CVE-2026-123634 | resolver UAF | 是（需 resolver 指令） |
| CVE-2026-56434 | SSI 模块 UAF | 是（需 ssi on） |
| CVE-2026-60005 | slice 模块内存泄露 | 是（需 slice） |
| CVE-2026-97205 | AIO UAF | 是（需 aio） |
| CVE-2026-141133 | `$document_root` 内存泄露（信息泄露，非 RCE） | 是（需在配置中使用该变量） |
| CVE-2026-141128 | TLS 1.3 keepalive 段错误 | 否，仅 DoS |
| CVE-2026-118899 | TLS 1.3 请求体读取死循环 | 否，仅 DoS |
| CVE-2026-132779 | `ssl_early_data` CPU 放大 | 是（需 0-RTT 配置） |

不适用 1.20.1：全部 HTTP/3 类（1.25.0+ 才有 `ngx_http_v3_module`）、`underscores_in_headers`（1.23.0+）、mp4 1.21.4+ 条目、session ticket 伪造（1.23.2+）、stream/ssl_preread/PROXY v2 类（需 stream 配置且版本范围多在 1.25+）。

结论：**2026 年公告中不存在对 nginx 1.20.1 无条件可触发的 RCE。** 所有 RCE 类都需要未知的配置指令（rewrite/map/grpc/alias/subrequest/ssi/dav/mp4），即继续被"无 root 拿不到 `nginx -T`"卡在 T4/T5。本轮未发现新的 Stage I 原语。

## 三、对目标动作
4 次请求（health ×1、app/hit ×2、meet/hit ×1），1 req/s 间隔，无凭据、无登录、无破坏性负载。

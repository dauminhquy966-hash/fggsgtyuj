# PHASE33-A — BBR 客户端/解压路径矩阵（client_path_matrix）

> 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
> 状态：**实际实现未取得**（无源码、无 `package-lock.json`）。下表中"BBR 实际"一列全部为 `UNKNOWN`，不得用错误文本推断版本。

## 1. 已证事实（BBR）

| 项 | 结论 | 证据 |
|---|---|---|
| 管理员权限 | BBR-25 匿名签发 admin JWT | phase15 |
| URL 可控 | `POST /api/caiji/xianyu {url}` 任意 URL；DNS 重绑定可打本机 | phase17 |
| 响应解压 | `httpbin.org/brotli` → 200 采集成功；伪 `Content-Encoding: br` + 明文体 → 500 | phase28 |
| 请求体 br | 415 `unsupported content encoding "br"` | phase27 |
| 响应头/正文可控 | 能：攻击者选定的外部服务器决定响应头与正文 | 逻辑必然（phase28 反证） |
| 触发 | 每次 `caiji/xianyu` 请求触发一次抓取；其它触发点（消息推送/通知）未知 | phase28 |

## 2. 候选客户端/解压路径矩阵

| 候选 | 解压 API | 公开 RCE 证据 | 与 BBR 的关系 | 判定 BBR 实际是否为此路径所需的证据 |
|---|---|---|---|---|
| 全局 `fetch()`（Undici） | Undici 自动解压（zlib `createBrotliDecompress` 流式） | **Imperva**：官方 Node 24.22.0 linux arm64 上 fetch 响应路径 RCE；**ELLIO**：x86-64 裸 node:http / Express / Koa 宿主拿到 shell（具体路径见其报告） | 架构上成立（若版本命中） | 源码 `fetch(` 调用 + Undici 版本（`process.versions.undici`） |
| `node-fetch` v2 | 仅 gzip/deflate（不支持 br） | 无 | 若为 v2，br 不会被解压 → 与 phase28 矛盾 | — |
| `node-fetch` v3 | `zlib.createBrotliDecompress()` 流式 | 无独立公开 RCE 复现；dimasma0305 矩阵中 node-fetch 3.3.2 只到 crash/DoS | 需按版本实测；错误串 `network timeout at:` 与 node-fetch 家族一致（仅线索） | `package.json` 中 node-fetch 版本 + 源码 |
| `axios` 1.x | 自动解压（`decompressResponse`，zlib 流） | 无独立公开 RCE 复现；dimasma0305 矩阵中 Axios 1.20.0 只到 crash/DoS | 同上 | `package.json` + 源码 |
| `got` | `decompress-response`（zlib 流） | 同上（Got 16.1.0 只到 crash/DoS） | 同上 | lockfile |
| `superagent` | zlib 流 | 同上 | 同上 | lockfile |
| 直接 `zlib.brotliDecompress(Sync)` / `createBrotliDecompress` | 批量（非 safe）或流式 | 批量路径是 dimasma0305 Express 请求体 profile 的路径；需版本特定偏移 | 若 BBR 源码有对响应/上传/缓存做批量解压的调用点，风险面不同 | `grep -rn 'brotliDecompress\\|createBrotliDecompress' <app>/` |

> 重要：**不能把"某客户端在某 PoC 矩阵里只 crash"泛化为"该客户端不可能 RCE"**（phase31 的错误）；也不能把 Imperva/ELLIO 的 RCE 直接套到 BBR（版本、构建、客户端、socket fd 全部未知）。

## 3. 区分路径所需的最小证据（按优先级）

| # | 证据 | 能回答 |
|---|---|---|
| 1 | `/api/caiji/xianyu` handler 源码 + 其调用的抓取模块 | 客户端库、是否 `fetch`/`node-fetch`/`axios`、解压是否流式 |
| 2 | `package-lock.json`（或 `npm ls --depth=0 --json`） | 精确版本：客户端、Express、body-parser、undici（若用内置 fetch） |
| 3 | `node -v`、`process.versions`（含 `undici`、`brotli`、`v8`）、`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` | 版本区间与补丁状态 |
| 4 | `readelf -h $(readlink -f $(which node))`、`ldd` | 非 PIE？内置还是动态 libbrotli？ |
| 5 | 全仓 `grep -rn 'brotli\\|zlib'` | 是否有其它（批量）解压调用点 |
| 6 | `/proc/<pid>/environ`、`/proc/<pid>/status`、`ss -tnp` | `UV_THREADPOOL_SIZE`、线程/连接分布（socket fd 条件） |
| 7 | systemd/PM2/docker restart policy | 失败后是否重启（ELLIO 的重试前提） |

## 4. 若确认路径后的判定树

```
client_path 已知
 ├─ 无 br 解压（如 node-fetch v2）→ 与 phase28 矛盾 → 重新核对 phase28 证据
 ├─ 流式解压（fetch/undici/axios/got/superagent/node-fetch v3）
 │    ├─ 补丁常量 -17 或版本已修 → A（不成立）
 │    └─ 版本命中未修 → C（条件成立，需隔离复现确认；不能仅凭 dimasma0305 矩阵写 B）
 └─ 批量解压（brotliDecompress(Sync)）
      ├─ 已修 → A
      └─ 未修 → C（更接近公开 RCE profile；仍需版本偏移/构建条件）
```

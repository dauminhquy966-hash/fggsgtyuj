# PHASE36-A — Node2Shell 目标适用性审查（内存损坏 / 代码执行 / 稳定执行三档分开判定）

- 日期：2026-12-19 01:17–01:55（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线
- 约束：本轮对目标仅 2 次可达性探测（01:38：HTTP :80 → 代理 **502** 10.49s；HTTPS :443 → **000** 10.13s），**0 个完成请求**；未向目标发送任何 Brotli 数据、未执行任何利用、无写操作。

> **运行态事实声明（2026-12-19 修订）**：本报告中关于「Node 20.19.5–20.20.2 未修、非 PIE、静态内嵌 brotli、无 `FORMAT_BLOCK_SWITCH`」的结论来自 **nodejs.org 官方 linux-x64 构建的本地 ELF 解析**与 **本地运行时常量校准**，属于「官方构建的静态属性」，**不是目标主机的运行事实**。目标实际 Node 精确版本（仅黑盒锁定在 20.19.5–20.20.2 窗口）、是否官方构建、CPU 架构、构建类型（PIE/非 PIE）、`UV_THREADPOOL_SIZE`、进程 UID/GID、是否在容器内、Seccomp/AppArmor、崩溃后重启策略**全部 UNKNOWN**；目标内核版本、`tls`/`sctp` 模块状态同样 **UNKNOWN**（见 phase36b）。本轮 0 个完成请求。这些 UNKNOWN 只能由授权方提供只读运行态快照（`process.versions`、`process.execPath` + `readelf -h`/`-d`、`/proc/<pid>/status`、`uid_map`、`cgroup`、`uname -r`、`dpkg -l 'linux-image*'`、`lsmod`）确认，不得由本地 ELF / Debian 5.10 源码结论外推。
- 输入：`phase35a/`（Node 版本窗口）、`phase34a/`（node-fetch v2 客户端判定）、`phase33a/`、`phase33b/`、`phase28/`、`phase31/`、`phase27/`、`phase17/`、`phase21/` 证据；Imperva 原文（Ron Masas，2026-10-22）、ELLIO x86-64 复现（FreeBuf 2026-10-28 转述 + 在野流量报道）、Node.js 官方公告；node-fetch 2.6.7 源码（unpkg，已存 `evidence/`）；nodejs.org 官方 linux-x64 构建 20.19.5 / 20.20.2 / 22.23.4（只取 ELF 头，二进制已删）。

---

## 0. 结论（三档分开写，禁止互相替代）

| 档位 | 判定 | 依据 | 仍缺 |
|---|---|---|---|
| **① 内存损坏（memory corruption）** | **成立（版本 + 路径层面）；未在目标执行** | Node 20.19.5–20.20.2 全部属于 EOL 的 Node 20，无 CVE-2026-111497 修复（phase35a：22 个官方构建校准，`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 在全部 20.x ABSENT，仅 22.23.4 为 -17）；本轮 ELF 复核：官方 linux-x64 20.19.5 / 20.20.2 二进制无 `FORMAT_BLOCK_SWITCH` 字符串、静态内嵌 brotli，22.23.4 有；触发路径 `caiji/xianyu → node-fetch v2 → zlib.createBrotliDecompress()` 已被 phase28 实测确认（br 响应 200 采集成功、伪 br 头 + 明文体 500） | 未向目标发任何触发流；目标当前不可达；未观察目标崩溃 |
| **② 代码执行（code execution）** | **公开复现成立，但只在 24.22.0 的其它宿主/路径上；目标路径 UNVERIFIED** | Imperva：官方 Node 24.22.0 Linux arm64，内置 `fetch()` 响应 + Express 5.0.0–5.3.0 / body-parser 2.0.0–2.3.0 `raw()/json()` 请求体，marker 文件出现，多次尝试，24.22.1 拒绝；ELLIO：x86-64，裸 `node:http`、`node:24.22.0-slim`（root 运行）、Express 5.3.0、Koa 3 四个宿主拿 shell，权限 = 服务账号 | BBR 的宿主路径是 **Express 4 + body-parser 1.x（br 请求体 415，入站排除）+ node-fetch v2 响应流式解压**；该客户端库不在 ELLIO 公开的出站列表（内置 fetch/axios/got/SuperAgent）里，Imperva 出站是内置 `fetch()`（undici）。**同版本 + 同库 + 同解压 API 的隔离复现未做** |
| **③ 稳定执行（reliable execution）** | **不成立**（公开环境未证明；目标约束更多） | Imperva「needed multiple attempts」；ELLIO：开 ASLR 平均 5 次拿 shell，关 ASLR 60 次仍失败；24.22.0 偏移在 22.23.3 / 26.12.0 上 10000 次全部失败；在野 ROP 链在干净环境 50/50 失败；Express 400 次尝试多数只是把 worker 打崩 | 目标：① 20.19.5–20.20.2 无公开偏移；② 架构 UNKNOWN（x86-64 / arm64）；③ 出站连接 + libuv 线程池流式解压的 fd/堆布局未知；④ 崩溃后是否自动重启 UNKNOWN；⑤ 每次尝试 = 一次 `caiji` 请求（单线程 ≥1.6s 间隔，可能告警/限速） |

**一句话**：版本和代码路径满足「能触发解码器越界写」；「能拿到代码执行」只在公开的 24.22.0 其它路径上成立，BBR 自身路径未验证；「能稳定拿到」在任何环境都还没被证明，BBR 上更不成立。不写「已 RCE」，也不写「不可能」。

---

## 1. 复核：Node 20.19.5–20.20.2 官方构建的漏洞状态

### 1.1 版本与补丁

- Node 20 已结束维护：末版 **20.20.2**（2026-03-24）；CVE-2026-111497 的修复只落在 **22.23.4 / 24.22.1 / 26.12.1**，18/20/25 等 EOL 线不再修。
- phase35a 校准（22 个官方构建，`zlib.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 运行时探测）：全部 20.x（含 20.19.5 / 20.19.6 / 20.20.0 / 20.20.2）**ABSENT**；仅 22.23.4 为 `-17`。
- 因此窗口内 5 个版本 **20.19.5 / 20.19.6 / 20.20.0 / 20.20.1 / 20.20.2 全部受影响**，与选哪一个无关。

### 1.2 官方 linux-x64 构建的 ELF 复核（本轮新增，证据 `evidence/node_linux_x64_elf.json`）

从 nodejs.org/dist 下载官方 linux-x64 tarball，用 Python 解析 ELF 头与动态段（不依赖 readelf；二进制解析后已删除）：

| 构建 | ELF 类型 | PIE | BIND_NOW | 可执行栈 | DT_NEEDED 含 libbrotli | `FORMAT_BLOCK_SWITCH` 字符串 |
|---|---|---|---|---|---|---|
| 20.19.5 linux-x64 | `ET_EXEC` | **否（固定基址）** | 是（DF_1_NOW） | 否（NX） | **否**（静态内嵌 brotli） | **无** |
| 20.20.2 linux-x64 | `ET_EXEC` | **否（固定基址）** | 是（DF_1_NOW） | 否（NX） | **否**（静态内嵌 brotli） | **无** |
| 22.23.4 linux-x64（修复对照） | `ET_EXEC` | 否 | 是 | 否 | 否 | **有** |

- 三个构建的 `DT_NEEDED` 均只有 `libdl/libstdc++/libm/libgcc_s/libpthread/libc/ld-linux`，无 `libbrotli*` → **官方 Node 构建自带一份 Brotli 源码副本**，升级系统 `libbrotli` 对官方构建无效（与公告一致：动态链接系统 brotli 的发行版打包版本才需要同步升系统库）。
- 官方构建**未启用 PIE**（`ET_EXEC`）与 ELLIO 公开结论一致 → 若目标使用官方 linux-x64 构建，则基址固定、ASLR 只随机化堆/栈。
- `FORMAT_BLOCK_SWITCH` 字符串只是辅助信号（枚举常量未必以字符串存在）；权威判据仍是 phase35a 的运行时 `-17` 常量探测 + 版本公告。
- **目标是否官方构建仍 UNKNOWN**（可能是 NodeSource / 自编译 / 容器镜像；Debian 11 官方源不提供 Node 20，基本可排除 apt 的 nodejs 包，但无法证实）。

---

## 2. 对照：node-fetch v2 的实际响应解压实现

源码：`node-fetch@2.6.7/lib/index.js`（unpkg 下载，存 `evidence/node_fetch_2.6.7_index.js`，43,064 字节）。

```js
// L1257
this.compress = init.compress !== undefined ? init.compress : input.compress !== undefined ? input.compress : true;
// L1359-1360
if (request.compress && !headers.has('Accept-Encoding')) {
    headers.set('Accept-Encoding', 'gzip,deflate');
}
// L1620
if (!request.compress || request.method === 'HEAD' || codings === null || res.statusCode === 204 || res.statusCode === 304) { ... return; }
// L1631-1634  —— zlibOptions 只用于 gzip/deflate
const zlibOptions = { flush: zlib.Z_SYNC_FLUSH, finishFlush: zlib.Z_SYNC_FLUSH };
// L1662-1668  —— br 分支：流式，无 zlibOptions
if (codings == 'br' && typeof zlib.createBrotliDecompress === 'function') {
    body = body.pipe(zlib.createBrotliDecompress());
    response = new Response(body, response_options);
    resolve(response);
    return;
}
```

| 事实 | 对利用的含义 |
|---|---|
| 默认 `Accept-Encoding: gzip,deflate`（**不含 br**），但 `codings == 'br'` 判断与请求头无关 | 攻击者服务器强制回 `Content-Encoding: br` 即可，目标仍会解压（phase28 实测：httpbin `/brotli` 200 采集成功；伪 `br` 头 + 明文体 → 500） |
| 只匹配精确 `codings == 'br'`（`x-br`、`br, gzip` 等不处理，直接当原样返回） | 攻击者必须回精确 `Content-Encoding: br` |
| `body.pipe(zlib.createBrotliDecompress())`：**流式** Transform，不传 `zlibOptions`（默认解码参数），异步 zlib 在 **libuv 线程池**执行，输出块默认 16KB | 触发流按 socket 分块喂入；漏洞的 8 字节内部缓冲跨块累积 → **流式照样触发**；小触发（8 字节 DoS 流 / 13 字节触发流）与大触发（PREFIX + 2,097,151 × UNIT + SUFFIX ≈ 16MB 的块长耗尽流）都可流式投递 |
| 目标 `timeout` ≈ 15000ms（phase17 错误串 `network timeout at: <url>`，152 个样本最小 15452ms） | 大触发必须在 15s 内送完；在野样本 23,069,983 字节（ELLIO 传感器，2026-10-26）在该窗口内可送完；超时后 `destroy()` 流，半途中断 |
| 流错误 → fetch reject `request to <url> failed, reason: …` → `caiji` 返回 500；解码器 SIGSEGV → **整个 Node 进程退出**（线程池崩溃不按请求隔离） | 失败代价 = 服务进程崩溃/中断，不只是单个请求失败；是否自动重启决定能否重试 |
| `zlibOptions` 仅 gzip/deflate 使用 `Z_SYNC_FLUSH` | br 路径无自定义 flush，与公开触发条件不冲突 |

### 2.1 与公开复现路径的差异

| 来源 | 出站（响应解压） | 入站（请求体） | 直接 zlib |
|---|---|---|---|
| Imperva | 内置 `fetch()`（undici） | Express 5.0.0–5.3.0 + body-parser 2.0.0–2.3.0 `raw()/json()` | — |
| ELLIO（公开转述） | 内置 `fetch()`、axios、got、SuperAgent | `express.json()/express.raw()`、body-parser 2、`@koa/bodyparser`（Koa 3） | `node:zlib` |
| **BBR 目标** | **node-fetch v2.x：`body.pipe(zlib.createBrotliDecompress())`** | **Express 4 + body-parser 1.x：`br` → 415，排除**（phase27） | 无证据 |

- **共享的部分**：最终都进 Node 内置的同一份 Brotli C 解码器 → 「版本命中即可触发内存损坏」可迁移。
- **不可直接迁移的部分**：HTTP 客户端栈、流对象/缓冲区分配顺序、fd 分配、线程池使用方式都不同 → 版本特定偏移、socket fd、堆布局 **不能** 从 24.22.0 的 fetch()/body-parser 场景照搬。

---

## 3. 公开复现前提 → 目标迁移矩阵

### 3.1 三个来源的事实核对

- **Imperva（Ron Masas，2026-10-22，原文已抓取）**：官方 Node.js 24.22.0 Linux arm64 镜像；独立 PoC；无调试器/插桩；`fetch()` 消费恶意 Brotli 响应 + Express 5 / body-parser 2 的 `raw()`、`json()` 请求体均执行了随数据携带的代码（marker 文件出现）；24.22.1 拒绝同一输入；另用 sanitizer 确认越界写；「execution took multiple attempts in our setup」「did not test every Node.js build or application」。
- **ELLIO（x86-64，FreeBuf 2026-10-28 转述 + 在野报道）**：裸 `node:http`、官方 `node:24.22.0-slim`（以 root 运行）、Express 5.3.0、Koa 3 四个宿主全部拿到 shell，**shell 权限 = 服务运行账号**；官方构建未启用 PIE（基址固定），ASLR 仍随机化堆/栈；开 ASLR 平均 5 次成功，关 ASLR 60 次失败；成功依赖「被接收的 socket 编号（fd）」+「对应版本的固定内存偏移」；24.22.0 的偏移在 22.23.3 / 26.12.0 上 10000 次全部失败；在野流量：23,069,983 字节请求、SHA-256 `7fcbdaae…`、源 94.154.43.7、仅针对 x86-64 的 24.22.0，载荷复用公开利用但 ROP 链原创（写 `/bin/sh` 后调 Node 的 `execvp`），ELLIO 干净环境 50 次未拿到 shell；针对 Express 的 400 次尝试多数只打崩 worker。
- **Datadog**：**未找到**任何 Datadog 署名或 Datadog Security Labs 的 Node2Shell 复现/分析（2026-12-19 多组关键词检索；`securitylabs.datadoghq.com` 站内搜索与 CVE 页均 404）。**不计入迁移矩阵**，不编造其结论。

### 3.2 迁移矩阵

| 前提 | Imperva（24.22.0 arm64） | ELLIO（24.22.0 x86-64） | BBR 目标 | 迁移判定 |
|---|---|---|---|---|
| 受影响 Node 版本 | 24.22.0 | 24.22.0 | **20.19.5–20.20.2**（phase35a 推断；同属未修 EOL 线） | **可迁移**（同源解码器；20.x 无修复） |
| 架构 | arm64 | x86-64 | **UNKNOWN** | 需快照；偏移与架构绑定 |
| 官方构建非 PIE | 官方镜像（未单独强调） | 是 | 官方 linux-x64 构建已核实为 `ET_EXEC`；**目标是否官方构建 UNKNOWN** | 部分可迁移 |
| 触发方向 | 出站响应 + 入站请求体 | 入站请求体 / 出站 fetch 类 / 直接 zlib | **仅出站**（caiji 抓取外部 URL） | 出站可迁移；入站不可（415） |
| 具体客户端/解压 API | 内置 `fetch()` / body-parser 2 | 内置 fetch、axios、got、SuperAgent / body-parser 2 / Koa | **node-fetch v2.x 流式 `createBrotliDecompress()`** | **不直接迁移**：公开复现未覆盖该库 |
| 攻击者控制响应头+正文 | 是 | 是 | 是（外部服务器 + BBR-27 URL 可控；`caiji/xianyu` 参数） | **可迁移** |
| 调用前置 | 请求体路径无需认证；响应路径需能拉 URL | 同 | 需 BBR-25 匿名 admin JWT 调 `caiji/xianyu`（已有） | **可迁移** |
| 多次尝试 | 是（multiple attempts） | 平均 5 次（ASLR 开） | 未验证；每次 = 一次 `caiji` 请求（单线程 ≥1.6s），可能限速/告警；崩溃后是否重启 UNKNOWN | **不可迁移**（成本与可用性未知） |
| 版本特定内存偏移 | 24.22.0 构造 | 24.22.0 构造；跨版本 10000 次失败 | **20.19.5–20.20.2 无公开偏移** | **不可迁移**，需按 20.x 官方构建自建 |
| socket fd | — | 依赖「被接收的 socket 编号」 | 出站 socket fd（node-fetch 自建），进程另有 nginx→:3000 入站连接、MySQL 连接池等 | **不可迁移** |
| 线程池 / 单 worker | 未说明 | 未说明（公开 PoC 提到 `UV_THREADPOOL_SIZE=1` 等条件） | `createBrotliDecompress` 走 libuv 线程池，默认 4 线程；`UV_THREADPOOL_SIZE` UNKNOWN | 需隔离环境复现 |
| 运行身份 | fresh 容器（官方镜像默认 root） | `node:24.22.0-slim` 以 root 运行；shell=服务账号 | **UNKNOWN** | **不可迁移**（见 §4） |
| 崩溃/重启语义 | 容器 | supervisor/重连相关 | 重启策略 UNKNOWN | **不可迁移** |
| 已验证结果 | marker 文件（代码执行） | shell（=服务账号） | **未执行** | — |

---

## 4. 进程身份与容器边界对最终权限的影响

### 4.1 目标已有的黑盒事实（不新增探测）

| 事实 | 出处 | 能推出 / 不能推出 |
|---|---|---|
| Node 监听 `127.0.0.1:3000`；经 DNS 重绑定 SSRF 从 Node 进程访问 `127.0.0.1` 可见宿主 SSH :22、nginx :80/:443、Express :3000、MySQL :3306 | phase17 | Node 与宿主服务**共享同一 loopback / 网络命名空间** → 更像宿主进程或 `--network host` 容器，而非默认 bridge 网络容器；**不能**证明 UID/容器/挂载 |
| `docker0` 网关 `172.17.0.1` 可达；`172.17.0.2–.7` 全 `EHOSTUNREACH`；2375/2376 关闭 | phase20 | 宿主装了 Docker 且当时无其它存活容器；**不能证明** Node 在容器内，也不能证明不在 |
| Node 进程 UID/GID、CapEff、Seccomp、NoNewPrivs、cgroup、uid_map、重启策略 | — | 全部 **UNKNOWN** |

### 4.2 身份 → 权限矩阵

| Node 进程实际身份 | RCE 后直接得到 | 到宿主 root 还缺 | 公开复现的对应证据 |
|---|---|---|---|
| 宿主普通用户（uid≠0） | 该用户权限 | 本地提权：Dirty Wrap / SCTPhantom（见 phase36b）或其它 privesc | ELLIO 四个宿主 shell 均 = 服务账号 |
| 宿主 root（uid=0） | **宿主 root** | 无 | —（无公开复现证明默认以宿主 root 跑） |
| 容器内 UID 0（默认 caps，非 privileged） | 容器 namespace root | 容器逃逸：内核 LPE（SCTPhantom 已证 Docker→宿主 root；Dirty Wrap 特定条件）、或 privileged / 挂 docker.sock / 宿主挂载 | ELLIO 的 `node:24.22.0-slim` 以 root 运行 → shell 只是容器内 root |
| 容器内普通用户 | 容器内该用户 | 先容器内提权或直接用内核 LPE 逃逸 | — |
| 容器 privileged / 挂 docker.sock | 容器 root → 宿主 root | 无（配置缺陷） | 目标 docker.sock 是否挂载 UNKNOWN |

**结论**：Node2Shell 的 RCE 只等于「服务运行账号」；**容器内 UID 0 ≠ 宿主 root**。最终权限完全取决于目标进程身份，当前全部 UNKNOWN，必须由只读快照给出。

---

## 5. 链状态与剩余门槛

| 环节 | 状态 | 依据 / 缺口 |
|---|---|---|
| BBR-25 匿名 admin JWT | 已证 | phase15 |
| `caiji/xianyu` URL 可控（BBR-27） | 已证 | phase17（DNS 重绑定）、phase28 |
| node-fetch v2 解压 `Content-Encoding: br` 响应 | 已证 | phase28 + phase34a + 2.6.7 源码 |
| Node 20.19.5–20.20.2 未修 | 已证（校准 + ELF 辅助） | phase35a、本轮 `node_linux_x64_elf.json` |
| 同版本 + 同库隔离复现（20.19.5–20.20.2 linux-x64 + node-fetch 2.x） | **未做** | phase33a §4 设计；需先确认目标架构 |
| 目标上触发内存损坏/崩溃 | 未执行 | 目标不可达；且不在生产发触发流 |
| 目标上代码执行 | **UNVERIFIED** | 公开复现只在 24.22.0 的 fetch()/body-parser 2 路径 |
| 稳定执行 | **不成立** | 无公开数据；目标约束更多 |
| 内核 LPE → 宿主 root | 条件候选 | 见 phase36b（Dirty Wrap 对 bullseye 5.10 未修；SCTPhantom 视内核包版本） |

---

## 6. 产物与副作用

- 对目标：2 次可达性探测（01:38），0 个完成请求，0 个 Brotli 流，0 利用，0 写操作。
- 外部：nodejs.org 官方 linux-x64 tarball ×3（20.19.5 / 20.20.2 / 22.23.4，共约 150MB；解析 ELF 后已删除，仅留 `evidence/node_linux_x64_elf.json`）；unpkg 下载 node-fetch 2.6.7 `lib/index.js`（存 `evidence/`）；公开文章检索/抓取（Imperva、FreeBuf、CSDN、安全KER、Freexian/Debian tracker）。
- 产物：`phase36a/REPORT.md`、`findings.json`、`applicability_matrix.json`、`evidence/`（node_fetch_2.6.7_index.js、node_linux_x64_elf.json）。

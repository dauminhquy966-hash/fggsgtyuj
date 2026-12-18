# PHASE33-A — BBR Node Brotli Response RCE Reassessment

- 日期：2026-12-18 23:26–23:55（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线
- 约束：**零生产请求**；未向目标发任何 Brotli 数据；未在目标上做任何写/提权操作；未取得授权方源码、`package-lock.json`、运行态快照 → 相关字段一律 `UNKNOWN`，不猜。
- 输入：`phase28/REPORT_p28.md`、`phase31/REPORT_p31.md`、`phase32a/REPORT.md`、`phase32a/runtime_requirements.md`、`phase23/REPORT_p23.md`（BBR-25 见 phase15）、`phase17/REPORT_p17.md`、Node 官方公告、Imperva Node2Shell 研究、ELLIO x86-64 独立复现（经公开报道核对）。

---

## 0. 结论（必须五选一 → **C**）

**C. 具备代码执行条件（架构层面），但缺部署与运行态证据。**

- phase31 把 BBR 的 Brotli 响应解压路径写成"公开矩阵只到 crash/DoS"是**过早降级**：该结论只成立于 dimasma0305 那份 PoC 在其固定 profile 下的 HTTP 客户端测试；Imperva（官方 Node 24.22.0 Linux arm64，内置 `fetch()` 消费恶意 Brotli 响应）与 ELLIO（x86-64：裸 `node:http`、官方 `node:24.22.0-slim`、Express 5.3.0、Koa 3 四个宿主全部拿到 shell）已独立证明**响应解压路径可以到 RCE**。
- 但 BBR 上是否成立，取决于 4 个当前未知的事实：① 目标实际客户端与解压 API；② Node 精确版本与补丁状态（含 Brotli 实现是否回移修复）；③ 二进制构建（官方 Node 构建未启用 PIE → 基址固定，这是 ELLIO 利用的前提之一）；④ 运行态（socket fd 分布、是否会被重启/重连、进程账号）。
- 因此：**不是 A（已修复不成立）、不是 B（仅崩溃）、不是 D（未在匹配隔离环境验证）；选 C。** 不写"已存在 RCE"，也不写"不可能"。

**三问回答**：

1. **目标是否存在应用进程 RCE？** 条件性存在——链 `BBR-25 匿名 admin JWT → caiji/xianyu URL 可控 → 服务端解压外部 Brotli 响应 → CVE-2026-111497` 的每一段都已证或公开可复现；BBR 缺的是运行态证据（见上 4 项），当前既不能确认也不能排除。
2. **如果存在，实际运行身份是什么？** `UNKNOWN`。ELLIO 的四个宿主拿到的 shell 权限均**等于服务运行账号**（含以 root 运行的 `node:24.22.0-slim` 容器）。BBR 的 Node 进程 UID/GID、是否容器、容器内是否 UID 0 均未取得，必须由只读快照给出；容器内 UID 0 ≠ 宿主 root。
3. **还缺哪些证据才能进入第二阶段（33-B 内核提权）？** ① `node -v` + `process.versions` + `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 常量（-17=已修）+ 动态链接/内置 brotli 判定；② `readelf -h`（PIE/非 PIE）与 `process.config.variables`；③ `/api/caiji/xianyu` 源码 + `package-lock.json`（客户端库、版本、解压 API：流式/批量、是否还有其它 brotli 调用点）；④ Node 进程 `Uid/Gid/CapEff/Seccomp/NoNewPrivs/cgroup/uid_map`、`UV_THREADPOOL_SIZE`、重启策略（systemd/PM2/容器 restart policy）；⑤ 目标主机内核与模块快照（供 33-B）。

---

## 1. 第一部分：重新审查 phase31 结论

### 1.1 phase31 当时说了什么、依据是什么

- phase31 §2.3 的"HTTP 客户端解压矩阵（fetch/Undici/Axios/node-fetch/Got/SuperAgent/decompress-response/Next.js on v24.22.0）→ 全部 DoS/crash，无 RCE"来自 **dimasma0305 PoC 的 README 自述矩阵**；
- "流式输入缓冲 OOB 写够不到 `ringbuffer` 指针"来自 **lesterlam/node2shell 的 C 级 lab notes**（只分析 safe 路径的输入缓冲 OOB 写这一条）；
- 于是得出"fetch 路径只到 crash/DoS"。

### 1.2 独立研究给出的反例

| 来源 | 环境 | 路径 | 结果 |
|---|---|---|---|
| **Imperva**（Node2Shell 命名方） | 官方 **Node.js 24.22.0 Linux arm64** 镜像 | 内置 `fetch()` 消费恶意 Brotli 响应；以及 Express 5 + body-parser 2 请求体 | **多次尝试后实现 RCE**；修复版 24.22.1 拒绝同一输入 |
| **ELLIO**（x86-64 独立复现） | 裸 `node:http`、官方 `node:24.22.0-slim`（以 root 运行）、Express 5.3.0、Koa 3 | 见公开报道（三种触发路径：入站 `Content-Encoding: br` 请求体经 express.json()/express.raw()/body-parser 2/@koa/bodyparser；出站 fetch 类响应自动解码；直接调 node:zlib） | **四个宿主全部拿到 shell**，权限 = 服务运行账号 |
| Node 官方 | 22.23.4 / 24.22.1 / 26.12.1 修复；18/20/25 EOL 不再修 | — | 确认 Brotli 解码器越界写 |

ELLIO 复现的关键定量事实（公开报道）：

- **官方 Node.js 构建未启用 PIE** → 二进制基址每次加载固定；ASLR 仍随机化堆/栈 → 需要猜地址；
- 开 ASLR：**平均 5 次**尝试拿到 shell；关 ASLR：**60 次仍未成功**（关 ASLR 不提升成功率）；
- 成功取决于两个环境强相关值：**被接收的 socket 编号（fd，shell 通过该 socket 读写）**、**对应 Node 版本的固定内存偏移**；
- 针对 24.22.0 构造的偏移，在 22.23.3 与 26.12.0 上**试 10000 次均未成功** → 只能按特定版本打。

### 1.3 为什么 phase31 的测试只到 crash（四点差异）

1. **PoC 不同**：dimasma0305 的 RCE 只在其 3 个固定 profile 验证；其 HTTP 客户端矩阵只是"同一 payload 在那些客户端上没成功"，不是"这些客户端不可能 RCE"。
2. **偏移/版本不同**：ELLIO 证明利用依赖**版本特定偏移**；payload 与偏移不匹配时表现就是 crash/无效果（24.22.0 偏移在 22.23.3/26.12.0 上 10000 次失败即证）。
3. **分析对象不同**：lesterlam 只测了"流式输入缓冲 OOB 写"一条路径，结论是该路径无指针控制；不等于其它路径（safe 路径状态机 + 版本特定堆布局）不能利用。
4. **利用方式不同**：ELLIO/Imperva 用了"多次尝试 + socket fd 猜测 + 版本偏移 + 进程重启/重连"的工程化方法，不是单发 payload 看是否 crash。

### 1.4 可迁移 / 不可迁移到 BBR

| 结论 | 可迁移？ | 理由 |
|---|---|---|
| 响应解压（fetch 类）路径可到 RCE | **可迁移（架构层面）** | 两个独立团队在官方 Node 24.22.0 上复现（arm64 + x86-64） |
| 需要版本特定内存偏移 | **可迁移（约束）** | ELLIO：跨版本 10000 次失败 |
| 官方构建未启用 PIE | **需核实，不能直接套** | 目标若用 Debian 打包 node 或自编译，PIE 状态未知；且 Node ≥ 20 的官方二进制是否都非 PIE 需以 `readelf` 为准 |
| "平均 5 次成功" | **不可迁移** | 取决于目标 socket fd 分布、重启/重连、堆布局 |
| "以 root 运行 node 的容器 = 拿到 root" | **不可迁移** | ELLIO 的 `node:24.22.0-slim` 是 root 运行；BBR 的 Node 身份未知，且容器内 UID 0 ≠ 宿主 root |
| 请求体路径（Express 5 + body-parser 2） | **不适用** | BBR 实测 415（Express 4 + body-parser 1.x），phase27 |
| 直接 `node:zlib` 批量调用 | **未知** | 需源码确认 BBR 是否有 `brotliDecompress(Sync)` 等调用点 |

---

## 2. 第二部分：BBR 实际调用路径（详见 `client_path_matrix.md`）

已证：BBR-25 匿名 admin JWT（phase15）；BBR-27 `caiji/xianyu` URL 由请求参数控制、可 DNS 重绑定（phase17）；phase28 `caiji/xianyu` 对 `httpbin.org/brotli` 200 采集成功、伪 `Content-Encoding: br` 头 + 明文体 500（确实按头解压）。

**未知（必须源码 + lockfile，禁止用错误串推断版本）**：

| 问题 | 当前状态 |
|---|---|
| 客户端是 node-fetch / Undici（全局 fetch）/ axios / got / superagent / 其它 | **UNKNOWN（2026-12-19 更新：强线索指向 node-fetch v2.x）**——phase17 错误串 `network timeout at: <url>`（v2 `timeout` 选项专属，v3 已移除）+ `request to <url> failed, reason: …` 与 node-fetch 2.6.7 源码逐字一致；且 v2 在响应 `Content-Encoding: br` 时同样走 `zlib.createBrotliDecompress()` 流式解压（不因默认 `Accept-Encoding: gzip,deflate` 而不解 br）。精确版本仍以 lockfile/源码为准，详见 `client_path_matrix.md` §5、`phase34a/` |
| 解压 API 是流式 `createBrotliDecompress` 还是批量 `brotliDecompress(Sync)` | **UNKNOWN** |
| 是否还有其它 Brotli 解压调用点（上传、导入、缓存、WS 等） | **UNKNOWN** |
| URL / 响应头 / 响应正文能否由外部影响 | URL：**能**（请求参数）；响应头/正文：**能**（攻击者选定外部服务器） |
| 触发是否稳定（同一 URL 每次触发、消息/通知路径是否也触发） | 仅知 caiji 每次请求会抓取；其它触发点 **UNKNOWN** |

---

## 3. 第三部分：运行环境（`runtime_profile.json`，全部 UNKNOWN）

需要：Node 精确版本与发行版补丁；Brotli 实现与修复状态（**`process.versions.brotli` 不能单独作补丁判据**：发行版/上游回移可能不改版本串；必须用 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 常量 + 包 changelog + 动态库版本交叉验证）；二进制架构/构建类型（PIE、是否官方构建、是否动态链接系统 libbrotli）；线程池与进程配置；Node 进程 UID/GID、Capabilities、Seccomp、NoNewPrivs、cgroup、namespace；systemd/PM2/容器重启配置。采集命令见 `phase32a/runtime_requirements.md` A–D。

---

## 4. 第四部分：本地隔离复现（**未执行**，触发条件未满足）

仅在拿到目标真实 Node 版本、依赖版本、调用路径后启动；当前不建环境（避免用错误版本得出可迁移性错误的结论）。

设计（届时执行）：

1. 可销毁本地 Debian 11 环境（VM/容器），装目标同版本 Node（官方构建 or 同发行版包，按快照）。
2. 复现真实调用路径：一个最小 HTTP 服务，用与目标**相同客户端库/版本**去 `fetch` 一个本地恶意 Brotli 响应服务器（只在本机回环）。
3. 无害本地标记：payload 只执行 `id` 或写本地临时标记文件，验证执行上下文（uid/gid/容器身份）；不连外网、不持久化。
4. 对照：同版本修复构建（22.23.4/24.22.1/26.12.1 或回移补丁）确认拒绝（`-17`）。
5. 记录：是否命中、平均尝试次数、socket fd 依赖、重启/重连需求、进程身份。
6. 禁止：对生产目标发恶意 Brotli；生产反连；持久化。

---

## 5. 第五部分：结论

**选 C**（见 §0）。phase31 的"仅 DoS"下调为"**未定**"；BBR 的候选链恢复为：`BBR-25 → caiji/xianyu → CVE-2026-111497（响应解压）→ 应用进程代码执行 → [33-B 内核提权] → 宿主 root`，其中第 3 段为**条件成立**（架构可行、公开复现），第 4–5 段待 33-B。

## 6. 本轮动作与副作用

- 对目标：0 请求；未发任何 Brotli 数据；未做任何写/提权。
- 外部：仅公开资料检索（Imperva/ELLIO/Node 官方报道、CVE 百科、Debian/腾讯云安全通告）；WebFetch 对部分站点不可用，采用检索摘要核对，事实以上游公告与多源一致为准。
- 产物：`phase33a/REPORT.md`、`findings.json`、`runtime_profile.json`、`client_path_matrix.md`。

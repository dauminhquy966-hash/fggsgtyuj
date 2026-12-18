# 阶段三十一（bbr 专线）：Node2Shell（CVE-2026-111497）原理/适用性判定 + 逐链缺口→CVE→前提可造性

- 日期：2026-12-18 18:18–18:35（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`，单线程，间隔 1.5s
- 本轮线上请求：6 次（phase31 首段 4 次畸形 JSON 指纹 + 本段 2 次 `caiji/jiaoyiyou`），全部只读
- 前置：`phase27/REPORT_p27.md`（body-parser 415）、`phase28/REPORT_p28.md`（caiji 解 br）、`ROOT_CHAIN_INVENTORY_BBR.md` §6

---

## 0. 结论

1. **Node2Shell 在目标上不构成 root 链，且不是"看一眼版本不符就排除"——是把两条消费路径和公开 PoC 的实测结果逐条对完后的结论**：
   - **请求体路径（`Content-Encoding: br`）**：phase27 实测 `415 unsupported content encoding "br"`，目标跑 Express 4 + body-parser 1.x，**没有 br 解压代码**。该前提是服务端代码/依赖决定的，**外部无法创造**（要 body-parser 2.x / Express 5 才解 br）。
   - **响应体路径（SSRF 客户端解压）**：phase28 实测 `caiji/xianyu` 对 `httpbin.org/brotli` 成功解压，**功能可达**；但公开 PoC 的矩阵里，**所有 HTTP 客户端解压场景（内置 fetch / Undici / Axios / node-fetch / Got / SuperAgent / decompress-response / Next.js）在 v24.22.0 上都只到 crash/DoS（"Service unavailable, twice"），没有一个 RCE**。公开的 3 个 RCE profile 全部依赖实验室固定条件（non-PIE 的 Node 二进制、bookworm 用户态、`UV_THREADPOOL_SIZE=1`、单 libuv worker、固定 fd 19、精确的 app 调用序列、带 supervisor 重启、ASLR 猜中）——**这些条件没有一个是外部能创造的**。
   - **交付前提也不成立**：响应体路径要目标去抓一个"返回任意字节 + `Content-Encoding: br`"的自控 origin。自有 VPS `104.248.156.75` 在 phase17/20 已实测**目标侧不可达**（15–17s timeout）；httpbin 能设 CE 头但 body 固定 JSON，`/base64` 能给任意 body 但设不了 CE 头。**当前没有可用交付宿主**。
2. **顺带修正一条旧记录**：`POST /api/caiji/jiaoyiyou` 后端**不存在**（`404 Cannot POST /api/caiji/jiaoyiyou`，2 次）。bundle 里有前端调用，phase17 把它列成受影响入口是错的；br 解压的 SSRF 入口实际只有 `/api/caiji/xianyu`（同族 `/api/order/upload-remote-image` 未复测，同一套 fetch）。
3. **Node 版本线索**：phase31 首段的 4 条畸形 JSON 报错（`Expected property name or '}' in JSON at position 1` / `Expected ',' or '}' after property value in JSON at position 6` / `Unexpected non-whitespace character after JSON at position 31` / `Unexpected token '}', "{"a":}" is not valid JSON`）是 V8 ≥ 11.3（Node ≥ 20）的 JSON 报错消息集 → **Node ≥ 20**，不是 18.x。无法再锁到 20/22/24 的小版本；即便命中未修区间，结果也只是 DoS/crash，不是 root。
4. **逐链缺口→CVE→前提可造性**见 §4：14 条链里，除 nginx 123007/123633（前提不可造：AVX-512/带宽/无 PoC）外，其余 CVE 候选的缺口要么"不可造"，要么循环依赖（需要先有本地执行权）。**0 条可推进到 root 的链；当前不需要再对目标发任何利用流量。**

---

## 1. 本轮探测：`caiji/jiaoyiyou` 后端不存在

| 请求 | 结果 | 判定 |
|---|---|---|
| `POST /api/caiji/jiaoyiyou {"url":"https://httpbin.org/json"}` | **404**，Express 默认页 `Cannot POST /api/caiji/jiaoyiyou` | 路由不存在 |
| `POST /api/caiji/jiaoyiyou {"url":"https://httpbin.org/brotli"}` | **404**，同上 | 路由不存在 |

- bundle 里确有 `I("/api/caiji/jiaoyiyou",{method:"POST",body:JSON.stringify({url:K})})`（前端"交易游"采集按钮），但后端没有该路由。
- 结论：br 解压 SSRF 入口只有 `POST /api/caiji/xianyu`；`/api/order/upload-remote-image` 同套 fetch/守卫（phase16/17），未在本轮复测。
- 证据：`phase31/evidence/p31_jiaoyiyou_br_20261218_182712.json`。

---

## 2. Node2Shell（CVE-2026-111497）原理（据公开补丁与复现资料）

### 2.1 根因（CWE-252 未检查返回值 → CWE-787 越界写）

- 位置：Google Brotli `c/dec/decode.c` 的 `DecodeBlockTypeAndLength()`。当 `max_block_type <= 1`（单块类型，RFC 7932 下块切换非法）时旧代码 `return BROTLI_FALSE`（0），而 `BROTLI_FALSE == BROTLI_DECODER_SUCCESS == 0`，调用方无法把它和"成功/输入不足"区分。
- **safe（流式）路径**：`BROTLI_SAFE(METHOD)` 写的是 `if (!Safe##METHOD) { result = NEEDS_MORE_INPUT; goto saveStateAndReturn; }` → 非法块切换被当成"再给点输入"，状态永远停在 `COMMAND_BEGIN(7)` / `HUFFMAN_CODE_2(20)`，`NEEDS_MORE_INPUT` 死循环 → **100% CPU 卡死**。
- **非 safe（批量）路径**：返回值被直接丢弃 → `block_length[1]` 保持 0 → 紧接着 `--block_length[1]` 无符号下溢到 `0xFFFFFFFF` → 后续按越界块长/距离解码 → 内存破坏。
- 修复（v1.2.1 / 1.1.1 / 1.0.10，上游 commit `0ed4268a`，2026-02-27；Node 22.23.4 / 24.22.1 / 26.12.1 于 2026-10-21 合入）：新增错误码 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH = -17`（原保留槽位），`DecodeBlockTypeAndLength` 及三个 wrapper 返回 `BrotliDecoderErrorCode`，新宏 `BROTLI_SAFE_WITH_STATUS` 把任何非 SUCCESS 状态升级为终止。

### 2.2 触发条件（为什么不是随手一个坏流就能打）

- `BrotliDecoderStateMetablockBegin()` 每个 meta-block 都把 `block_length[0..2]` 重置为 `BROTLI_BLOCK_SIZE_CAP = 2^24`。要在**同一个 meta-block 内**把某个 `block_length[x]` 消耗到 0 且 `num_block_types[x]==1`。
- 公开的可行构造（`cmd-drain` 路线）：用"距离超过 `max_distance` 走静态字典 + transform 34（`OMIT_FIRST_4`，前后缀都空）"让每条命令**输出 0 字节、MLEN 不减少**，同时仍然扣减 `block_length[1]`/`[2]`；`2^24` 条命令 × 11 bit ≈ **23,068,672 字节** 的流才能耗尽一次。
- 已公开的短触发：
  - **8 字节 DoS**：`42 00 80 08 01 00 20 82`（`NBLTYPESD=2` + 构造的距离块长树 → 停在 state=20 无限 `NEEDS_MORE_INPUT`）；
  - **13 字节 CVE 条件触发**：`90 00 40 04 01 00 40 04 05 01 01 40 00`（`block_length[1]=1`，1 条命令后归零 → `DecodeCommandBlockSwitch` → 旧版误判 NEEDS_MORE_INPUT）；
  - **23MB 耗尽流**（assetnote/node2shell、nuclei 模板）：PREFIX `8b000046a440861f6aaf2f0409414a104902a57a74f8fdaf473dea518f7ad4a31e` + 2,097,151 × `f5a8473dea518f7ad4a31e` + SUFFIX `528fe207` + `20`×65 + `03`。

### 2.3 公开 PoC 实测结果矩阵（决定"能不能到 RCE"的关键）

| 场景 | 运行时 | 结果 |
|---|---|---|
| Express 5.3.0 + body-parser 2.4.0 请求体 br | Node v24.22.0，固定 profile | **RCE 已验证**（覆盖返回地址 → ROP → dup2 到请求 socket → `/usr/bin/id`；ASLR 猜错则用同漏洞 crash 原语 + supervisor 重启重来，最多 16 次） |
| 内置 fetch worker / 直接 worker record transform | Node v24.9.0，固定 profile + callback | **RCE 已验证**（需 Bash `/dev/tcp` + 回调端口 + 新随机 token） |
| stock async `node:zlib`（`createBrotliDecompress`） | v20.19.5(EOL) / 22.23.3 / 24.9.0 / 24.22.0 / 26.12.0 | **DoS/crash（SIGSEGV exit 139）**，"Service unavailable, twice" |
| HTTP 客户端解压矩阵：内置 fetch / Undici 8.12.3 / Axios 1.20.0 / node-fetch 3.3.2 / Got 16.1.0 / SuperAgent 10.4.1 / decompress-response 10.0.0 / Next.js 16.4.2 fetch 路由 | v24.22.0 | **全部 DoS/crash**，无 RCE |
| NestJS 12.2.0 / Koa 3.2.1+koa-bodyparser（请求体） | v24.22.0 | DoS/crash |
| 独立 C 级分析（lesterlam/node2shell lab） | brotli 1.2.0 直接调 C API | 流式输入缓冲 OOB 写只到 state 偏移 99（`ringbuffer` 指针在 136，**测到未被改写**）→ 该路径**无指针控制→无 RCE**，残留原语是"受控偏移的堆写"；另一支是永久自旋 DoS |

> 结论：**RCE 只在"请求体 br 解压 + 非 PIE 二进制 + bookworm + `UV_THREADPOOL_SIZE=1` + 单 worker + 精确 app 序列 + supervisor 重启 + ASLR 运气"这一组固定实验室条件里成立**；HTTP 客户端解压（目标唯一可达的路径）在公开矩阵里**只有 crash/DoS**。

### 2.4 检测/版本判据（公开）

- 补丁版 Node：`node -p "require('zlib').constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH||'VULNERABLE'"` → `-17` 为已修。
- 远程差分探测（nuclei 模板，assetnote）：靠"合法 br / 畸形 br / 不支持编码"三类控制响应学基线，再发 23MB 耗尽流比"探针响应是否落回合法类"。**需要目标直接接受请求体 br**，且会传 23MB 流量——对目标不适用（415）且属放大动作。

---

## 3. 对目标的两条路径逐条判定

| 路径 | 目标现状 | 前提能否创造 | 判定 |
|---|---|---|---|
| A. 请求体 `Content-Encoding: br` | `415 unsupported content encoding "br"`（phase27）；Express 4 + body-parser 1.x，**无 br 解压** | **否**：解 br 是 body-parser 2.x/Express 5 才有的能力，外部改不了服务端依赖 | 结构上不可达，排除 |
| B. SSRF 响应体 br 解压 | `caiji/xianyu` 对 `httpbin.org/brotli` 200 采集成功（phase28）；伪 CE 头+明文 500（确实按头解压）；错误串 `network timeout at:` 符合 node-fetch 家族 → `zlib.createBrotliDecompress` 流式 safe 路径 | ① 功能可达 ✓；② **交付宿主 ✗**：需"任意 body + CE: br"且目标可达；VPS 目标侧不可达、httpbin 不能同时给 body 与 CE；③ **RCE 前提 ✗**：non-PIE / `UV_THREADPOOL_SIZE=1` / 单 worker / fd 19 / supervisor / ASLR 全部外部不可造 | 最多 crash/DoS，**不是 root**；不执行 |
| C. 版本命中 | Node ≥ 20（V8 ≥ 11.3 JSON 报错集）；精确小版本不可远程锁定 | 无法远程确认；命中未修区间也只是 B 的结果 | 不改变结论 |

- 为什么不去发 8 字节/23MB 触发做"补丁 oracle"：① 目标走的是流式 safe 路径，命中即 `NEEDS_MORE_INPUT` 自旋，**线程/事件循环卡死不可回滚**（要重启进程）；② 当前没有交付宿主；③ 即便证实未修，也只能得到 DoS，不是 root，且会触发封 IP。**不做。**

---

## 4. 逐链缺口 → CVE → 前提可造性总表（14 条）

| 链 | 缺什么（精确） | 对应 CVE/技术 | 漏洞原理一句话 | 前提现状 | 前提能否创造 | 结论 |
|---|---|---|---|---|---|---|
| #1 meeting-app 打包命令拼接 | 打包环境就绪 + 命令拼接点 | 无 CVE（自定义代码） | — | 恒"打包环境未就绪"，55 组配置字段全无感（phase20） | 否（门禁在服务端本地环境/源码层） | 关 |
| #2 上传→可控文件名/路径 | 可控文件名或路径原语 | 无 CVE | — | 文件名服务端随机；路径穿越全 404/400 | 否 | 关 |
| #3 SSRF→内网→RCE | 带 Authorization/可控 body 的 SSRF，或内网未授权 RCE 服务 | 内网仅 22/80/443/3000/3306；3000 同应用、3306 非 HTTP | — | 仅 GET、无自定义头、只回显 title 等 | 否（入口固定） | 关 |
| #3b SSRF 客户端 br 解压（新增细分） | 见 §3 路径 B | **CVE-2026-111497** | Brotli 非法块切换被当成 NEEDS_MORE_INPUT / 批量路径下溢 | 功能可达；交付宿主 ✗；RCE 前提 ✗ | 否（§3） | **仅 DoS，不是 root** |
| #4 Web Push 盲 POST-SSRF | 内网 HTTPS 目标 + 回读 | 无 | — | 盲、仅 HTTPS | 否 | 关 |
| #5 SQLi→写文件→执行 | 注入点本身 | MariaDB QVD-2026-48306（需已认证 DB 用户） | GRANT 相关，需 SQL 会话 | 9 端点×7 类 payload 阴性；3306 仅回环 | 否（无 SQL 客户端原语） | 关 |
| #6 命令注入参数点 | 执行类参数点 | 无 | — | 枚举 2000+ 无命中；时间盲测无延迟 | 否 | 关 |
| #7 原型链污染→RCE | 污染点 | 无 | — | phase6/25 阴性 | 否 | 关 |
| #8 settings/配置→执行/出站 | 消费点 | 无 | — | 40 键无 build/命令键；写入后 16s 0 出站 | 否 | 关 |
| #9 主机侧 nginx RCE | 未认证 nginx RCE | **CVE-2026-123007**（HTTP/2 流控 `send_window` 无符号下溢→堆越界读写→RCE） | 流控窗口计算下溢，堆写 | HTTP/2+TLS+直连+64 位 ✓；版本几乎必在 1.9.5–1.31.8；**CPU 需 AVX-512 EVEX memcpy、需 ~128GB/连接 + ≥300Mbps**；Wiz 未公开 PoC | **否**（CPU/带宽/无 PoC 均不可造） | 理论存在，不可执行 |
| #9 | 同上 | **CVE-2026-123633**（HTTP/2 反代 UAF） | 反代路径 UAF | 反代 ✓；需 nginx ≥1.19.7（1.18.0 不命中，版本未知）；需 worker_connections 将满；无公开 PoC | 理论可造"连接将满"但属 DoS 动作 + 版本未知 + 无 PoC | 关 |
| #9 | 同上 | CVE-2026-42945（rewrite 堆溢出） | `rewrite ... ?` + 未命名捕获 | bullseye 已在 u6 修复；配置不可见 | 否 | 关 |
| #9 | 同上 | 其余 nginx 配置类 CVE | 各自需特定指令 | 配置不可见 | 否 | 关 |
| #9 | 同上 | OpenSSH 8.4p1 u7 各 CVE | — | 无服务端未认证 RCE（123158 仅 musl；35386 客户端） | — | 关 |
| #10 本机其它服务 | 3306 外部不可达 | MariaDB RCE（同上） | — | 公网只 22/80/443 | 否 | 关 |
| #11 docker.sock→宿主 root | 先有 node 执行权 + socket 可写 | CVE-2026-34040 / 17106 / runc 31133/52565/52881 | 需 API/socket 或容器内执行 | 2375/2376 关闭；无其它容器 | 否（循环依赖） | 关 |
| #12 sudo/cron/systemd | 先有 shell | sudo CVE-2025-32463（1.9.14–1.9.17）；Debian 1.9.5p2 不适用 | — | 黑盒不可见 | 否（循环） | 关 |
| #13 内核 LPE | 先有本地执行 | CVE-2026-31431（已修 5.10.251-3）/ 43499（已修 5.10.262-1）/ **64564 SCTPhantom**（无 bullseye 修复，需 SCTP）/ **145930 Dirty Wrap**（无 bullseye 修复）/ 98432（远程触发有争议） | 各自内核 UAF/越界 | 无本地执行权 | 否（循环） | 关 |
| #14 容器逃逸 | 先有容器内执行 | 同 #11/#13 | — | 运行态未知 | 否（循环） | 关 |

**汇总**：14 条链中，唯一"外部可达且有公开 CVE"的两条（#9 nginx、#3b Node2Shell-fetch）都卡在**不可造的前提**上：前者缺 AVX-512 CPU/128GB 流量/公开 PoC，后者缺请求体 br 解压能力（415）、缺交付宿主、缺非 PIE/`UV_THREADPOOL_SIZE=1`/supervisor 等 RCE 固定条件。其余 12 条没有可套的 CVE，或纯属后渗透循环依赖。**没有任何一条能在当前黑盒面下推进到 root。**

---

## 5. 副作用与证据

- 副作用：无写入。6 次只读请求（4 次畸形 JSON 登录、2 次 jiaoyiyou 404）；未上传、未改配置、未发任何触发流。
- 证据：`phase31/evidence/p31_json_err_20261218_181859.json`、`phase31/evidence/p31_jiaoyiyou_br_20261218_182712.json`。
- 外部资料：`lesterlam/node2shell` lab notes、`cvereports.com/reports/CVE-2026-111497`、`dimasma0305/CVE-2026-111497-POC` README、`syrex1013/CVE-2026-111497-node2shell` README、nuclei 模板 `CVE-2026-111497.yaml`、`johal.in`/`kdpisda.in` 补丁分析、`net.njfu.edu.cn` 预警。

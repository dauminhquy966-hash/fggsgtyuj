# PHASE37-A — 文档同步修订收口 + Node2Shell 同版本同路径隔离验证（Node 20.19.5 官方 x64 + node-fetch 2.6.7 流式 br）

- 日期：2026-12-19 02:05–02:35（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线
- 本轮对目标：**2 次可达性探测**（02:19，经 Clash `http://127.0.0.1:7897`：HTTP :80 → **502** 11.65s；HTTPS :443 → **000** 10.32s），**0 个完成请求**；未发任何 Brotli 流、未执行任何利用、无写操作。
- 隔离实验：**仅本机回环 127.0.0.1**（攻击端 `127.0.0.1:18431`，受害服务 `127.0.0.1:0` 临时端口），零外部目标流量。
- 输入：`phase37a/syncfix_docs.py`（旧文档就地修订，已执行）、`phase36a/REPORT.md`（node-fetch 2.6.7 源码对照、linux-x64 ELF）、`phase33a/REPORT.md` §4 设计、`phase31/REPORT_p31.md` §2.2 触发流形状、`phase35a/`（版本窗口）。

---

## 0. 结论（三档分开写，禁止互相替代）

| 档位 | 本轮之后判定 | 本轮新增依据 | 仍缺 |
|---|---|---|---|
| **① 内存损坏（版本 + 路径）** | **成立（版本 + 路径层面），且本轮在「同版本 + 同库 + 同流式 API」上复现了补丁行为差异**；仍未在目标执行 | 官方 Node **20.19.5 win-x64** + **node-fetch 2.6.7** + 与 `caiji/xianyu` 同构的最小 HTTP 服务（`fetch → body.pipe(createBrotliDecompress()) → 读流 → 200/500`）：23MB 块长耗尽流（drain23m）**3/3** 被 20.19.5 **静默接受**（HTTP 200、输出 66 字节、`sha256=e2144b54…`），22.23.4 **3/3** 以 `ERR__ERROR_FORMAT_BLOCK_SWITCH`（errno **-17**）拒绝 → 同一输入、同一客户端库、同一流式解压 API，仅 Node 版本不同，结果相反。运行时 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`：20.19.5 **ABSENT**（brotli 1.1.0），22.23.4 **-17** | 未在目标发任何触发流；目标不可达（02:19 复核 502/000）；未观察到崩溃/OOB/内存破坏（见下） |
| **② 代码执行** | **UNVERIFIED**（本轮未做、未演示） | 本轮实验**未出现** crash / OOB / 自旋 / 代码执行；公开 PoC 只覆盖 24.22.0 其它宿主；本轮只做「同版本 + 同库 + 同流式路径」的**解码器行为差分**，不涉及偏移/ROP | 目标路径内存破坏原语未构造；linux-x64 官方构建运行时未执行（本机无 Docker/WSL/QEMU）；目标架构/构建类型/线程池/身份 UNKNOWN |
| **③ 稳定执行** | **不成立**（无变化） | 本轮无任何执行结果可谈稳定性 | 同 phase36a |

**一句话**：同版本同路径隔离验证**已完成到「补丁行为差分」这一层**——`Node 20.19.5 + node-fetch 2.6.7 + 流式 createBrotliDecompress` 会接受修复版以 `-17` 拒绝的非法块切换流，证明目标那条链在**版本、库、解压 API 三个维度同时匹配**时确实走进有缺陷的解码器分支；但「从接受非法流到内存破坏/代码执行」没有在本环境复现，目标运行态仍全部 UNKNOWN。

**本轮同时纠正的两个预期**（防止把公开描述当成本地事实）：
1. phase31 记录的两个短触发（8 字节 `4200800801002082`、13 字节 `90004004010040040501014000`）在 Node 的 `zlib` 路径上**没有**产生任何版本差分：20.19.5 与 22.23.4 都是 `Z_BUF_ERROR`（`unexpected end of file`，errno -5），直接 `brotliDecompressSync` / `createBrotliDecompress` 亦然；保持连接不结束时两者都只是 15s `body-timeout`，CPU 0.33–0.48s（无自旋）。**不能把这两个短流当补丁 oracle。**
2. 真正产生稳定差分的是 **23MB 块长耗尽流（drain23m）**：这是当前唯一在本地验证过的「同一路径上 vulnerable vs fixed」行为 oracle（见 §2）。它对目标是**利用相邻的主动载荷**，未对生产发送，也不应发送（§3.2 第 10 条）。

---

## 1. 隔离环境与匹配维度

| 目标维度（黑盒已知/推断） | 本轮隔离环境 | 匹配度 |
|---|---|---|
| Node **20.19.5–20.20.2**（phase35a 黑盒锁定） | 官方 **v20.19.5 win-x64**（`nodejs.org/dist/v20.19.5/node-v20.19.5-win-x64.zip`，29,893,678 B，sha256 `c4815952…5695` 与官方 `SHASUMS256.txt` 一致；`node.exe` sha256 `e6ff5f7f…e17a`）；`process.versions`: node 20.19.5 / brotli **1.1.0** / zlib 1.3.1-470d3a2 / v8 11.3；`BLOCK_SWITCH=ABSENT` | **版本精确匹配**（窗口下界；20.x 全系同一 brotli 1.1.0 且常量 ABSENT，phase35a/36a） |
| **node-fetch v2**（phase17/34a/36a） | **node-fetch 2.6.7**（`lib/index.js` sha256 `5010821f…5d68`，与 `phase36a/evidence/node_fetch_2.6.7_index.js` **逐字节一致**；依赖 whatwg-url 5.0.0） | **精确匹配** |
| **流式解压路径**（phase28/36a） | `nf_victim.js`：最小 HTTP 服务 `POST /api/caiji/xianyu {url}` → `fetch(url,{timeout:15000})` → node-fetch 内部 `codings=='br'` 分支 `body.pipe(zlib.createBrotliDecompress())` → 消费响应体 → 成功 200 `{code:0}` / 失败 500（与 phase28 目标观测同构）；`nf_attacker.js`：回环攻击端，`Content-Encoding: br` + 五类负载 | **路径同构**（不是完整 Express 4 应用；只替换了 caiji 处理函数） |
| **架构 / 构建类型**（目标 UNKNOWN；phase36a 官方 linux-x64 ELF：`ET_EXEC` 非 PIE、静态内嵌 brotli） | 实际执行的是**官方 win-x64 构建**（PE x64）；linux-x64 官方构建仅静态 ELF 结论（phase36a），**未在本机执行**（无 Docker/VirtualBox，WSL 被安全策略拦截，无 qemu） | **架构 x64 匹配；平台/二进制格式不匹配**；构建类型（官方构建、静态 brotli）一致，PIE/偏移不可迁移 |
| 已修对照 | 系统 **Node 22.23.4 win-x64**（brotli 1.1.0，`BLOCK_SWITCH=-17`） | 已修对照 |

下载校验：`phase37a/evidence/environment.json`（zip/node.exe/node-fetch 哈希、whatwg-url 版本、系统 Node 版本、负载字节数、02:19 可达性记录）。

---

## 2. 实验结果（`evidence/lab_results.json`，脚本 `lab/run_lab.py` + `nf_attacker.js` + `nf_victim.js` + `nf_direct.js`）

### 2.1 运行时探针

| 构建 | `process.versions.brotli` | `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` |
|---|---|---|
| 20.19.5-win-x64-official | 1.1.0 | **ABSENT** |
| 22.23.4-win-x64-system | 1.1.0 | **-17** |

### 2.2 走 node-fetch 2.6.7 + 流式 br 的目标同构路径（`nf_victim.js`，每次一个全新进程）

| 负载 | 20.19.5 结果 | 22.23.4 结果 | 差分 |
|---|---|---|---|
| `valid`（合法 br，2816 B 明文） | 200，解码 2816 B，sha256 `ffd24a79…2d12` | 同左 | 无（功能基线一致） |
| `fake-br`（`Content-Encoding: br` + 明文） | FetchError `Decompression failed` → 500 | 同左 | 无（与 phase28 目标 500 同构） |
| `trigger8`（8 B 公开短流，流结束） | FetchError `unexpected end of file`（-5） | 同左 | **无** |
| `trigger13`（13 B 公开短流，流结束） | FetchError `unexpected end of file`（-5） | 同左 | **无** |
| `trigger8-hold` / `trigger13-hold`（短流 + chunked 不结束） | 15.0s `body-timeout`，CPU 0.33 / 0.48s | 15.0s `body-timeout`，CPU 0.23 / 0.23s | **无自旋**（CPU 远低于 1 核 ×15s） |
| **`drain23m`**（23,068,764 B 块长耗尽流，×3） | **3/3：200 `{code:0}`，输出 66 B（`{}` + 空格），sha256 `e2144b54…6519`，~0.69s，CPU ~1.03–1.09s** | **3/3：FetchError `Decompression failed`，`errno -17` `ERR__ERROR_FORMAT_BLOCK_SWITCH`，~0.65s** | **有，且稳定** |

### 2.3 直接 `node:zlib` 对照（非目标路径，仅用于定位差异层）

| 调用 | 负载 | 20.19.5 | 22.23.4 |
|---|---|---|---|
| `brotliDecompressSync` | trigger13 / trigger8 | `Z_BUF_ERROR` -5 | `Z_BUF_ERROR` -5 |
| `createBrotliDecompress` | trigger13 / trigger8 | `Z_BUF_ERROR` -5 | `Z_BUF_ERROR` -5 |
| `brotliDecompressSync` | **drain23m** | **ok，输出 66 B**（`{}` + 空格），~0.56s | **`ERR__ERROR_FORMAT_BLOCK_SWITCH` -17**，~0.55s |
| `createBrotliDecompress` | **drain23m** | **ok，输出 66 B**，~0.59s | **-17**，~0.53s |

- 差分只出现在 `drain23m`：说明它确实走到了 `DecodeBlockTypeAndLength` 的非法块切换分支；20.19.5 的旧代码把该失败当成功继续，22.23.4 的修复把它升级为 `-17` 终止。
- 8 B / 13 B 两个短流在 Node 20.19.5 的 bundled brotli 1.1.0 上**没有**复现 phase31 文档描述的「state=20 死循环」或「DecodeCommandBlockSwitch 误判」，两者都在 15ms 内以 `Z_BUF_ERROR` 结束——可能是字节形状/分块方式与公开 PoC 不同，也可能是该描述针对的是另一调用方式。**以本地实测为准，不把 phase31 的短流描述当已验证事实。**

---

## 3. 解读与边界

### 3.1 本轮证明了什么 / 没证明什么

- **证明**：`Node 20.19.5`（官方 x64 构建）+ `node-fetch 2.6.7` + `body.pipe(zlib.createBrotliDecompress())` 这条与目标 `caiji/xianyu` 同构的路径，对同一恶意 Brotli 流给出与修复版相反的结果（接受并输出 66 B vs `-17` 拒绝），且 3/3 稳定。**版本、库、流式 API 三个维度同时匹配时，目标路径确实会进入有缺陷的块切换处理分支。**
- **没证明**：① 内存破坏（未 crash、未观察到 OOB/堆写）；② 代码执行（未构造偏移/ROP，也未尝试）；③ 目标主机上任何运行事实；④ linux-x64 运行时行为（只做了静态 ELF 解析，未执行）。
- **没证明不等于不存在**：本轮负载只覆盖公开的 `drain23m` 与两个短流；公开复现（Imperva/ELLIO）用的是版本特定偏移 + 多次尝试，且都在 24.22.0。20.x 的内存破坏原语是否存在、是否需要不同负载形状，本轮没有结论。

### 3.2 对目标的操作含义

1. `drain23m` 是**目前唯一本地验证过的同路径行为 oracle**（vulnerable：200 + 66 B；fixed：500 + `-17`）。但它是利用相邻的主动载荷（约 23MB、会使目标执行非法块切换路径），**禁止对生产发送**；且目标当前不可达（02:19 复核 502/000）。
2. 即使目标恢复可达，也只在获得操作者按红线 §3.2 第 9 条明确批准后才可讨论；本轮不提议、不执行。
3. 8 B / 13 B 短流不可用作 oracle（两版本行为相同），不要再基于它们设计远程探测。

### 3.3 限制

- 平台差异：执行的是 win-x64 PE，不是 linux-x64 ELF；解码器 C 源码同一份，但内存布局、分配器、fd/线程池行为不同 → **偏移、fd、堆布局结论不可迁移**。
- 未在 linux-x64 运行：本机无 Docker/VirtualBox，WSL 被安全策略拦截，无 qemu；`phase36a` 的 linux-x64 ELF 静态结论（`ET_EXEC` 非 PIE、静态 brotli）仍是静态属性，不是运行事实。
- 单机单次环境：Windows 10 x64、ASLR 开；每个用例独立子进程；未做多次重复的统计（除 drain23m ×3）。
- 目标运行态（精确版本、是否官方构建、架构、PIE、线程池、UID/容器、重启策略、内核）**全部 UNKNOWN**，与本轮结果无关。

---

## 4. 文档同步修订（phase37a 前半段，已由 `syncfix_docs.py` 执行）

- `ROOT_CHAIN_INVENTORY_BBR.md`：§6 导语、§6.3（SCTPhantom 自 5.10.272-1 已修；Dirty Wrap 5.10.275-1 未修；98432 已修）、§6.4（Node 锁定 20.19.5–20.20.2）、§6.8、§6.9/§6.10（标历史）、§七（#3b/#9/#13）就地改写并标【已修订】；追加 §6.16。
- `recon_20261217/HANDOVER_BBR.md`：阶段三十三B/三十四A/三十四B 行标注【历史结论】并修正 SCTPhantom 表述；顶部加 2026-12-19 注。
- `phase34b/kernel_patch_status.json`、`phase34b/REPORT.md`、`phase33b/runtime_snapshot.json`：SCTPhantom 勘误与运行态声明。
- `phase36a/36b` 的 REPORT.md / findings.json：加入「运行态事实声明」。
- 本轮收口：§6.16 第二条改写为实际实验结果；`HANDOVER_BBR.md` 追加阶段三十七A 行；`HANDOVER_BBR_20261219.md` 更新 §2.3/§2.5/§2.6/§5。

---

## 5. 产物与副作用

- 对目标：2 次可达性探测（02:19，502/000），0 个完成请求，0 触发流，0 写。
- 外部：nodejs.org（win-x64 zip 29.9MB + SHASUMS256，经 Clash）；npm registry（node-fetch 2.6.7 + whatwg-url 5.0.0，经 Clash）；其余全部本机回环。
- 产物：`phase37a/REPORT.md`、`findings.json`、`evidence/lab_results.json`、`evidence/environment.json`、`lab/nf_attacker.js`、`lab/nf_victim.js`、`lab/nf_direct.js`、`lab/run_lab.py`、`syncfix_docs.py`；`lab/dl/` 与 `lab/node-v20.19.5-win-x64/` 为本地二进制，**不入仓库**（仓库只留哈希与结果）。

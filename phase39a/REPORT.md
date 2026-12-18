# PHASE39-A — 只读运行态快照采集包（给授权方）+ 目标可达性状态记录

- 日期：2026-12-19 02:52–03:00（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线；**本轮对目标 0 个请求**。
- 背景：phase37a/38a 已把「同版本 + 同库 + 同流式路径」验证做到补丁行为差分（win-x64 + linux-x64）；三档判定仍为 ①内存损坏（版本+路径）成立 ②代码执行 UNVERIFIED ③稳定执行不成立。剩余缺口全部是**目标主机运行态事实**，只能由授权方只读快照给出。

## 1. 本轮产物

| 文件 | 作用 |
|---|---|
| `collect_bbr_runtime_snapshot.sh`（工作区根目录，109 行） | 一次性只读采集脚本：A 主机/内核/包/模块 → B Node 进程定位与身份 → C Node 二进制与运行时 → D 容器边界 → E 可选版本行（不导源码）。无写操作、无安装、无重启、无网络；环境变量仅白名单 5 键 |
| `RUNTIME_SNAPSHOT_REQUEST_BBR.md`（工作区根目录） | 给授权方的一页请求：怎么跑、采集什么、不采集什么、回传后如何映射到判定 |
| `phase39a/findings.json` | 结构化记录 |

采集命令合并自：`phase34b/REPORT.md` §5、`phase36b/REPORT.md` §3.3、`phase32a/runtime_requirements.md` A–E、`phase33a/REPORT.md` §3；并补上 phase37a/38a 新增的判据（`ET_EXEC`/`ET_DYN`、`FORMAT_BLOCK_SWITCH` 字符串计数、`UV_THREADPOOL_SIZE`、systemd `Restart`、容器 `RestartPolicy`、二进制 sha256、`dpkg -S`）。

## 2. 判定映射（快照到手即用）

| 读数 | 结论 |
|---|---|
| node ∈ 20.19.5–20.20.2 且 `block_switch=ABSENT` 且 `ET_EXEC` | 版本+路径+构建坐实（与 phase37a/38a 对齐） |
| `block_switch=-17` 或 node ≥ 22.23.4 / 24.22.1 / 26.12.1 | 已修，Node2Shell 关闭 |
| `Uid=0` 且非容器 | RCE = 宿主 root |
| 非 root 非容器 | RCE = 该用户；内核分支看 A 段（Dirty Wrap 条件候选 / SCTPhantom 视包版本） |
| 容器内 | RCE = 容器身份；看 D 段 privileged / docker.sock；内核 LPE 或逃逸 |
| `Restart=always` / 容器 restart policy | 崩溃后能否重试 |
| `uname -r` + 内核包版本 | 套 phase36b 判定树 |

## 3. 目标可达性（本轮未执行复核）

- 02:54 检查 Clash：`127.0.0.1:7897` **端口在监听**（pid 4632，有 ESTABLISHED 连接），但经代理访问 `https://nodejs.org/dist/index.json` **6s 超时（000）** → 代理上游不可用。
- 按红线未走直连，**未对目标发请求**；最近一次成功复核仍为 02:19（HTTP 502 11.65s / HTTPS 000 10.32s）。
- 结论：目标可达性状态无变化；Clash 恢复前无法做单点复核。

## 4. 下一步（按触发条件）

1. 操作者把 `collect_bbr_runtime_snapshot.sh` + `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 转给授权方执行并回传 txt → 按 §2 出判定。
2. Clash 恢复 → 每轮一次单点复核；恢复可达后先跑 `phase35a/p35a_version_oracle.py` + `phase34a/p34a_client_fingerprint.py`（只读，3+ 请求，间隔 1.6s）。
3. 内存破坏原语/偏移研究（仅隔离环境）需操作者明确批准，本轮未做。

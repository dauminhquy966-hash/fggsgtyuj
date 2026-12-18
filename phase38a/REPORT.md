# PHASE38-A — Node2Shell 同版本同路径隔离验证（Linux x64 运行时，官方 Node 20.19.5/22.23.4 linux-x64 + node-fetch 2.6.7）

- 日期：2026-12-19 02:36–02:45（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线；**本轮对目标 0 个请求**（02:43 计划单点复核时 Clash `127.0.0.1:7897` 连接被拒，未走直连；上一轮 02:19 复核为 HTTP 502 / HTTPS 000）。
- 隔离实验环境：**一次性 DigitalOcean droplet `wb-r147`**（id 631477940，sgp1，s-1vcpu-1gb，ubuntu-22-04-x64，公网 `206.189.84.55`），cloud-init 无人值守执行；**只跑本机回环 127.0.0.1 实验，零外部目标流量**；结果经 droplet 临时只读 HTTP :8080 取回后**已删除并验证 404 + 同名计数 0**（`evidence/teardown.json`）。
- 输入：`phase37a/`（win-x64 结果、lab JS 与设计）、`phase33a/` §4 设计、`phase36a/`（linux-x64 ELF 静态结论）。

---

## 0. 结论

**Linux x64 官方构建上的同版本 + 同库 + 同流式路径隔离验证完成，结果与 win-x64 完全一致**：`drain23m`（23,068,764 B 块长耗尽流）经 `node-fetch 2.6.7 → body.pipe(zlib.createBrotliDecompress())` 在 **Node 20.19.5 linux-x64 3/3 被静默接受（HTTP 200、66 B、sha256 `e2144b54…6519`）**，在 **22.23.4 linux-x64 3/3 以 `ERR__ERROR_FORMAT_BLOCK_SWITCH`（-17）拒绝**；合法 br、伪 br、8 B / 13 B 短流、保持连接不结束的行为与 win-x64 一致。**仍未观察到 crash / OOB / 自旋 / 代码执行。**

三档判定（不变）：
1. **内存损坏（版本 + 路径）**：成立，且现有两个平台（win-x64、linux-x64）的官方构建都复现了补丁行为差分。
2. **代码执行**：UNVERIFIED（未构造内存破坏原语/偏移，未演示）。
3. **稳定执行**：不成立（无变化）。

---

## 1. 环境与校验（`evidence/droplet_out/environment.json`）

| 项 | 值 |
|---|---|
| 宿主 | `Linux wb-r147 5.15.0-208-generic #218-Ubuntu x86_64`；Ubuntu 22.04.5 LTS；glibc 2.35；ASLR=2；1 vCPU；进程身份 root（cloud-init） |
| Node 20.19.5 | 官方 `node-v20.19.5-linux-x64.tar.xz`，sha256 `31504673…ac0f`，与官方 `SHASUMS256.txt` 一致；`bin/node` sha256 `8d01d4c5…6c7d`；ELF **`ET_EXEC`（非 PIE）**；brotli **1.1.0**；`BLOCK_SWITCH` **ABSENT** |
| Node 22.23.4（已修对照） | 官方 `node-v22.23.4-linux-x64.tar.xz`，sha256 `1805bcd3…e9ce`，与官方 `SHASUMS256.txt` 一致；`ET_EXEC`；brotli 1.1.0；`BLOCK_SWITCH` **-17** |
| 客户端库 | `node-fetch@2.6.7`（npm，`added 4 packages`），`lib/index.js` sha256 `5010821f…5d68`，与 phase36a evidence / phase37a 一致 |
| 路径 | `POST /api/caiji/xianyu {url}` → `fetch(url,{timeout:15000})` → node-fetch `codings=='br'` 分支 `body.pipe(zlib.createBrotliDecompress())` → 消费响应体 → 200 `{code:0}` / 500；攻击端只绑定 `127.0.0.1:18431` |
| 结果文件 | `lab_results.json` sha256 `834a6faa…1b88`；`run_stdout.txt`、`cloud-init.log`（含两次 `sha256sum -c` → OK） |

## 2. 结果（`evidence/droplet_out/lab_results.json`）

| 负载 | 20.19.5 linux-x64 | 22.23.4 linux-x64 | 差分 |
|---|---|---|---|
| `valid`（合法 br，2816 B） | 200，2816 B，sha256 `ffd24a79…2d12` | 同左 | 无 |
| `fake-br`（br 头 + 明文） | FetchError `Decompression failed` | 同左 | 无 |
| `trigger8` / `trigger13`（流结束） | `unexpected end of file`（Z_BUF_ERROR -5） | 同左 | **无** |
| `trigger8-hold` / `trigger13-hold`（不结束） | 15.0s `body-timeout`，CPU 0.17 / 0.16 s | 15.0s `body-timeout`，CPU 0.21 / 0.20 s | **无自旋** |
| **`drain23m` ×3** | **3/3 200 `{code:0}`，66 B，sha256 `e2144b54…6519`，~1.2 s，CPU ~0.9 s** | **3/3 `Decompression failed`，errno -17 `ERR__ERROR_FORMAT_BLOCK_SWITCH`** | **有，稳定** |
| 直接 `zlib` sync/stream × drain23m | ok，66 B（~0.59 s） | -17（~0.60 s） | 有 |
| 直接 `zlib` sync/stream × trigger8/13 | Z_BUF_ERROR -5 | Z_BUF_ERROR -5 | 无 |

与 win-x64（phase37a）逐项一致：差分只出现在 `drain23m`；8 B / 13 B 短流在 Node 20.19.5 bundled brotli 1.1.0 上既不崩溃也不自旋，**不能作补丁 oracle**。

## 3. 解读与边界

- **补齐的缺口**：此前「linux-x64 运行时未执行、只有静态 ELF 结论」已补上——在官方 linux-x64 构建、ET_EXEC 非 PIE、glibc 2.35、ASLR 开、单 vCPU 的环境里，目标同构路径复现了补丁行为差分。
- **仍未证明**：内存破坏（无 crash/OOB 观测）、代码执行（未构造偏移/ROP）、稳定性；目标主机的 Node 精确版本/构建来源/架构/线程池/进程身份/容器/内核仍全部 UNKNOWN。
- **环境差异**：实验宿主是 Ubuntu 22.04（glibc 2.35、5.15 内核、root），目标推断为 Debian 11（glibc 2.31、5.10 内核、身份 UNKNOWN）；官方 Node 二进制自带静态 brotli，发行版 glibc/内核差异不影响解码器行为，但目标若是发行版打包/自编译 Node 则需另论。
- **未做**：arm64（DO 该账户无 arm64 规格）；内存破坏原语/偏移搜索；对目标的任何主动载荷。`drain23m` 仍是利用相邻的主动载荷，禁止对生产发送。

## 4. 资源与清理

| 项 | 记录 |
|---|---|
| 创建 | 02:38:13（DO API 202），`wb-r147`，tag `wb-temp-r147`，region sgp1，`s-1vcpu-1gb`，`ubuntu-22-04-x64` |
| 完成 | ~02:41 `DONE` 可取（cloud-init 全程约 3 分钟） |
| 删除 | `DELETE /v2/droplets/631477940` → 202；随后 `GET` → **404**，同名计数 **0**，账户 droplet 总数 9（恢复创建前数量）；见 `evidence/teardown.json` |
| 凭据 | DO token 仅从既有文件 `C:/Users/austin/WorkBuddy/2026-12-07-momo/harness/do/.do_token` 读取；**未写入任何报告/证据/仓库**；droplet user_data 不含任何凭据 |

## 5. 产物

- `phase38a/REPORT.md`、`findings.json`
- `phase38a/evidence/droplet_out/{lab_results.json, environment.json, run_stdout.txt, cloud-init.log, DONE}`
- `phase38a/evidence/teardown.json`、`phase38a/droplet.json`
- `phase38a/{do_create.py, do_poll.py, do_teardown.py, lab_linux.sh}`、`phase38a/lab/{nf_attacker.js, nf_victim.js, nf_direct.js, run_lab_linux.py}`
- 同步：`ROOT_CHAIN_INVENTORY_BBR.md` §6.17、`HANDOVER_BBR.md` 阶段三十八A 行、`HANDOVER_BBR_20261219.md` §2.3/§2.5/§2.6/§5。

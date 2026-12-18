# PHASE40-A — Node2Shell 隔离验证 v2：版本窗口上下界（20.19.5 + 20.20.2）与流式负载变体（Linux x64）

- 日期：2026-12-19 03:01–03:08（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线。**本轮对目标 0 个请求**；03:01 Clash 恢复后做过一次单点可达性复核：HTTP :80 → **502**（10.59s）；HTTPS :443 → **000**（10.17s）。
- 隔离环境：一次性 DO droplet `wb-r148`（id 631484782，sgp1，s-1vcpu-1gb，ubuntu-22-04-x64，`159.89.203.8`；Ubuntu 22.04.5 / glibc 2.35 / 5.15 内核 / ASLR=2 / 1 vCPU）；仅回环 `127.0.0.1` 实验；结果取回后已删除并验证（DELETE 204 → 6s 后 GET 404；同名计数 0；`evidence/teardown.json`）。注：tag 标签沿用了 `wb-temp-r147`（脚本替换遗漏，仅标签，删除按 id 与精确名执行）。

## 0. 结论

1. **版本窗口上下界在 linux-x64 上都坐实**：官方 **20.20.2** linux-x64（窗口上界，`ET_EXEC`、brotli 1.1.0、`BLOCK_SWITCH` ABSENT）与 20.19.5 行为一致——`drain23m` 均 **200 / 66 B / sha256 `e2144b54…`**；22.23.4 仍 **-17**。
2. **差分对传输分块与线程池大小不敏感**：`drain23m` 按 1 KB / 16 KB / 256 KB 分块（chunked）投递、`UV_THREADPOOL_SIZE=1` 与 `=8`，20.19.5 与 20.20.2 全部 200/66 B，22.23.4 全部 -17。
3. **截断/加尾变体没有产生崩溃或自旋**：drain 在 25/50/75/99% 与「去掉结束标记」处截断 → 全部 `unexpected end of file`（Z_BUF_ERROR -5），快速返回；drain 后追加 64 字节 0x00 → 仍 200/66 B；8 B / 13 B 短流追加 1/4/16 字节 0x00 → `Decompression failed`（不是 crash）。
4. **47 个用例全部 exit code 0，无 SIGSEGV、无超时、无 100% CPU 自旋**。三档判定不变：①内存损坏（版本+路径）成立（两平台、两界版本、多分块/线程池配置）；②代码执行 UNVERIFIED；③稳定执行不成立。

## 1. 构建校验（`evidence/droplet_out/environment2.json`）

| 构建 | tarball sha256 对官方 SHASUMS256 | ELF | `bin/node` sha256 前缀 | 常量 |
|---|---|---|---|---|
| 20.19.5 linux-x64 | 一致（`31504673…`） | `ET_EXEC` | `8d01d4c5…` | ABSENT |
| **20.20.2 linux-x64** | 一致（`df770b2a…`） | `ET_EXEC` | `62954886…` | **ABSENT** |
| 22.23.4 linux-x64（对照） | 一致（`1805bcd3…`） | `ET_EXEC` | `94efd062…` | -17 |

`node-fetch@2.6.7` `lib/index.js` sha256 `5010821f…5d68`（与前两轮一致）。

## 2. 用例与结果（47 例，`evidence/droplet_out/lab_results2.json`）

| 组 | 用例 | 20.19.5 | 20.20.2 | 22.23.4 |
|---|---|---|---|---|
| 基线 | `valid` / `fake-br` | 200/2816 B；`Decompression failed` | 同左 | 同左 |
| 基线 | `trigger8` / `trigger13` | Z_BUF_ERROR -5 | 同左 | 同左 |
| 基线 | `drain23m` | **200/66 B** | **200/66 B** | **-17** |
| 分块 | `drain-chunk` k=1024 / 16384 / 262144 | 3/3 **200/66 B** | 3/3 **200/66 B** | —（基线已 -17） |
| 截断 | `drain-trunc` 25% / 50% / 75% / 99% / len-1 | 5/5 `unexpected end of file` | 5/5 同左 | — |
| 追加 | `drain-extra`（+64×0x00） | 200/66 B | 200/66 B | — |
| 短流+尾 | `trigger8-tail` / `trigger13-tail` n=1/4/16 | 6/6 `Decompression failed` | 6/6 同左 | 未测 |
| 线程池 | `drain23m` + `UV_THREADPOOL_SIZE=1` / `=8` | 均 200/66 B | — | — |

全部 `exit_code=0`、`timed_out=false`；最长单例 2.08s（1 KB 分块）。

## 3. 解读

- **窗口闭合**：phase35a 黑盒锁定的是 20.19.5–20.20.2；phase37a 测了 win-x64 的 20.19.5，phase38a 测了 linux-x64 的 20.19.5，本轮补上 **linux-x64 的 20.20.2**。窗口内两个已知边界行为一致。
- **鲁棒性**：差分不依赖分块大小或线程池大小，说明目标经 TCP 分块到达、线程池为默认 4 或 1 都不改变「旧版接受 / 新版 -17」的结论。
- **负面结果同样重要**：公开的 drain23m 与两个短流及其截断/加尾变体在 20.x 上**只表现为「静默接受」或普通 zlib 错误**，没有崩溃、OOB 观测或自旋。**没有从这些公开形状衍生出内存破坏原语**；要往代码执行走，需要按 brotli 1.1.0 内部状态机手工构造后续命令流（偏移/堆布局研究），本轮未做。
- 限制：Ubuntu 22.04 / glibc 2.35 / root；目标推断 Debian 11 / glibc 2.31 / 身份 UNKNOWN；arm64 未测。

## 4. 目标可达性（03:01，Clash 已恢复）

- Clash `127.0.0.1:7897`：`https://nodejs.org/dist/index.json` → 200（1.98s），代理可用。
- 单点复核：HTTP :80 → **502**（10.59s）；HTTPS :443 → **000**（10.17s）。状态与 02:19 一致：目标不可达，0 完成请求；未重试、未发任何触发流。

## 5. 产物

- `phase40a/REPORT.md`、`findings.json`
- `phase40a/evidence/droplet_out/{lab_results2.json, environment2.json, run_stdout.txt, cloud-init.log, DONE}`、`evidence/teardown.json`、`droplet.json`
- `phase40a/{do_create.py, do_poll.py, do_teardown.py, lab_linux2.sh}`、`phase40a/lab/{nf_attacker2.js, nf_victim.js, run_lab2_linux.py}`
- 同步：`ROOT_CHAIN_INVENTORY_BBR.md` §6.19、`HANDOVER_BBR.md` 阶段四十A 行、`HANDOVER_BBR_20261219.md` §2.3/§2.5/§2.6/§5。

# PHASE35-A — BBR Node 精确版本指纹定位（黑盒校准）

- 日期：2026-12-19 00:28–01:10（UTC+8）
- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）——仅 bbr 线
- 约束：无源码、无快照；**未向目标发任何请求**（本轮目标经 Clash 仍不可达，00:28 / 01:06 两次复核 HTTP :80 → 代理 502 ~10–12s、HTTPS :443 → TLS EOF）。全部结论来自 **目标已记录的真实响应**（phase17/21/31 证据）+ **本地官方 Node 二进制校准**（22 个版本，离线运行）。

---

## 0. 结论

**目标 Node 版本 = Node 20.x，且落在 `20.19.5 – 20.20.2` 这 5 个补丁版本内（20.19.5 / 20.19.6 / 20.20.0 / 20.20.1 / 20.20.2）。**

- **Node 20 已结束维护**（最后版本 20.20.2，2026-03-24 发布；20.x 无 CVE-2026-111497 修复——修复只落在 22.23.4 / 24.22.1 / 26.12.1）。
- 本地校准：`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 常量在 **全部 20.x 上都不存在**（ABSENT），只有 22.23.4 为 `-17`。
- 因此 **CVE-2026-111497（Node2Shell）的版本条件已满足：目标受影响**。链 `BBR-25 → caiji/xianyu → node-fetch v2 流式 br 解压 → CVE-2026-111497` 从「条件 C」收敛为「**版本命中、待运行态身份与隔离复现**」；仍未对目标执行任何利用，不写「已 RCE」。

---

## 1. 判据一：V8 `JSON.parse` 报错文本（锁定 Node 20.x，排除 18/21/22/24/25/26）

目标真实响应（`POST /api/auth/login` 畸形 JSON，phase31 证据；`POST /api/settings`，phase21 证据）与各版本本地 `JSON.parse` 逐字节对照：

| 输入 | 目标实测 `msg` | Node 20.0.0 / 20.20.2 | Node 21.7.3 / 22.0.0 / 22.23.4 / 24.22.0 / 26.12.0 | Node 18.20.8 |
|---|---|---|---|---|
| `{bad` | `Expected property name or '}' in JSON at position 1` | **完全一致** | 同文本 + ` (line 1 column 2)` | `Unexpected token b in JSON at position 1` |
| `{"a":1` | `Expected ',' or '}' after property value in JSON at position 6` | **完全一致** | + ` (line 1 column 7)` | `Unexpected end of JSON input` |
| `{"account":"a","password":"b"} extra` | `Unexpected non-whitespace character after JSON at position 31` | **完全一致** | + ` (line 1 column 32)` | `Unexpected token e in JSON at position 31` |
| `{"a":}` | `Unexpected token '}', "{\"a\":}" is not valid JSON` | **完全一致** | 完全一致 | `Unexpected token } in JSON at position 5` |

- V8 从 11.8（Node 21）起在 JSON 报错后追加 `(line L column C)`；Node 20（V8 11.3）没有；Node 18（V8 10.2）是旧措辞。
- 目标 4 条响应全部**没有** `(line … column …)` 后缀，且措辞是 V8 11.3 的新格式 → **只能是 Node 20.x**（`20.0.0`–`20.20.2` 全部 41 个版本同格式；已抽测 20.0.0/20.2.0/20.4.0/20.8.0/20.12.0/20.16.0/20.18.0/20.19.0/20.19.3/20.19.4/20.19.5/20.19.6/20.20.0/20.20.2）。
- 该字段由 body-parser 1.x 直接把 `JSON.parse` 的 `err.message` 回显（同应用其它错误串如 `文件上传失败: Unexpected end of form` 也是原样回显，未被改写），因此后缀不会被吞。

## 2. 判据二：llhttp 错误文本（把 20.x 下界推到 20.19.5）

目标真实响应（phase17：`caiji/xianyu` 经 DNS 重绑定抓本机 `:22`/`:3306`，非 HTTP 协议）：
`request to http://…:22/ failed, reason: Parse Error: Expected HTTP/, RTSP/ or ICE/`

本地校准（`http.get` 连一个只回 SSH banner 的本地 socket，捕获 `error.message`）：

| Node 版本 | llhttp | 错误文本 |
|---|---|---|
| 18.20.8 | 6.1.1 | `Parse Error: Expected HTTP/` |
| 20.0.0 – 20.19.0 | 8.1.0 – 8.1.2 | `Parse Error: Expected HTTP/` |
| 20.19.3 / 20.19.4 | 9.2.1 | `Parse Error: Expected HTTP/` |
| **20.19.5** | **9.3.0** | **`Parse Error: Expected HTTP/, RTSP/ or ICE/`** |
| 20.19.6 / 20.20.0 | 9.3.0 | 同上 |
| 20.20.2 | 9.3.1 | 同上 |
| 21.7.3 / 22.0.0 | 9.2.1 | `Parse Error: Expected HTTP/`（但已被判据一排除） |
| 22.23.3 / 22.23.4 / 24.22.0 / 25.9.0 / 26.12.0 | 9.3.1 – 9.4.3 | 同上（已被判据一排除） |

→ 20.x 内 **≥ 20.19.5**（llhttp 9.3.0 首次带长文本）。上界为 20.x 最后版本 **20.20.2**。

## 3. 窗口内为何不能再缩小（20.19.5–20.20.2）

- llhttp 9.3.0 vs 9.3.1：16 类畸形响应（坏 header、坏 Content-Length、坏 chunk、header overflow、坏版本、重复 CL、TE+CL、h2 preface 等）错误文本**完全相同**（`lab/llhttp_compare` 输出）。
- Node 20.19.5→20.20.2 changelog：仅内部依赖/安全修复（undici 6.22→6.24、c-ares、NSS 根证书、V8 小回移、llhttp 9.3.0→9.3.1），**没有**可从 HTTP 错误文本/响应头观测的差异。
- 所以黑盒能给出的最精确结果就是这 5 个补丁版本的区间；要落到单个补丁号需要快照（`node -v`）或运行时代码执行。**对漏洞判定无影响**：5 个版本全属 Node 20（EOL，无修复）。

## 4. 对 Node2Shell 与 root 链的影响

| 项 | 之前（phase33a/34a） | 现在（phase35a） |
|---|---|---|
| Node 版本 | `UNKNOWN`（仅 ≥20） | **20.19.5 – 20.20.2（Node 20.x）** |
| 补丁状态 | `UNKNOWN` | **未修**：Node 20 已于 2026-04 结束维护，修复仅 22.23.4/24.22.1/26.12.1；本地校准 20.x 全部无 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`（-17 只在 22.23.4 出现） |
| 客户端/解压路径 | node-fetch v2.x 流式 `createBrotliDecompress` | 同（phase34a） |
| 版本条件 | 未知 | **满足** |
| 仍缺 | 运行态身份/容器/重启/PIE、隔离复现 | 同；另需目标可达时用 `p35a_version_oracle.py` 做一次 live 复核 |

- 链状态：`BBR-25 匿名 admin JWT → caiji/xianyu URL 可控（BBR-27）→ node-fetch v2 消费恶意 Brotli 响应 → CVE-2026-111497` 的前置**版本门槛已过**；剩下的是：① 目标进程身份（宿主用户/容器 UID 0/宿主 root）与构建（官方 linux-x64 构建按 ELLIO 为非 PIE；未在目标确认）；② 按 phase33a §4 用 **Node 20.19.5–20.20.2 官方 linux-x64 构建 + node-fetch 2.x** 做同版本隔离复现（只回环、只 `id`/本地标记）；③ 之后才谈内核 LPE（phase34b）。
- **未对生产目标发送任何 Brotli 数据、未执行任何利用。**

## 5. 仍为 UNKNOWN 的其它版本

| 组件 | 状态 | 原因 |
|---|---|---|
| Node 精确补丁号（5 选 1） | 20.19.5–20.20.2 区间 | 窗口内无远程可观测差异（§3） |
| node-fetch 精确版本 | 2.x（2.6.x 最可能） | UA 对全 2.x 相同；行为无版本差异 |
| Express / body-parser 精确版本 | Express 4.x / body-parser 1.x | 仅能定大版本（415 on br） |
| nginx 精确版本 | UNKNOWN | 版本隐藏，HTTP/2 SETTINGS 只对到默认值 |
| OpenSSH | `8.4p1-5+deb11u7`（已知） | banner |
| 内核 | UNKNOWN | 无外部泄露（phase34b） |

## 6. 校准方法（可复现）

- `phase35a/lab/fp_battery.js`：JSON.parse 30 个畸形输入 + misc 错误 + llhttp 4 个畸形响应；`fp_llhttp2.js`：llhttp 16 个畸形响应；`exact4.js`：目标 4 条输入。
- 22 个官方 win-x64 构建（nodejs.org/dist，经 Clash 下载后**已删除二进制**，仅保留 `fp_*.json` 结果）：18.20.8、20.0.0、20.2.0、20.4.0、20.8.0、20.12.0、20.16.0、20.18.0、20.19.0、20.19.3、20.19.4、20.19.5、20.19.6、20.20.0、20.20.2、21.7.3、22.0.0、22.23.3、22.23.4、24.22.0、25.9.0、26.12.0。
- V8/llhttp 文本与平台无关（win-x64 与 linux-x64 同源同版本号）；NodeSource Debian 构建同样是官方源码，文本一致。
- 汇总：`phase35a/version_fingerprint_matrix.json`。

## 7. 待目标可达时的一键 live 复核

`phase35a/p35a_version_oracle.py`（3 个请求、间隔 1.6s、只读）：
1. `POST /api/auth/login` raw `{bad` → 期望 `Expected property name or '}' in JSON at position 1`（无 line/column）
2. `POST /api/auth/login` raw `{"a":1` → 期望 `Expected ',' or '}' after property value in JSON at position 6`
3. `POST /api/caiji/xianyu {"url":"http://68f89c4b.7f000001.rbndr.us:22/"}` → 期望 `… reason: Parse Error: Expected HTTP/, RTSP/ or ICE/`
三条全中 → 复现 Node 20.19.5–20.20.2 判定。

## 8. 产物与副作用

- 对目标：本轮 0 个请求（00:28、01:06 两次可达性复核均 502/EOF 后停止）。
- 外部：nodejs.org/dist 下载 22 个官方构建（已删二进制，仅留 JSON 指纹结果）；raw.githubusercontent 读取 Node 20 changelog（已删全文，仅留结论）。
- 产物：`phase35a/REPORT.md`、`findings.json`、`version_fingerprint_matrix.json`、`p35a_version_oracle.py`、`lab/`（脚本 + `fp_*.json` + `exact4_out.txt`）。

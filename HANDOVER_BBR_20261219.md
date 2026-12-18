# HANDOVER — BBR 线交接文档

- 文档日期：2026-12-19 03:10（UTC+8；03:10 更新 phase40a 隔离验证 v2 与 03:01 可达性复核）
- 适用范围：仅 bbr 线 `yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`，香港 bbr 线路）
- 一句话状态：**未拿到 root，未拿到 shell；最强立足点是匿名管理员会话（BBR-25）+ 盲 SSRF（BBR-27）；唯一活跃 root 链卡在「目标路径代码执行未验证 + 运行态/内核快照缺失」；同版本同库同流式路径的隔离验证已在 win-x64 与 linux-x64、窗口上下界（20.19.5/20.20.2）完成到「补丁行为差分」（phase37a/38a/40a，drain23m：旧版 200/66B、22.23.4 -17；未复现 crash/OOB/代码执行）；只读运行态快照采集包已就绪待授权方执行（phase39a）；目标自 2026-12-19 00:09 起经 Clash 不可达（03:01 复核仍 502/000）。**

---

## 1. 最终目标

**在授权范围内，对 `yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）做黑盒渗透，产出「可复现的外部 → 宿主 root」链；拿不到就给出否定结论 + 证据 + 修复建议 + 未决项。**

判定标准（缺一不可）：

1. **可复现**：每一步有请求/响应/命令证据，能按文档重放。
2. **到宿主 root**：最终权限是宿主机 uid 0，不是「管理员后台」「数据库读写」「容器内 root」「单请求 DoS」。
3. **不注水**：管理员接管（BBR-25）、数据 IDOR（BBR-01/02/03）、存储 XSS、DoS 都不能包装成 root；容器内 UID 0 ≠ 宿主 root；公开复现/实验机成功 ≠ 目标成功。

当前对「是否存在 root 链」的回答：**条件性存在，未证实**。唯一活跃链：

```
BBR-25 匿名 admin JWT
  → caiji/xianyu URL 可控（BBR-27 DNS 重绑定绕过 SSRF 守卫）
  → 目标 Node 以 node-fetch v2.x 拉取攻击者 URL，响应头 Content-Encoding: br
  → 流式 zlib.createBrotliDecompress() → CVE-2026-111497（Node2Shell）
  → 应用进程代码执行（目标路径 UNVERIFIED）
  → 内核本地提权（Dirty Wrap CVE-2026-145930 条件候选；SCTPhantom CVE-2026-64564 仅内核包 < 5.10.272-1 适用）
  → 宿主 root
```

前置输入：操作者明确表示**不提供源码**；运行态/内核快照尚未提供；目标当前不可达。

---

## 2. 精准进度（截至 2026-12-19 02:05）

### 2.1 目标画像（已证事实）

| 项 | 事实 | 出处 |
|---|---|---|
| 公网端口 | 22 / 80 / 443 | phase13/22 |
| 用户态 | Debian 11 bullseye；OpenSSH `8.4p1 Debian-5+deb11u7`（`1:8.4p1-5+deb11u7`，DLA-4584-1，2026-05-15） | phase22/34b |
| nginx | 版本隐藏，HTTP/2 + TLS 1.3，Debian 风格错误页；反代 `127.0.0.1:3000` | phase13/22 |
| 应用 | Express 4 + body-parser 1.x（无 `X-Powered-By`；`Content-Encoding: br` 请求体 → 415 `unsupported content encoding "br"`） | phase27 |
| Node | **20.19.5 – 20.20.2**（黑盒校准推断：V8 JSON 报错无 `(line 1 column N)` → Node 20.x；llhttp 长文本 `Expected HTTP/, RTSP/ or ICE/` → ≥20.19.5；上界 20.20.2） | phase35a |
| HTTP 客户端 | **node-fetch v2.x**（错误串 `network timeout at: <url>` 仅 v2 有；`request to <url> failed, reason: …` 与 2.6.7 源码一致；超时 ≈ 15s）；br 响应走流式 `body.pipe(zlib.createBrotliDecompress())` | phase17/28/34a/36a |
| 回环服务（经 SSRF 见） | 22 SSH、80/443 nginx、3000 Express、3306 MySQL；6379/11211/2375/2376/9200/5432 等 ECONNREFUSED | phase17/20 |
| Docker | `docker0` 172.17.0.1 可达；172.17.0.2–.7 EHOSTUNREACH；2375/2376 关闭 → 宿主装 Docker、当时无其它存活容器；**不能证明** Node 在容器内 | phase20 |
| 网络命名空间线索 | Node 经 SSRF 访问 `127.0.0.1` 能看到宿主 SSH/nginx/MySQL → 与宿主共享 loopback → 宿主进程或 `--network host` 容器更可能，非证明 | phase17 |
| 内核版本 | **UNKNOWN**（无任何外部泄露面） | phase34b |
| Node 进程 UID/GID/CapEff/Seccomp/cgroup/重启策略 | **UNKNOWN** | phase34a/36a |
| 宿主 tls/sctp 模块、userns、AppArmor | **UNKNOWN** | phase34b/36b |

### 2.2 已证漏洞与立足点（按价值）

| ID | 级别 | 内容 | 状态 |
|---|---|---|---|
| BBR-25 | 高 | 匿名管理员 JWT（`POST /api/auth/verify-second-password` 弱第二密码 `000000` 换 admin token） | 已证；admin token 在工作区 `phase15/admin_token.txt`（仅工作区，不入报告/仓库） |
| BBR-27 | 高 | `caiji/xianyu` URL 参数 SSRF，DNS 重绑定（`rbndr.us`，如 `68f89c4b.7f000001.rbndr.us`）绕过守卫，可盲打本机回环 | 已证；重定向逐跳校验、file/gopher/dict 被拒（phase26） |
| BBR-33 | 低 | Web Push endpoint 未校验 → 服务端向任意 HTTPS POST；但 web-push ≥3.5.0 固定 `https.request`、不跟重定向、默认校验证书 → 打不到内网 | 已降级（phase32a 勘误） |
| BBR-28 | 信息 | 隐藏 license 模块（内部 401，nginx 绕过全失败） | 已证 |
| BBR-34/35 | 低/信息 | 隐藏路由（`pangxie/create`、`panzhi/create`、`pangxie/list`、`panzhi/list`、`user/info` 等，均需登录/按本人隔离） | 已证 |
| BBR-01/02/03 | 高/中 | 匿名遍历聊天图片/交易详情/订单（IDOR） | 已证，非 root |
| BBR-29/30/31/32 | 低/信息 | 隐藏上传、meeting-app 配置字段、类型校验缺失等 | 已证，非 root |

其余方向（SQLi、上传 RCE、license、nginx 绕过、meeting-app 门禁、docker0 横向、OSS/Telegram 出站、支付/续费篡改、隐藏路由枚举等）均已做过并阴性，详见 `HANDOVER_BBR.md` §3.3 与各 phase REPORT。

### 2.3 活跃 root 链：各环节状态

| 环节 | 状态 | 依据 / 缺口 |
|---|---|---|
| BBR-25 admin JWT | 已证 | phase15 |
| caiji URL 可控（BBR-27） | 已证 | phase17/28 |
| node-fetch v2 解压 `Content-Encoding: br` 响应 | 已证 | phase28（httpbin `/brotli` 200 采集成功；伪 `br` 头 + 明文体 → 500）+ phase34a/36a 源码 |
| Node 20.19.5–20.20.2 未修 CVE-2026-111497 | 已证（校准 + ELF 辅助） | phase35a：22 个官方构建，`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 在全部 20.x ABSENT、仅 22.23.4 为 -17；phase36a：官方 linux-x64 20.19.5/20.20.2 为 `ET_EXEC` 非 PIE、静态内嵌 brotli、无 `FORMAT_BLOCK_SWITCH` 字符串（22.23.4 有） |
| 同版本 + 同库 + 同流式路径隔离复现 | **已完成到「补丁行为差分」：win-x64（phase37a）+ linux-x64（phase38a/40a），窗口上下界 20.19.5 与 20.20.2** | 官方 Node 20.19.5/20.20.2（win-x64 与 linux-x64；tarball sha256 对官方 SHASUMS256；linux-x64 `ET_EXEC` 非 PIE；brotli 1.1.0；常量 ABSENT）+ **node-fetch 2.6.7** + `caiji/xianyu` 同构服务：合法 br 200（2816B）、伪 br 500、8B/13B 短流均 `Z_BUF_ERROR`；**drain23m（23,068,764B）20.19.5/20.20.2 均 200/66B（sha256 `e2144b54…`），22.23.4 -17**；分块 1KB/16KB/256KB、`UV_THREADPOOL_SIZE=1/8` 不改变结果；截断/加尾变体无 crash/自旋（47 例全 exit 0）；**未复现 crash/OOB/代码执行**；目标运行态仍 UNKNOWN，未做 arm64。详见 `phase37a/REPORT.md`、`phase38a/REPORT.md`、`phase40a/REPORT.md` |
| 目标上内存损坏/崩溃 | **未执行** | 目标不可达；且禁止向生产发触发流 |
| 目标上代码执行 | **UNVERIFIED** | Imperva 只在 24.22.0 arm64 的内置 `fetch()` + Express 5/body-parser 2 上成功；ELLIO 只在 24.22.0 x86-64 的 `node:http`/`node:24.22.0-slim`/Express 5.3.0/Koa 3 + fetch/axios/got/SuperAgent/body-parser 2 上成功；**都不覆盖 node-fetch v2** |
| 稳定执行 | **不成立** | ELLIO：ASLR 开平均 5 次、关 60 次失败、24.22.0 偏移在 22.23.3/26.12.0 上 10000 次全败、在野 ROP 干净环境 50/50 失败、Express 400 次多崩溃；目标另有：20.x 无公开偏移、架构未知、出站 socket fd/线程池堆布局未知、重启策略未知、每次尝试一次 caiji 请求（单线程 ≥1.6s） |
| 内核 LPE → 宿主 root | 条件候选 | 见 §2.4 |

**三档结论（不得互相替代）**：① 内存损坏 = 成立（版本 + 路径层面），未在目标执行；② 代码执行 = 公开复现成立但只在 24.22.0 其它路径，目标路径 UNVERIFIED；③ 稳定执行 = 不成立。

**身份边界**：RCE = 服务运行账号（ELLIO 四个宿主 shell 均 = 服务账号，含以 root 运行的 `node:24.22.0-slim` 容器）；容器内 UID 0 ≠ 宿主 root；宿主普通用户 → 需内核 LPE；宿主 root → 直接 root。目标身份 UNKNOWN。

### 2.4 内核 root 边界（phase36b 复核结果）

| 候选 | 机制 | bullseye 5.10 状态（2026-12-19 核实） | 到目标的条件 |
|---|---|---|---|
| **Dirty Wrap CVE-2026-145930** | kTLS `tls_sw_sendmsg_locked()` 游标错位；`splice()` 只读文件页进 kTLS socket → page cache 写（Dirty Pipe 类）→ root；自 4.20；上游修复 `80a141905909`（2026-11-30，`net/tls/tls_sw.c` +11）；公开利用 `agus.red/DirtyWrap` | **确实未修**：ELTS 记 bullseye 5.10.275-1 vulnerable / 5.10 分支 EOL；`gregkh/linux` v5.10.275 与 v5.10.276 `tls_sw.c` 均无修复（`tls_clone_plaintext_msg` 不设 `sg.curr/copybreak`，`tls_sw_do_sendpage` 仍 `curr=end/copybreak=0`）；Debian 5.10.275-1 changelog（2026-11-27）无。修复只在 bullseye `linux-6.1` 6.1.195-1~deb11u1（ELA-1946-1）/ bookworm 6.1.195-1（DLA-4991-1）/ trixie 6.12.122-1 / sid 7.3.9-1 | 内核为 bullseye 5.10（≤5.10.275-1）+ `tls` 模块可用/可加载 + kTLS + `splice()` + seccomp 允许；缓解 `blacklist tls` |
| **SCTPhantom CVE-2026-64564** | SCTP ASCONF DEL-IP 释放 `asconf->transport` 后通配 DEL-IP 复用 → UAF；自 2.6.25；上游修复 `9b2854f86f0b`（2026-07-23，+6 行 guard）；5.10.y 回移 `a9ce31be4cb1`（2026-08-19）；腾讯朱雀验证 Docker→宿主 root | **≥ 5.10.272-1 已修**：v5.10.275 源码含 guard（L3153–3157）；Debian bullseye-security 5.10.272-1（2026-10-16）changelog 已列 `sctp: don't free the ASCONF's own transport in DEL-IP processing`；5.10.275-1 含 ChangeLog-5.10.273–275。**ELTS CVE 页仍标 5.10.275-1 vulnerable 属 EOL 默认标记，与源码/changelog 不一致**。仅内核包 < 5.10.272-1 才 vulnerable（弱信号：SSH 包为 2026-05-15，若主机停更则可能 < 5.10.272-1，非证据） | 内核包 < 5.10.272-1 + `sctp` 模块可用 + SCTP socket 允许；缓解 `blacklist sctp` |

候选审计（phase36b）：

- ELTS `source-package/linux` Open issues 表 12,594 行；bullseye 列 **vulnerable 6,374 / fixed 6,202 / vulnerable(no DSA, ignored) 16 / unknown 2**；phase33b 只列 2 条，是精选短名单。
- CISA KEV（catalog 2026.12.17，1,853 条）2026 年新增 10 条 Linux 内核相关 CVE，在 bullseye 全部 fixed（或早已修复）。
- 2026 公开 LPE（Copy Fail CVE-2026-31431、Dirty Frag 43284/43500、GhostLock 43499、DirtyClone 43503、Fragnesia 46300、act_pedit 46331、MPTCP 98432、PwnEscape 99999、NFS2ROOT 99362、macvlan 23209）在 bullseye 均 fixed。
- 补充候选：KVM **Januscape**（CVE-2026-53359 + 46113），5.10 vulnerable，但威胁模型是 VM guest→host（需嵌套虚拟化），与当前链不同。
- 排除：CVE-2026-23111（nf_tables `nft_map_catchall_activate()` 取反 UAF），ELTS 标 bullseye vulnerable，但引入于 6.4/6.5（`Fixes: 628bd3e49cba`，2023-06-20），v5.10.275 源码无该函数 → tracker 假阳性。
- 结论：phase33b 未漏掉其它「应用进程→宿主 root」且 5.10 代码实际存在、公开可利用的 LPE 候选；但 **tracker 的 vulnerable 必须源码级核对**（SCTPhantom = tracker 说 vulnerable、源码已修；CVE-2026-23111 = tracker 说 vulnerable、源码根本没有）。

### 2.5 未完成 / 阻塞项（按优先级）

| 优先级 | 事项 | 阻塞原因 | 解锁动作 |
|---|---|---|---|
| P0 | 目标可达性 | 自 2026-12-19 00:09 起经 Clash 不可达（HTTP :80 → 代理 502 ~10–12s；HTTPS :443 → CONNECT 200 后 TLS EOF）；无法区分目标侧 IP 封禁 vs 香港线路故障；03:01 Clash 已恢复（nodejs.org 200），单点复核仍 HTTP 502（10.59s）/ HTTPS 000（10.17s） | 每轮最多一次单点复核；恢复后先跑只读 oracle |
| P0 | 运行态快照（授权方） | 未提供；**采集包已就绪**：工作区根目录 `collect_bbr_runtime_snapshot.sh` + `RUNTIME_SNAPSHOT_REQUEST_BBR.md`（phase39a） | 转授权方执行 `sudo bash collect_bbr_runtime_snapshot.sh > snapshot.txt 2>&1` 并回传；按 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 判定映射出结论（命令来源 phase34b §5 / phase36b §3.3 / phase32a A–E） |
| P1 | 同版本同路径隔离复现（win-x64 + linux-x64，窗口上下界均到补丁行为差分；代码执行层未做） | 公开负载形状（drain23m/短流及分块、截断、加尾、线程池变体）在 20.x 上只表现为「静默接受」或普通 zlib 错误，未衍生出内存破坏原语；arm64 未做 | 若继续利用层研究：需按 brotli 1.1.0 状态机手工构造后续命令流 + 版本特定偏移/堆布局（仅隔离环境，需操作者明确批准）；禁止对生产发 drain23m 或任何触发流 |
| P1 | 目标架构（x86-64 / arm64） | 黑盒无泄露 | 快照，或隔离复现按两种架构分别评估 |
| P2 | 目标 live 复核 | 目标不可达 | `python phase35a/p35a_version_oracle.py`（3 个只读请求：两条畸形 JSON + 一条重绑定 `:22`）；`phase34a/p34a_client_fingerprint.py`（webhook.site 抓请求头/重定向/health） |
| P2 | 内核判定 | 无 `uname -r` / 内核包版本 | 快照后按 phase36b 判定树：5.10.275-1 → 仅 Dirty Wrap；<5.10.272-1 → 两者；linux-6.1 ≥ 6.1.195-1~deb11u1 → 均排除 |

### 2.6 产物与仓库位置

- 工作区：`C:/Users/austin/WorkBuddy/2026-12-17-18-25-37/`
  - 本文件：`HANDOVER_BBR_20261219.md`
  - 链清单：`ROOT_CHAIN_INVENTORY_BBR.md`（已就地修订至 phase37a，§6.14/§6.15/§6.16 为最新；旧 §6.3/§6.4/§6.8/§6.9/§6.10/§七 冲突行已改写并标【已修订】）
  - 披露/加固/通知：`DISCLOSURE_BBR_20261218.md`、`HARDENING_CHECKLIST_BBR.md`、`NOTIFICATION_LETTER_BBR.md`、`README_DISCLOSURE_PACKAGE.md`
  - 工作目录：`C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/recon_20261217/`（`phase2` … `phase36b`；`HANDOVER_BBR.md` 为长日志；`phase4/bbr_client.py` 为请求封装，默认走 Clash `http://127.0.0.1:7897`）
  - 记忆：`.workbuddy-ai/memory/2026-12-18.md`、`2026-12-19.md`
- GitHub：`dauminhquy966-hash/fggsgtyuj`（public），`main`；本地 repo `fggsgtyuj_repo/`；最新 bbr 提交 `58433ed`（phase36a/36b）。仓库历史里另有 tx 线提交（`aa13912` 等），**不要回退/改动 tx 线文件**。
- 最新 phase 产物：`phase40a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux2.sh、lab/×3）、`phase39a/`（REPORT.md、findings.json；工作区根目录 `collect_bbr_runtime_snapshot.sh`、`RUNTIME_SNAPSHOT_REQUEST_BBR.md`）、`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_*.py、lab_linux.sh、lab/×4）、`phase37a/`（REPORT.md、findings.json、evidence/lab_results.json、evidence/environment.json、lab/×4、syncfix_docs.py、update_docs.py）、`phase36a/`、`phase36b/`、`phase35a/`、`phase34a/`、`phase33a/`、`phase33b/`、`phase32a/`、`phase28/`、`phase17/`。

---

## 3. 规则红线

### 3.1 范围红线

1. **只打 bbr 线**：`yjkftzczczc.yjkft.bbroot.com` / `206.187.201.175`。**绝不碰 tx 线** `txzxkf.com` / `38.55.99.8`，也不碰任何其它资产。
2. 不做「替代练习靶场」或外溢测试；所有结论只针对上述目标。
3. 操作者明确**不提供源码**；不要再向操作者索要源码。

### 3.2 操作红线

1. 所有 bbr 请求**必须经 Clash `http://127.0.0.1:7897`**；禁止本地真实 IP 直连出网。
2. 对目标**单线程**，请求间隔 **≥ 1.6s**；禁止并发扫描/压测；目标有封 IP 记录。
3. `nmap -p-` 会挂起，禁止全端口扫描；只做定向探测。
4. **不读取、不存储**真实用户聊天内容、手机号、私聊会话；只允许存在性/计数/状态。
5. **不碰**资金/支付/充值/余额相关写接口。
6. 写操作只允许写入**自建测试数据**（6–8 位随机 base36），用完清理；不覆盖/不删除他人数据。
7. 凭证/token 只留在工作区（如 `phase15/admin_token.txt`），**不打印、不写入报告、不入仓库**；推送前做 JWT 扫描。
8. 不做递归/通配删除（`rm -rf`、`del *.*` 等）；只删单个已核实文件；不删 `.workbuddy-ai/`、`.workbuddy/` 目录（仅按流程追加 memory）。
9. **任何新的利用/写入/放大动作前**：先说明目标、payload、副作用、回滚方式，取得操作者明确批准。
10. 禁止对生产目标发送恶意 Brotli 触发流、禁止在目标执行 LPE/反连/持久化；同版本复现只在本地回环隔离环境做。

### 3.3 证据与报告红线

1. **不把管理员接管/IDOR/存储 XSS/DoS 写成 root**；**不把容器内 UID 0 写成宿主 root**；**不把公开复现或实验机成功写成 BBR 目标成功**。
2. **三档分开写**：内存损坏 / 代码执行 / 稳定执行，不能互相替代。
3. **不猜版本**：黑盒结论必须有校准或已记录响应支撑；`process.versions.brotli` 不能单独证明补丁状态（cherry-pick 修复不改版本串），必须用 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`（-17）+ 版本公告 + 包 changelog 交叉验证。
4. **不迁移公开数字**：平均尝试次数、fd、偏移、成功率、PIE 结论等不能直接套到目标。
5. **tracker 的 `vulnerable` 不等于代码存在**：必须核对上游 `Fixes:` 引入版本、目标分支源码函数/代码形态、Debian changelog（SCTPhantom 与 CVE-2026-23111 是两个反例）。
6. 新阶段结论若推翻旧结论，**必须同步修正旧文档**（勘误块 + 更新字段），不能只写新报告。本轮已完成的同步修订（phase37a/syncfix_docs.py）：`ROOT_CHAIN_INVENTORY_BBR.md`（§6 导语、§6.3、§6.4、§6.8、§6.9、§6.10、§七，并追加 §6.16）、`HANDOVER_BBR.md`（阶段三十三B/三十四A/三十四B 标历史结论）、`phase34b/kernel_patch_status.json`、`phase34b/REPORT.md`、`phase33b/runtime_snapshot.json`；`phase36a/36b` 的 REPORT.md 与 findings.json 已加入「运行态事实声明」（本地 ELF / 发行版源码结论 ≠ 目标运行事实，目标运行态全部 UNKNOWN）。
7. 每轮收尾：落盘 `phaseN/REPORT.md`、`findings.json`、`evidence/` → 追加 `HANDOVER_BBR.md` 阶段行、`ROOT_CHAIN_INVENTORY_BBR.md`、`.workbuddy-ai/memory/YYYY-MM-DD.md` → 复制到 `fggsgtyuj_repo` → JWT 扫描 → commit → push `origin main` → 核对远端 HEAD。
8. 推送命令（Clash 推送曾失败，用直连 443）：
   ```bash
   GIT_SSH_COMMAND='ssh -o ProxyCommand=none -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i "C:/Users/austin/.ssh/fggsgtyuj_deploy" -p 443' git push origin main
   ```

---

## 4. 踩过的坑

### 4.1 结论类

1. **过早把 Node2Shell 降级为「只到 DoS」**：phase31 依据某 PoC 的 HTTP 客户端矩阵和一份只分析流式输入路径的 lab note，得出「fetch 路径只到 crash」；被 Imperva（24.22.0 arm64 fetch() RCE）和 ELLIO（24.22.0 x86-64 四个宿主拿 shell）反证。**教训**：单个 PoC 的客户端矩阵 ≠ 不可能；利用依赖版本特定偏移，偏移不匹配时表现就是 crash。旧 `phase32a` 文档已加勘误。
2. **把 web-push 的 http→https 升级误判为「跟重定向」**：实际是固定 `https.request`、不跟重定向、默认校验证书 → BBR-33 从「可打内网」降为低。
3. **用 `process.versions.brotli` 判断补丁**：Node 是 cherry-pick 修复，版本串仍可能显示 1.2.0；必须用 `BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`（-17）+ Node 版本号。
4. **误以为 node-fetch v2 不支持 br**：v2 默认 `Accept-Encoding: gzip,deflate` 不含 br，但服务端强制 `Content-Encoding: br` 时仍走 `zlib.createBrotliDecompress()`（phase34a 勘误）。
5. **把「流式」等同于「只到 DoS」**：流式照样触发（8 字节缓冲跨块累积）；错误在 phase33a 已纠。
6. **把 tracker 的 `vulnerable` 当事实**：SCTPhantom 在 ELTS 标 bullseye 5.10.275-1 vulnerable，但 5.10.y 回移 `a9ce31be4cb1`（2026-08-19）已在 v5.10.275 中、Debian 5.10.272-1（2026-10-16）changelog 已列该修复 → ≥5.10.272-1 已修；反过来 CVE-2026-23111 标 vulnerable 但 5.10 源码根本没有 `nft_map_catchall_activate()`（引入于 6.4/6.5）。
7. **只看 phase33b 的两条候选就以为覆盖了 Debian 11 内核面**：ELTS open issues 有 12,594 行、bullseye vulnerable 6,374 条；虽然补核后没发现其它实际可用的应用进程 LPE，但「2 条 = 全量」是错的。
8. **把 Docker0 可达当成「Node 在容器里」**：`docker0` 存在只能证明宿主装了 Docker；SSRF 看到宿主 loopback 反而更像宿主进程或 host 网络容器。
9. **把「容器内 root」当成 root**：ELLIO 的 `node:24.22.0-slim` 以 root 运行，但 shell 只是容器 namespace root；到宿主 root 还需内核 LPE 或 privileged/docker.sock。
10. **旧 handover 基线串线**：曾把 tx 线 PocketBase 的 `GET /` 33,752B、`/api/health` 200 写成 bbr 基线；bbr 实际是 `GET /` 2,999B、`/api/health` 404。两条线必须分开记。
11. **phase17 误记 `POST /api/caiji/jiaoyiyou` 存在**：phase31 复核为 404（后端不存在）。
12. **时间戳写错**：文档里曾写入比实际时钟晚的时间，后用 Python 替换为真实时间。

### 4.2 数据源类

1. `git.kernel.org` 的 commit 页面触发 Anubis 反爬挑战 → 改用 GitHub `torvalds/linux/commit/<sha>` 页面；`raw.githubusercontent.com/gregkh/linux/<tag>/...` 可直接取稳定分支源码。
2. `salsa.debian.org` 直接返回「network abuse」封禁；`sources.debian.org` 对 `linux 5.10.275-1` 返回 404；`metadata.ftp-master.debian.org` changelog 404 → 改用 `deb.freexian.com/extended-lts/pool/main/l/linux/` 下载 `.dsc` + `.debian.tar.xz`，用 Python `tarfile` 读 `debian/changelog`。
3. WebFetch 偶发 `local fallback disabled` 报错 → 改用 `curl -x http://127.0.0.1:7897` 落盘 HTML，再用 Python 解析；`/tmp` 在 Git Bash 里与 Windows Python 不互通，临时文件一律写到工作区。
4. Datadog 没有可检索到的 Node2Shell 公开复现（Security Labs 站内搜索与 CVE 页均 404）→ 如实写「未找到、不计入矩阵」，不编造。
5. ELTS/Debian tracker 的页面字段会变（如 ELA-1821-1 第一张表显示当前包 6.1.195-1~deb11u1、fixed-version 数据表显示 6.1.187-1~deb11u1）→ 以「fixed version 数据表 + 源码 + changelog」为准。

### 4.3 工具/环境类

1. Git Bash 没有 `xz`，`tar -xJf` 失败 → 用 Python `tarfile.open(..., 'r:xz')`。
2. Shell 变量坑：`"v$v_sm_make_chunk.c"` 被解析成变量 `v_sm_make_chunk` + `.c`，两个下载都写到 `v.c`，导致一度误判 5.10.274/276 的源码状态 → 变量一律加花括号 `${v}`，写完立即 `ls`/校验。
3. 后台 `&` 子 shell 会随父命令退出被杀（下载中断）→ 用工具自带后台或前台带足超时；`curl -C -` 续传被截断的 gzip 曾拼出比 Content-Length 更大的坏文件 → 删掉重下并用 `tar -tzf` 校验。
4. Windows 下没有 `readelf/objdump/strings/file`，也没有 pyelftools → 用 Python `struct` 直接解析 ELF 头/程序头/动态段（`e_type`、`PT_INTERP`、`DT_NEEDED`、`DT_FLAGS_1`）。
5. `nmap -p-` 对目标会挂起；`bash` 的 `grep -r` 大文件慢 → 用专用 Grep 或 Python 解析。
6. 目标不可达时**不要反复重试**：00:09 起 HTTP :80 代理 502（~10–12s）、HTTPS :443 CONNECT 200 后 TLS EOF，00:13/00:28/01:06/01:16/01:38 结果相同；每轮最多单点复核一次，避免形成重试风暴/触发封禁。

### 4.4 流程类

1. 旧结论被推翻时只改了新报告、没改旧文档 → 后来补了 `phase32a/REPORT.md`、`runtime_requirements.md`、`findings.json`、`phase33a/REPORT.md`、`client_path_matrix.md`、`phase33b/kernel_matrix.json` 等勘误。**新结论必须同步回改旧文档。**
2. 大文件/二进制进仓库：下载的 Node 构建、tarball、大 HTML 解析完即删，只留 JSON/文本证据（本轮 phase36b evidence 从 18MB 压到 5MB）。
3. 推送：经 Clash 的 GitHub 推送曾不可用，改用直连 `ssh -p 443` + deploy key；同一仓库混有 tx 线提交，push 前先 `git log`/`git status`，不要 `--amend`、不要 `reset --hard`。
4. 仓库是 public：JWT/令牌绝不入库，每轮推送前对新增/改动文件跑 `eyJ[A-Za-z0-9_-]{10,}\.` 扫描。

---

## 5. 下一步（按触发条件）

- **目标恢复可达**：先跑 `python phase35a/p35a_version_oracle.py`（3 个只读请求，间隔 1.6s，经 Clash）复核 Node 20.19.5–20.20.2；再跑 `python phase34a/p34a_client_fingerprint.py` 抓请求头确认客户端库族。不得顺手发利用流量。
- **授权方给快照**：把 `collect_bbr_runtime_snapshot.sh` 与 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 转给授权方，在目标上 `sudo bash collect_bbr_runtime_snapshot.sh > snapshot.txt 2>&1` 后回传；按 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 判定映射一次出结论（Node 版本/常量/PIE/构建来源、进程身份与容器边界、重启策略、内核与 tls/sctp 模块）。
- **隔离复现（2026-12-19 03:10 更新：win-x64 + linux-x64、20.19.5 + 20.20.2 均已完成到补丁行为差分，见 phase37a/38a/40a）**：官方 Node 20.19.5/20.20.2 + node-fetch 2.6.7 + `caiji/xianyu` 同构流式服务：drain23m 在 20.x 被静默接受（200/66B）、22.23.4 以 `-17` 拒绝；分块/线程池变体不改变结果；截断/加尾无 crash/自旋（47 例全 exit 0）；**未复现 crash/OOB/代码执行**。**仍未做**：arm64；按 brotli 1.1.0 状态机手工构造内存破坏原语与版本特定偏移（需操作者明确批准）。禁止对生产目标执行任何触发流。
- **若要继续线上动作**：先按 §3.2 第 9 条报批（目标、payload、副作用、回滚）。

---

## 6. 关键文件索引

| 文件 | 用途 |
|---|---|
| `HANDOVER_BBR_20261219.md` | 本交接文档（先读这个） |
| `ROOT_CHAIN_INVENTORY_BBR.md` | root 链清单与逐阶段复核（§6.15 最新） |
| `recon_20261217/HANDOVER_BBR.md` | 长日志：阶段表、漏洞总表、已封死方向、交接状态签名 |
| `recon_20261217/phase36a/REPORT.md` | Node2Shell 三档结论、node-fetch 源码对照、Imperva/ELLIO 迁移矩阵、身份边界 |
| `recon_20261217/phase36b/REPORT.md` | Dirty Wrap / SCTPhantom 独立复核、5.10 适用条件、ELTS/KEV 候选审计 |
| `recon_20261217/phase35a/REPORT.md` + `p35a_version_oracle.py` | Node 版本窗口校准与 live 复核脚本 |
| `recon_20261217/phase34a/REPORT.md` + `p34a_client_fingerprint.py` | node-fetch v2 判定与客户端指纹脚本 |
| `recon_20261217/phase33a/REPORT.md` | 结论 C、隔离复现设计 |
| `recon_20261217/phase33b/kernel_matrix.json` | 内核候选矩阵（含 2026-12-19 勘误与审计） |
| `recon_20261217/phase17/REPORT_p17.md`、`phase28/REPORT_p28.md` | SSRF 重绑定证据、br 解压实测 |
| `recon_20261217/phase15/admin_token.txt` | admin token（仅工作区，勿外传） |

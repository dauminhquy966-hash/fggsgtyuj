# PHASE32-A — 只读运行态事实清单（需授权方提供，全部只读）

> 用途：把 BBR-33 与 CVE-2026-111497 从「未知」变成「确认/排除」。
> 约束：只在授权主机上只读执行；不写、不改、不重启；不向生产发送任何 Brotli 触发流。
> 采集物：命令输出 + `package-lock.json` + 相关源码片段 + 只读快照。凭据/密钥值不要采集（`vapid_private_key` 等只记录是否存在）。

> **勘误（2026-12-19，以 `phase33a/REPORT.md` 结论 C 为准）**
>
> 1. 本文档 §E 旧版第 2 行写「若只有流式 `createBrotliDecompress`（fetch/caiji）→ 公开矩阵下仍只到 crash/DoS」。该判断**已作废**：Imperva（官方 Node 24.22.0 linux arm64，内置 `fetch()` 消费恶意 Brotli 响应）与 ELLIO（x86-64：裸 `node:http`、`node:24.22.0-slim`、Express 5.3.0、Koa 3）已公开证明**响应解压路径（node-fetch/undici 内部都是流式 `createBrotliDecompress`）可到 RCE**。流式 vs 批量只是利用 profile 的输入项，**不再是 DoS 与 RCE 的分界**。
> 2. **Node 版本不能猜**：公开修复版本为 Node 22.23.4 / 24.22.1 / 26.12.1；已 EOL 的 18/20/25 视为持续受影响（无修复）。必须由 `node -v` + `process.versions` 给出。
> 3. **`process.versions.brotli` 不能单独判定补丁状态**：发行版/上游回移可能不改版本串；必须用 `zlib.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH === -17` + 包 changelog/动态库版本交叉验证。
> 4. **公开成功率/所需 fd/内存偏移不得套用到目标**：ELLIO 的「开 ASLR 平均 5 次」、fd 依赖、24.22.0 偏移均只对其固定环境成立；跨版本 10000 次失败。目标只能通过同版本隔离环境复现来确认（phase33a §4）。

---

## A. 依赖与源码（决定 BBR-33 的边界、Node2Shell 的调用路径）

| # | 采集 | 命令 / 文件 | 判定用途 |
|---|---|---|---|
| A1 | web-push 精确版本 | `cat <app>/node_modules/web-push/package.json \| grep '"version"'`；或 `package-lock.json` 中 `"web-push"` 节点 | 确认是否 ≥3.5.0（实测头集指向 3.5.x/3.6.x）；若 <3.5.0 需重新核对实现 |
| A2 | 发送调用点 | 源码中 `sendNotification(`、`setVapidDetails(`、`webpush.` 调用处整段 | 是否传 `options`（`agent`/`proxy`/`timeout`/`headers`）；是否包在 try/catch 里；结果是否被回显 |
| A3 | 订阅保存逻辑 | `POST /api/push/subscribe` 的 handler | 是否改写 endpoint（http→https、去尾斜杠等）；是否做任何校验 |
| A4 | 触发逻辑 | 客服消息 → 推送的调用链（`chat/send` → push） | 触发是否匿名可达；失败是否只进日志 |
| A5 | 抓取客户端 | `caiji/xianyu`、`upload-remote-image` 的实现：用的 `node-fetch` / `axios` / `undici` 及版本 | 固定客户端库+版本+解压 API（流式 `createBrotliDecompress` 或批量 `brotliDecompress(Sync)`）。**两者都能进入 CVE-2026-111497 的利用评估（phase33a）**；流式不再等于「只到 DoS」 |
| A6 | 全仓 brotli 调用 | `grep -rn "brotliDecompress\|createBrotliDecompress\|brotli" <app>/ --include=*.js --include=*.ts -l` | 枚举所有对攻击者可控数据做解压的调用点（响应解压 / 请求体 / 上传 / 导入 / 缓存 / WS）。响应解压路径已公开可 RCE，批量路径同样要评估；不再用「流式/批量」直接下 DoS 结论 |
| A7 | Express / body-parser | `package.json` / lock 中 `express`、`body-parser` 版本 | 与 phase27 的 415 互证（Express 4 / body-parser 1.x） |
| A8 | 依赖锁文件 | 完整 `package-lock.json`（或 `npm ls --depth=0 --json`） | 固定全部版本，替代推断 |

## B. Node 运行时（决定 CVE-2026-111497 适用性）

| # | 采集 | 命令 | 判定 |
|---|---|---|---|
| B1 | 精确版本 | `node -v`；`node -p "process.versions"`（含 `node`、`v8`、`brotli`、`openssl`、`modules`） | 修复版本：Node 22.23.4 / 24.22.1 / 26.12.1。落在 22.x<22.23.4、24.x<24.22.1、26.x<26.12.1，或已 EOL 的 18/20/25 → 受影响。**版本不能靠远程指纹猜** |
| B2 | 补丁状态 | `node -p "require('zlib').constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH \|\| 'VULNERABLE'"` | `-17` = 已修；`VULNERABLE` = 未修。**`process.versions.brotli` 不能单独作判据**（回移可能不改版本串）；需与 B4（内置/动态链接）、包 changelog 交叉验证 |
| B3 | 二进制路径与构建类型 | `readlink -f $(which node)`；`file <path>`；`readelf -h <path> \| grep Type` | `EXEC` = non-PIE（RCE profile 条件之一）；`DYN` = PIE |
| B4 | brotli 来源 | `ldd <node>`；`dpkg -l \| grep -iE 'nodejs\|libbrotli'`；`dpkg -L libbrotlidec1 2>/dev/null \| head` | 是内置 `deps/brotli` 还是动态链接系统 `libbrotli`（Debian 打包版需系统 brotli 升级才修） |
| B5 | 进程启动参数 | `tr '\0' '\n' < /proc/<node-pid>/environ \| grep -E 'UV_THREADPOOL_SIZE\|NODE_TLS_REJECT_UNAUTHORIZED\|NODE_OPTIONS\|NODE_ENV\|NODE_EXTRA_CA_CERTS'` | `UV_THREADPOOL_SIZE`（RCE profile 需 =1）；`NODE_TLS_REJECT_UNAUTHORIZED=0` 会改变 BBR-33 证书校验结论 |
| B6 | 进程线程数 | `grep -E '^Threads' /proc/<node-pid>/status`；`ls /proc/<node-pid>/task \| wc -l` | 与 `UV_THREADPOOL_SIZE` 互证（dashboard `threadCount: 8` 仅为应用自报弱线索） |

## C. 进程身份 / 容器（决定「若成立，执行身份是什么」）

| # | 采集 | 命令 | 判定 |
|---|---|---|---|
| C1 | Node 进程身份 | `ps -eo pid,ppid,user,uid,gid,group,args \| grep -E 'node\|nginx'`；`grep -E '^(Uid\|Gid\|Groups\|CapEff\|CapBnd\|CapPrm\|Seccomp\|NoNewPrivs):' /proc/<node-pid>/status` | 进程真实 UID/GID 与 capabilities；区分 node 用户 / root |
| C2 | 容器身份 | `cat /proc/<node-pid>/cgroup`；`readlink /proc/<node-pid>/ns/{mnt,pid,net,user}`；`grep -E 'overlay\|docker\|containerd' /proc/<node-pid>/mountinfo \| head`；`cat /proc/<node-pid>/uid_map` | 是否容器内；容器内 UID 0 ≠ 宿主 root |
| C3 | 容器清单 | `docker ps -a --no-trunc`；`docker inspect <id> --format '{{.Config.User}} \| {{.HostConfig.RestartPolicy.Name}} \| {{.HostConfig.Privileged}} \| {{json .HostConfig.CapAdd}} \| {{json .HostConfig.Binds}}'` | 是否挂载 `docker.sock`、是否特权、重启策略（supervisor/restart 是否成立） |
| C4 | 服务管理 | `systemctl cat <node-service>`（`User=`、`ExecStart=`、`Environment=`、`Restart=`）；`systemctl show <node-service> -p User,MainPID,Restart` | 启动用户、重启策略、环境变量 |
| C5 | 主机身份 | `id`；`cat /etc/os-release`；`uname -a` | 确认 Debian 11 与内核版本（与后渗透链相关） |

## D. TLS / 证书 / 反代（决定 BBR-33 是否可能命中内部 TLS）

| # | 采集 | 命令 | 判定 |
|---|---|---|---|
| D1 | 证书 SAN | `openssl x509 -in <fullchain.pem> -noout -text \| grep -A2 'Subject Alternative Name'` | 是否含 `IP Address:127.0.0.1`（不含 → 内部 443 主机名校验必失败） |
| D2 | nginx vhost | `nginx -T 2>/dev/null \| grep -nE 'listen\|server_name\|ssl_certificate\|proxy_pass'` | 确认 80/443/3000 的监听与反代；确认 nginx 版本（`nginx -v`） |
| D3 | 全局 TLS 校验开关 | 与 B5 同（`NODE_TLS_REJECT_UNAUTHORIZED`）；并 `grep -rn "rejectUnauthorized" <app>/ --include=*.js` | 若为 0/false，BBR-33 的结论需重算（但 VAPID/Bearer、密文体、无回读三条仍成立） |
| D4 | 监听清单 | `ss -lntp` | 核对 22/80/443/3000/3306 之外是否有其它回环 HTTP/TLS 服务 |

---

## E. 输出 → 结论映射（2026-12-19 按 phase33a 结论 C 重写）

| 若看到 | 则结论 |
|---|---|
| B2 = `-17` | Node2Shell **已修**，候选关闭 |
| B2 = `VULNERABLE` 且 B1 落在受影响区间（22.x<22.23.4 / 24.x<24.22.1 / 26.x<26.12.1，或 EOL 的 18/20/25） | 版本命中。**不论客户端是流式还是批量解压，都进入 phase33a §4 的同版本隔离复现**：用目标真实客户端库+版本去消费本地恶意 Brotli 响应（只回环、只执行 `id`/写本地标记），记录命中率、fd 依赖、是否需重启/重连、进程身份；不得因「只有流式」下调为 DoS |
| B2 = `VULNERABLE` 且 B1 不在受影响区间且非 EOL | 版本不命中；关闭（但仍需 B4 核对是否动态链接系统 libbrotli 且该系统库未打补丁） |
| B3 = `DYN`（PIE） | ELLIO 式固定基址 ROP 前提不满足 → 影响利用难度/可行性，**不等于不可能**；仍按 C 处理，由同版本隔离复现给出结论 |
| B5 无 `UV_THREADPOOL_SIZE` 或 ≠1 | 与公开 profile 参数不匹配（ELLIO 公开条件之一），但不单独证明不可能；记录为复现输入项，由隔离复现验证 |
| C2 显示容器内且 C1 Uid=0 | 执行身份 = **容器内 root**，不是宿主 root；宿主 root 还需 C3（privileged / docker.sock / 宿主挂载）证据 |
| C1 Uid≠0 且非容器 | 执行身份 = 该普通用户；宿主 root 需另找 LPE |
| D1 无 `IP Address:127.0.0.1` 且 D3 未关闭校验 | BBR-33 无法命中内部 443；结论与 §2.4 一致 |
| D3 显示 `NODE_TLS_REJECT_UNAUTHORIZED=0` | BBR-33 可向内网 443 发 TLS 请求，但仍是 `POST + vapid 头 + 密文体 + 无回读`，无法认证为 Bearer、无法传 JSON → 仍不构成 RCE 路径 |
| A1 显示 web-push <3.5.0 | 需按对应版本重核发送实现（3.0.0/3.4.0 已核：同样 `https.request`，结论不变） |

---

## F. 交付格式（授权方回传时）

1. 上述命令的原始输出（可脱敏：主机名/路径可保留，密钥值不采集）。
2. `package-lock.json` + `package.json`。
3. 相关源码片段：push 发送、push 订阅、caiji 抓取、所有 `zlib.brotli*` 调用。
4. 若给只读快照：`/proc/<pid>/status`、`/proc/<pid>/environ`（脱敏）、`/proc/<pid>/cgroup`、`/proc/<pid>/mountinfo` 节选、`ss -lntp`、`nginx -T` 节选、证书 SAN 输出。

# 交接文档（HANDOVER）— txzxkf.com 线

> **本执行者只负责一条线：`txzxkf.com` → `38.55.99.8`（香港 AS42960 VH Global）。** 本交接文档只覆盖这条线，不包含其它目标或其它线的资产、凭据与进度。
> 交接时间：2026-12-18 03:05 CST（UTC 2026-12-17 19:05）
> 工作区：`C:\Users\austin\WorkBuddy\spaces\2026_12_15_22-01-34\recon_20261217\`
> 数据出口与执行环境：VPS `wb-src-pentest` = `104.248.156.75`（DigitalOcean sgp1）
> 说明：所有细节以各阶段 `REPORT*.md` / `findings*.json` / `evidence/` 为准，本文件只做精确索引与结论固化。

---

## 0. 30 秒结论

- **最终目标没有达成：tx 线尚未取得 shell / root。**
- **`txzxkf.com`（`38.55.99.8`）**：无公开、可验证的远程到 root 链。nginx 1.20.1 的 5 个 2026 预认证 CVE 中，123007 已确认并被本地复现为 worker SIGSEGV（需单连接约 119 GiB、≈14.8 h，线上不可行）；42945 / 9256 / 42533 / 15176 均在本地复现为**配置依赖的 worker 崩溃**，且线上 4 个触发全部未命中（目标配置无对应 location 形态）。`PoolSlip×Rift`（9256×42945）是唯一公开的 ASLR 无关 `system()` 形态，但绑定 nginx 1.30.0 / glibc 2.41，**未移植到 1.20.1 / glibc 2.17**；本地提权候选 136270 在 CentOS 7 stock setuid 上验证到“注入生效但无写原语”。应用层现有 7 个 tx 问题，均非代码执行/提权。
- **下一步唯一有理论希望的方向**：本地搭 `CentOS 7 + nginx 1.20.1 + glibc 2.17` 同构靶，重标定 `PoolSlip×Rift` 常量，在 1.20.1 上证明 worker 级 `system()`；在此之前不对线上发溢出载荷。

---

## 1. 最终目标与验收标准

**最终目标（按操作者口径）**：不是“打崩 / 列漏洞”，而是**从外部入口走到目标宿主机 root**，并给出可复现的完整证据链。

验收标准：

1. 对 `txzxkf.com`（`38.55.99.8`）取得可复现的 root 链路（至少 worker 执行 → 本地提权到 root 两段均在本地/线上验证通过，且不依赖破坏性 DoS）。
2. 若经充分验证确认当前无可行远程 root 链：交付“阴性结论 + 全部证据 + 修复建议 + 未闭环项”，不得把 DoS/崩溃或数据越权包装成 root 进展。
3. 全过程遵守第 4 节纪律红线，所有测试副作用有清单、可交给运营方清理。

---

## 2. 目标资产与身份速览

### 2.1 txzxkf.com（`38.55.99.8`，香港 AS42960 VH Global）

| 项 | 值 |
|---|---|
| 开放端口（naabu × nmap connect 两法一致） | **22 / 80 / 443 / 2083 / 8443** |
| 80 | nginx 1.20.1，301 → `https://txzxkf.com/` |
| 443 / 2083 / 8443 | 同一 nginx 1.20.1 站点、同一张 LE YR1 证书（`txzxkf.com` + `www.txzxkf.com`）、同一 SPA 首页（33,752 B）、均支持 h2；2083/8443 不是面板 |
| 22 | OpenSSH 7.4p1，仅 password；**对 VPS IP 已被 fail2ban/ IPS REJECT，禁止再探测** |
| 反向代理结构 | `/api/*` **直达 PocketBase**；其余路径 `try_files` 兜底到 SPA index；`/_/`、`/api/settings` 被 nginx 404 |
| PocketBase 服务端版本 | **`[0.27.0, 0.36.0)`**（行为定界）；前端 SDK 0.28.2；仅 `users` / `_superusers` 为 auth 集合，**仅密码**，OAuth2 / OTP / MFA 全关 |
| 前端 | React 19 + Rolldown-Vite SPA；管理端路径 `/mgr-k7v3q9x2tn8w/...` |
| 推断 OS | CentOS 7 系（glibc 2.17、kernel 3.10 代；未直接登录确认具体小版本/补丁） |
| 出口纪律 | **对 tx 的一切请求只走 VPS `104.248.156.75`**，单出口、低频 |

已有测试身份 / 残留（均为我方阶段五测试数据，未自删成功）：

- 访客 V1：`wvnj5nfobf3u6j2`（昵称 `zz_probe_lhvu`），V2：`7dhzvvyjownn8lw`
- 测试工单：`gupwc8nxd7y87t1` / `TK20261217891653`、`93gfmexo7i1099s` / `TK20261217027412`
- `tickets` 全库 7 条 = 5 条真实（`user_id` 为空）+ 2 条测试；`messages` 全库 9 条全部在这两张测试工单上（6 + 3，`text`/`agent`，0 附件）
- 测试上传残留 7 个（`phase6_tx/REPORT.md §4`）
- 登录风控：`fails=6`，全局锁定计数不清零；**再失败 1 次会再锁 900 秒 → 禁止调用登录/失败口令**
- `epoch=50`（无变化）；`lock-state` 只读可查

---

## 3. 精确进度

### 3.1 tx 线（最终目标：root — 未达成）

**一句话**：应用层有 7 个已确认问题（下详），nginx/CentOS 老组件面经过全量 CVE 复现评估，**无公开可行的远程到 root 链**；最后两轮线上验证（4 个受控触发 + messages 注入完整影响面）已完成，**当前没有任何待执行的线上动作**。

#### 3.1.1 tx 全部 finding 清单

| ID | 级别 | 内容 | 状态 / 证据 |
|---|---|---|---|
| TX-01 | 高 | `tickets` 访客 `filter=user_id='<自有>' \|\| 1=1` 绕过网关校验，匿名读全站工单（含手机号密文、phone_tail、原因、金额、owner 等） | 已实测，持续成立（当前 totalItems=7）`phase5/`、`phase9_tx/` |
| TX-02 | 高 | 任意访客可 PATCH 任意 `user_id` 为空的工单 `{"user_id":"<自己访客id>"}` 接管，再 `POST /api/rcs/privacy/ticket?id=` 返回明文手机号 | 已用自有测试单实测；**未对真实工单执行**；`phase5/` |
| TX-03 | 中 | 访客对自有工单可任意字段赋值（`admin_note`/`status`/`handled`/`reason` 等 mass assignment） | 已实测（已还原）`phase5/` |
| TX-04 | 低 | PocketBase 默认 `users` 集合开放匿名注册并可取 JWT（与 RCS 业务不打通） | 已实测，测试账号已删；`phase5/` |
| TX-05 | 中 | `rcs_uploads` 匿名上传任意类型并公开托管（`/api/files/rcs_uploads/...` 匿名 200；无 MIME/扩展名校验，未形成内联 XSS/RCE） | 已实测，残留 7 文件；`phase6_tx/` |
| TX-06 | 低 | nginx 管理路径拒绝规则可按原始 URI 百分号编码绕过（如 `/api/%73ettings` → PB 401；PB 自身鉴权仍有效） | 已实测 `phase9_tx/` |
| CVE-PB-01 | 中 | PocketBase 服务端版本命中 CVE-2026-82410（worker goroutine 未捕获 panic，**整进程 DoS**，无公开触发路径） | 版本命中，仅记录未测试 `phase9_tx/`、`phase10_tx/` |
| CVE-PB-02 | 不适用 | CVE-2026-44166（OAuth2 预劫持）因 OAuth2 全关不适用 | 已判定 `phase9_tx/` |
| PH10-01 | 严重 | CVE-2026-123007 nginx HTTP/2 流控内存破坏：目标 443 非破坏性 oracle 判定 `ACCEPTED_OVER_QUEUED`（与漏洞版一致）；本地 1.20.1 用 Rapid7 PoC / `rapid7_target_ready.py` 复现 worker SIGSEGV；kit 在 1.31.8 本地实现完整 RCE（uid 101） | 目标漏洞确认；**线上未跑放大段**（需 119 GiB 同连接）`phase10_tx/REPORT.md §1` |
| PH10-02 | 中（阴性） | CVE-2018-15473 OpenSSH 用户名枚举：publickey 关闭、password 空载荷对有效/无效用户同回 `DISCONNECT_NO_FAILURE_MSG` → 无 oracle | 不可触发 `phase10_tx/REPORT.md §2` |
| PH10-03 | 中（仅前提） | CVE-2023-48795 Terrapin：无 `kex-strict-*` 且提供 chacha20-poly1305/CBC-EtM；利用需 MITM，未实施 | 仅前提确认 `phase10_tx/REPORT.md §2` |
| PH10-04 | 高（不可触发） | CVE-2026-82410 同 CVE-PB-01 | 无公开触发路径，未测试 |
| PH10-05 | — | 其余 nginx 2026 UAF/溢出/死循环（137663/123633/123634/121810/113425/141133 等） | 评估后未在线上测（多数无公开 PoC 或前提不成立）`phase10_tx/REPORT.md §3` |
| PH10-KIT-01 | 工具评估 | 课程 kit（`nginx-h2-rce-kit-full.tar.gz`）在本地 `nginx:1.31.8` Debian13 上 576.97s / 119.02 GiB 实现未认证 RCE（`/tmp/kit-proof` 属主 `101:101` = nginx worker）；对 1.20.1 在画像阶段失败（`runtime HTTP profile failed`，0 GiB） | 1.31.8 本地成功；1.20.1 不适用 `phase10_tx/kit_provided/ASSESSMENT.md` |
| PH10-SPEED-01 | 测量 | VPS→目标实测：上行 ~2.4 MB/s、下行 ~1.9 MB/s（≈15–20 Mbps），并行不扩容；119 GiB ≈ 14.8 h | 已测 `phase10_tx/REPORT.md §3.7` |
| PH10-PATH-01 | 评估 | 换 VPS 无效（受目标侧带宽+单连接计数约束）；本机 Windows 直连会暴露真实 IP 且丢包 25%/RST；Clash 出口为第三 IP 且 ≤0.33 MB/s；本机只能当控制端 | 仅测自有链路，目标零请求 `phase10_tx/REPORT.md §3.8` |
| PH10-ALT-CVE-01 | 中（本地） | 另 4 个 nginx 1.20.1 公开预认证 PoC 本地全部复现 worker 崩溃（1.31.9 对照不崩）：42945 Rift（`/api/A*349+'+'*969` → signal 6）、42533 map（`X-Gadget: C*16384` → signal 6）、15176 alias（`/'s'*3999/hit` → signal 11）、9256 PoolSlip（`/v/'+'*2000` → signal 6） | 仅本地配置依赖崩溃，无线上 RCE `phase10_tx/alt_cve/CANDIDATES.md` |
| PH10-ROOT-CHAIN-01 | 评估 | 多 CVE 组合到 root：唯一公开 ASLR 无关链 = `CVE-2026-9256 PoolSlip × CVE-2026-42945 Rift`（参考仓库 `y198nt/Nginx-chain-Rift-Poolslip@b92f65aa`，nginx 1.30.0 / glibc 2.41，~90% 每 worker 成功，worker uid 101）；未移植 1.20.1 / glibc 2.17。本地提权：GhostLock el7 需 root-in-namespace 特权容器；Fragnesia 需 espintcp(5.6+)；CopyFail 需 algif_aead；nginx2root SCTP 需 4.15+——均不适用/未证。CVE-2026-136270 在 `centos:7` 上验证：stock setuid（chsh/mount/su/umount 等 10 个）存在 gettext→printf 族格式串调用点；nobody 运行 setuid `chsh` + `LANG=LC_ALL=ja_JP.UTF-8 OUTPUT_CHARSET=ISO-2022-JP` 输出出现 `^[$B%*%W%7%g%s^[(B`（**注入真实生效**）；但 `__printf_chk` 遇到可写段格式串含 `%n` 直接 SIGABRT（`*** %n in writable segment detected ***`），且 ja 目录（shadow/util-linux/glibc）转换生成 `%s`×1325、`%d`×105、**`%n`×0** → 仅泄露/崩溃级，无写原语；且只能本机 exec，不能远程投递 | `phase10_tx/alt_cve/ROOT_CHAIN_PLAN.md`、`evidence/root_chain_local_20261218.txt` |
| PH10-MSG-INJ-01 | 高 | `messages` 重复 TX-01 同类 filter 注入：`GET /api/collections/messages/records?filter=ticket='<自有>' \|\| 1=1` → 全库 9 条；无 filter 401；返回键含 `content`/`attachment_url`/`sender_id` 等 | 已实测（当前全库仅 9 条测试数据，0 附件）`phase10_tx/evidence/msg_leak_confirm_20261218.json` |
| PH10-ROUTEDIFF-01 | 阴性 | PB 0.27–0.36 路由差异：rcs_users/rcs_admins/tickets 均非 auth 集合；`impersonate/x` 401（仅 superuser）；`links/verify`/`ref/check?code=xnvnnufu` 无效（`owner_code` 非代理码）；epoch 仍 50；`block-check` 返回真实出口 | `phase10_tx/evidence/pb_route_diff_20261218.json` |
| PH10-ONLINE-TRIGGER-01 | 阴性 | 直接对目标 443 单发 4 个触发（2:54 CST）：42945 `/api/A*349+'+'*969` → **404 PB JSON**（`/api/*` 直代 PB）；9256 `/v/'+'*2000` → 200 SPA 33,752B；15176 `/'s'*3999/hit` → 200 SPA；42533 `X-Gadget: C*16384` → **400 Request Header Or Cookie Too Large**（头缓冲 <16KB）。触发前后 `/api/health`=200/51B、`/`=200/33,752B，无 502/重置，**全部未命中，目标配置无任何触发形态** | `phase10_tx/evidence/online_trigger_20261218.{json,txt}`、`REPORT §3.13` |
| PH10-MSG-IMPACT-01 | 高（影响面） | 任意访客可分页全量枚举全站 `messages`：基线自有 6 → `\|\| 1=1` 9（自有 6 + 第二测试单 3）；`\|\| id!=''` 亦 9；`perPage=5&page=2` 可翻页取完；元数据 9 条全 `text`/`agent`/0 附件；全库仅这 9 条测试数据；`tickets` 基线 2 → `\|\|1=1` 7（pending 5 / rejected 2）；其他集合 401、`rcs_admins` 403。`AND`/小写 `or` 返回 400（语法拒绝，不是修复） | 已完整评估 `phase10_tx/evidence/msg_impact_20261218.{json,txt}`、`REPORT §3.14` |
| PH10-RIFT-LAB-01 | 能力证明（本地） | 本地同构靶（CentOS 7 + nginx 1.20.1 源码 + glibc 2.17）PoolSlip×Rift 链 worker 级 `system()` 连续 2 次成功（`uid=999(nginx)`，随后 worker 在 `pool->large` 处 SIGSEGV 属预期）；目标零请求；线上配置不命中（§3.13） | 已证明，本地 `phase10_tx/REPORT.md §3.15`、`c7lab/evidence/v5f_run.log` |
| PH10-STAGE2-01 | 阴性（本地评估） | 阶段 II（worker→root）本地评估：136270 OUTPUT_CHARSET 穷举（79 语言 / 167 .mo / 96,774 msgstr × 1,178 字符集 / 232 行为）仅 32 条转换生成 `%n`，均不在 setuid 非 FORTIFY warn/err 槽位（146 调用点 / 128 gettext 槽位 / 91 msgid）；91 个 sink msgid 转换后 `%n`=0；容器无 polkit/sudo；CVE-2024-2961 已修且转换块有 8B 余量；内核 LPE 容器内不可忠实复现 | 阴性，阶段 II 无可用链；`phase10_tx/REPORT.md §3.16`、`c7lab/evidence/stage2_*` |
| PH10-STAGE2-02 | 阴性（本地评估） | CVE-2024-2961 × OUTPUT_CHARSET 收尾：未修 glibc 2.17-317（`c7old`）SS2 `U+4E0F`/SS3 `U+3400` 触发 3B 越界写（`written=4099`/N=4096）；gettext 转换块（4080B，`outend=freemem+freemem_size-8`）内 4072..4074 被写、块外 canary 完好，FULL_OUTPUT 后 realloc 重转成功 → 被 8B 余量吸收；已修 2.17-326 无越界；setuid 不直接 import iconv | 线索关闭，无阶段 II 写原语；`phase10_tx/REPORT.md §3.16.3`、`c7lab/evidence/stage2_cve2961_*` |
| PH10-STAGE2-03 | 阴性（本地评估） | 阶段 II-B worker 视角本地提权面审计（`c7nginx`，CentOS 7.9.2009）：nginx uid 999 `CapEff=0`；文件能力仅 `newuidmap/newgidmap`（`newuidmap 1 0 0 1` 被属主校验拒，`/etc/subuid`/`subgid` 空且 root 0644 不可写）与 `ping/arping/clockdiff cap_net_raw`；可写路径仅 `/var/log/nginx/{access,error}.log`，无 world-writable（/tmp 外）；`/etc/shadow` 不可读、`/etc/ld.so.preload` 不存在、`/etc/ld.so.conf.d` 不可写、`/root` 不可读、无 cron/systemd/docker.sock；SUID 14 个不变、均不 import iconv；sysctl 为宿主 6.8 值仅参考 | 阶段 II 无本地路径；`phase10_tx/REPORT.md §3.17`、`c7lab/evidence/stage2b_worker_audit.txt` |
| PH10-RIFT-RPM-01 | 能力证明（本地） | 阶段 I 移植到 nginx.org EL7 RPM 构建（`c7rpm` = centos:7 + `nginx-1.20.1-1.el7.ngx`，glibc 2.17-317）：PoolSlip×Rift 标定 `H0_OFF=0xfc030`、`CMD_HOLDER_OFF=0x27680`（`S=0xfc040`、`T=0x2070`），实弹 2/2 成功（另 1 次早期成功，共 3/3），`/tmp/rce_proof` = `uid=999(nginx)`；启动环境不同（`/` vs `/lab`）H0/CMD 偏移差 0x10 须重标定 | 本地证明，目标零请求；目标配置不命中（§3.13）；`phase10_tx/REPORT.md §3.18`、`c7lab/evidence/v5r_*` |
| PH10-RPM-SURF-01 | 阴性（本地审计） | 阶段 II-C：nginx.org EL7 RPM 默认安装面（`c7rpm` + logrotate-3.8.6）worker 视角审计：可写仅 `access/error.log`（640 nginx:adm）+ 5 个 `/var/cache/nginx/*_temp`（700 nginx:root）；`/var/log/nginx` 目录、`/run`、`/etc/nginx`、`/etc/logrotate.d/nginx`、unit、二进制均不可写；logrotate/systemd 的 root 消费者对象不可篡改 → 无 worker→root 路径；构建含 FORTIFY_SOURCE=2/stack-protector-strong/PIE/RELRO/BIND_NOW | 阴性；`phase10_tx/REPORT.md §3.19`、`c7lab/evidence/stage2c_rpm_surface_audit.txt`；加固补入 REMEDIATION_TX §3.3 |
| PH10-VM310-01 | 能力证明（本地，阶段 II 闭合） | 阶段 II-D：VPS QEMU/KVM 真实 CentOS 7.9.2009（内核 3.10.0-1160，SELinux Enforcing，295 包）默认面实测：`kptr_restrict=1`、`dmesg_restrict=0`、`perf_event_paranoid=2`、`yama ptrace_scope=0`、`user.max_user_namespaces=0`（userns 关闭）、`fs.protected_hardlinks/symlinks=1`、非 root `bpf()` EPERM；**默认 setuid `pkexec`（polkit-0.112-26.el7）→ CVE-2021-4034 PwnKit 以 labuser(1000) 实测 `uid=0(root)` 并读 `/etc/shadow`**（`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版）→ 未升级的 CentOS 7.9 2009 ISO 上 worker→root 闭合；升级 polkit ≥0.112-26.el7_9.1 / sudo ≥1.8.23-10.el7_9.1 或去 pkexec setuid 即关闭 | 本地 VM 证明，目标零请求；线上补丁状态未知，需操作者授权只读核对或按 REMEDIATION_TX §3.3 升级；`phase10_tx/REPORT.md §3.20`、`c7lab/evidence/vm310_*` |
| PH10-VM310-02 | 阴性（修复验证，本地） | 阶段 II-E：真实 3.10 VM 内升级 `polkit-0.112-26.el7_9.1` + `sudo-1.8.23-10.el7_9.3` 后 PwnKit PoC 复测 `exploit_rc=1`、无 root 证明文件；`/etc/sysctl.d/99-hardening.conf` 设 `dmesg_restrict=1`/`yama.ptrace_scope=1`/`perf_event_paranoid=3` 后非 root `dmesg` EPERM、`perf_event_open` EACCES、`bpf()` EPERM、`unshare -U` EINVAL → REMEDIATION_TX §3.3 第 3/4 条实测有效 | 本地 VM 验证，目标零请求；线上按 REMEDIATION_TX §3.3 执行升级与 sysctl | `phase10_tx/REPORT.md §3.21`、`c7lab/evidence/vm310_centos7_remediation_verify.txt` |
| PH10-VM310-03 | 阴性（SELinux 阻断，本地实测） | 阶段 II-F：真实 3.10 VM 装 nginx.org RPM + systemd 启动（master root / worker nginx uid 997，域 `httpd_t`，非 nginx_t），polkit 降回 0.112-26.el7；默认 `httpd_tmp_exec=off` 下 httpd_t 不能执行 /tmp 中自建文件（`httpd_tmp_t`）→ AVC `denied { execute }`，worker→PwnKit 被 SELinux 阻断；`setsebool httpd_tmp_exec on` 后得 `uid=0(root) context=httpd_t`（受限 root，读 `/etc/shadow` 仍拒）；unconfined_t 对照得完全 root | 本地 VM 实测，目标零请求；线上补丁/SELinux 状态未知；加固：保持 Enforcing、保持 `httpd_tmp_exec=off`、nginx 走 systemd unit、仍升级 polkit/sudo（REMEDIATION_TX §3.3/§7） | `phase10_tx/REPORT.md §3.22`、`c7lab/evidence/vm310_centos7_selinux_nginx*.txt` |
| PH10-VM310-04 | 能力证明（本地，分支 ② 实证） | 阶段 II-G：真实 3.10 VM 内手工从 root shell 启动 nginx（非 systemd）→ master/worker 全为 `unconfined_u:unconfined_r:unconfined_t:s0`；uid 997 unconfined_t 的 worker 域 PwnKit → `uid=0(root) ... unconfined_t` 并读 `/etc/shadow`（完全 root）；恢复 systemd 启动后 worker 回到 `httpd_t`、`httpd_tmp_exec=off` | 本地 VM 实证，目标零请求；线上需核对 `ps -eo user,pid,label,args | grep nginx` 是否 `httpd_t`（面板/脚本启动常为 unconfined_t）；加固见 REMEDIATION_TX §3.3/§7 | `phase10_tx/REPORT.md §3.23`、`c7lab/evidence/vm310_centos7_selinux_nginx_manual.txt` |
| PH10-PANEL-01 | 信息（只读指纹，无新 root 路径） | 线上 2083/8443 为同站重复 nginx 监听；发现隐藏管理入口 `/mgr-k7v3q9x2tn8w` 与自建网关 `/api/rcs/*` admin API（PBKDF2 登录 + `x-rcs-gate` ~30 天 + lock-state）；未认证 `/api/rcs/me`、`/session` 401；无硬编码密钥、无未授权访问、无 root 路径 | 目标只读 GET/HEAD（VPS 发出，无登录无凭据）；应用层整改项：隐藏路径移出公开路由表、管理面 IP 限制、缩短 gate、服务端验证码、关 2083/8443 | `phase10_tx/REPORT.md §3.24`、`c7lab/evidence/target_panel_probe.txt`、`phase10_tx/evidence/recon_panel/` |
| PH10-PANEL-02 | 信息（阴性，只读矩阵） | 补全 49 个前端 chunk 得到完整 admin 网关契约（新增 `data/counts`、破坏性 `data/purge`、`reads`、`presence`、`device/reads`、`netinfo`、`meet/hit`）；未认证 27 条 GET：19×401（18 个统一 `登录已失效` 48B + `/blocks` 35B `未登录`）、6 个公开 200（health/epoch/app-webex/netinfo/block-check/ref-check，无敏感数据）、3×404（lock-state 无头、`links/verify` 码 oracle、privacy/key GET）；网关统一强制 `x-rcs-gate`，无未授权访问、无泄露、无 root 路径 | 已实测（只读 GET，VPS 单出口，1 req/s，27 请求，无凭据无登录）；整改：`data/purge` 二次确认+上限+super_admin+审计+管理面 IP 限制 | `phase10_tx/REPORT.md §3.25`、`phase10_tx/panel_api_probe.py`、`phase10_tx/evidence/panel_api_matrix_20261218.{txt,json}`、`phase10_tx/evidence/recon_panel_all/` |
| PH10-GWDISC-01 | 信息（阴性，发现扫描） | 386 条只读 GET：32 路径归一化变体无绕过（401/404/403 nginx）、10 头覆盖全 401、117 PB 集合名全 401（含不存在名，无存在性 oracle）、190 网关路由词无隐藏端点（18 已知 401/183 404/5 公开 200） | 已实测（VPS 单出口，1 req/s，无凭据无登录无写） | `phase10_tx/REPORT.md §3.26.1`、`gateway_disc_scan.py`、`evidence/gw_disc_20261218.{txt,json}` |
| PH10-JOIN-01 | 信息（阴性，线索关闭） | PB filter `@collection.<coll>.<field>`（EXISTS 盲布尔 oracle）在目标上对非 superuser 返回 403 `Only superusers can filter by @collection.`；本地 PB 0.35 验证为 PB 层守卫 | 10 条只读 GET（仅自有测试数据）；线索关闭 | `REPORT §3.26.2`、`pb_join_oracle_probe.py`、`evidence/pb_join_oracle_20261218.*` |
| PH10-POST-01 | 信息（阴性） | 11 个 POST-only 管理路由空体 → 全 401（鉴权先于校验）；8 个候选 gate 值 → 全 401；边界用例无栈/字段泄露；破坏性路由未调用 | 34 条请求（19+15），VPS 单出口 | `REPORT §3.26.3`、`post_auth_matrix.py`、`edge_probe2.py`、`evidence/post_auth_matrix_20261218.txt`、`evidence/edge_probe2_20261218.txt` |
| PH10-APP-01 | 中（供应链/陈旧客户端） | 分发 APK `kefu-app-v9.apk`（com.tencent.kfservice v8.0）硬编码明文 HTTP 旧后端 `103.149.201.6`（已下线）与静态 40 位 hex token `97bdd23a…`（`x-rcs-app`）；token 在当前网关当 `x-rcs-app`/`x-rcs-gate` 均 401（无效，不构成绕过）；字符串 `zaka.live`（CF NS，无 A） | 已静态逆向 + 6 条网关 GET 核验；整改：下架/替换 APK 指向 https://txzxkf.com、轮换 token | `REPORT §3.26.4`、`evidence/apk_probe/`、`evidence/app_token_probe_20261218.txt` |
| PH10-CVEHUNT-01/02/03 | 信息（阴性/1 本地候选） | 按缺口逐服务查 2025–2026 CVE：nginx 1.20.1 新增 5 命中全配置依赖（无默认面 RCE/无可用泄露）；OpenSSL 1.1.1 无服务端 RCE；SSHole 需 musl 不适用；PocketBase 仅 DoS/OAuth2；Go 仅 DoS；3.10 对新 LPE 全不适用；**新候选 CVE-2026-41651 PackageKit Pack2TheRoot（0.8.1–1.3.4，需已安装+D-Bus，待 VM 验证）** | 公开情报，目标零请求；VPS 本地容器 `rpm -q` 只读 | `phase10_tx/CVE_GAP_HUNT_20261218.md`、REPORT §3.27 |
| PH10-VM310-PKGKIT-01 | 能力证明（本地，阶段 II 新原语） | 起 3.10 VM 验证 CVE-2026-41651 PackageKit：最小化 ISO 未装 PackageKit；装 `PackageKit-1.1.10-2.el7.centos` 后 labuser(1000) 用 python2-dbus 复刻 PoC 2/2 成功，`/var/tmp/.suid_bash`（SUID root）→ `euid=0(root)` 读 `/etc/shadow`；polkit 默认 auth_admin 认证失败仍安装成功；`httpd_t` 可达性未验证（runcon entrypoint 伪阴性） | 本地 VM 实证，目标零请求；目标是否装 PackageKit 未知；已清理 SUID/payload 并 poweroff | `phase10_tx/REPORT.md §3.28`、`phase10_tx/evidence/pkgkit_lpe_vm310_20261218.txt`、`phase10_tx/pkgkit_probe_vm.py` |
| PH10-GAPMAP-01 | 分析（阴性） | 逐链精确缺口 + CVE 检索 + 前提分类（T1 算术下界/T2 nginx.conf 指令/T3 运行期状态/T4 主机环境/T5 可控上游或 DNS）：补缺口的 CVE = 0；仅 T3 可远程创造且只到 DoS/崩溃（123633 连接槽压力、141128/118899 TLS1.3、123007 oracle）；更正 sudo 修复版为 1.8.23-10.el7_9.1（7.9.3 已修）、40701 需 mTLS | 目标零请求；仅 VPS 本地 VM 实测 | `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`、REPORT §3.29 |
| PH10-VM310-HTTPD-01 | 能力验证（本地，阶段 II 闭环阴性） | worker 域 `httpd_t`(uid 1000) 实测：PackageKit D-Bus `CreateTransaction` 被 SELinux 拒（0 matched rules，destination packagekitd），`httpd_t` 对 `rpm_script_tmp_t` 无 execute；sudo 7.9.3 已修且 `httpd_t` 下无 type_transition（仅受限 root）；内核 `algif_aead/algif_skcipher/espintcp/tls` 全 ABSENT → 默认 systemd+Enforcing+`httpd_tmp_exec=off` 下 worker 域无可用 LPE | 本地 VM 实证，目标零请求；nginx 二进制已恢复、VM poweroff | `phase10_tx/REPORT.md §3.29`、`phase10_tx/evidence/vm310_httpd_reach_20261218.txt`、`phase10_tx/c7lab/scripts/vm310/vm310_httpd_reach.sh` |
| PHASE32B-01 | 待输入（UNKNOWN） | TX nginx worker SELinux 运行态画像：授权方主机只读快照未提供，`/etc/os-release`+`uname`、`getenforce`、master/worker context、启动方式（systemd/PM2/面板）、polkit/sudo/PackageKit/kernel/glibc 版本、`httpd_tmp_exec`、worker UID/GID/Cap、PackageKit 状态 9 项全部 UNKNOWN；`unconfined_t` 启动条件 = UNKNOWN；不据 SSH banner/nginx 版本推断域 | 目标零请求；仅本地文档；待操作者在主机执行 `phase32b/collect_host_snapshot.sh` 回传只读输出 | `phase32b/REPORT.md`、`phase32b/runtime_snapshot.json`、`phase32b/root_boundary_matrix.md`、`phase32b/collect_host_snapshot.sh` |
| PHASE33A-01 | 已做（只读分析，目标零请求） | TX 自定义 RCS 管理面/服务端入口专项：61 端点矩阵（37 admin/9 public/3 auth/2 visitor/9 PB/1 files），匿名 0 exec、管理面仅 CRUD/配置/日志/purge（非 RCE）、应用层缺陷无已证 exec sink、`rcs_uploads` 无服务端白名单但无执行、gate 为 30 天 bearer 且服务端校验 UNVERIFIED；缺 Go 源码/PB rules/部署配置 → 服务端 authz/digest/hook 不可审 | 无线上动作；待运营/授权方交付 Go 网关源码、`pb_migrations`/collection rules、`nginx -T`、Go 进程 unit | `phase33_tx_a/REPORT.md`、`endpoint_matrix.json`、`authz_matrix.md`、`upload_storage_audit.md`、`dataflow_map.md`、`findings.json` |
| PHASE33B-01 | 待输入（UNKNOWN） | TX 线上运行时身份与 Stage II 条件核验：无主机快照 → worker 域 / SELinux 状态 / `httpd_tmp_exec` / polkit / sudo / PackageKit / caps 等 12 项全 UNKNOWN；PwnKit 与 PackageKit 在真实 worker 上均未确认适用（lab 完全 root 分支需 `unconfined_t`）；若 Stage II 有候选，Stage I 必须是 worker 域内代码执行 | 目标零请求；主机管理员只读运行 `phase32b/collect_host_snapshot.sh` 并回传输出（回传前去 token）；若实测 `httpd_t`+Enforcing 不再复跑 PwnKit/PackageKit/sudo | `phase33_tx_b/REPORT.md`、`runtime_snapshot.json`、`lpe_compatibility_matrix.json`、`root_boundary_decision.md` |
| PHASE33B-02 | 已做（自动化+lab 验证，目标零请求） | UNKNOWN→KNOWN 通道：无目标凭据/快照（穷尽核查），目标 12 项仍 UNKNOWN；新增 `apply_host_snapshot.py`（快照→known+A–E，`--update-target` 回填）；collector v2 增 pkexec setuid/PackageKit changelog/cgroup-ns-容器探测；VPS 本地 lab VM310 端到端验证 9/9 段、A=httpd_t/B=Enforcing/C=YES/D=NONE_IN_WORKER_DOMAIN，3 组合成自测通过 | 主机管理员在目标上只读运行 `phase32b/collect_host_snapshot.sh` 回传输出，然后 `python phase33_tx_b/apply_host_snapshot.py <file> --label TARGET --update-target` | `phase33_tx_b/apply_host_snapshot.py`、`phase33_tx_b/lab_validation/*`、`phase33_tx_b/selftest/*` |
| PHASE33B-03 | 已做（v3 脚本+lab 验证+SCTP 外部探测，目标只读 1 次） | 采集脚本 v3 增 SCTP 状态/sysctl、防火墙 proto132、worker CAP_NET_RAW+packet/sctp socket SELinux、userns 限制、运行中 nginx 二进制 provenance（exe/sha256/rpm -qf/-Vf/changelog/运行 `-V`）、`nginx -T` 过滤；lab VM310 15/15 段验证通过；SCTP 外部探测 20/20 filtered host-prohibited ttl 56（目标 echo ttl 56）→ 外部 SCTP 入口关闭 | 主机管理员只读运行 v3 脚本回传；`python phase33_tx_b/apply_host_snapshot.py <file> --label TARGET --update-target` 得 P1–P4 主机侧 known 值 | `phase32b/collect_host_snapshot.sh`（v3）、`phase33_tx_b/apply_host_snapshot.py`、`phase33_tx_b/evidence/sctp_probe_20261219.txt`、`phase33_tx_b/lab_validation/v3/*` |
| PHASE33B-04 | 已做（只读，目标零写入残留） | 非 root 采集器 `collect_host_snapshot_noroot.sh`（lab 15/15 验证，可确认 4 项主机事实中的大部分）；PB superuser API 经编码绕过可达但全 401/通用 400，PB 0.35 lab 无 superuser→文件写/执行；users 公开注册 token 被拒；login-salt 无 oracle | 若有主机普通用户入口，运行 noroot 脚本回传；否则保持监控新 CVE | `phase32b/collect_host_snapshot_noroot.sh`、`phase33_tx_b/evidence/pb_superuser_encoded_20261219.txt`、`phase33_tx_b/lab_validation/noroot/*` |
| PHASE33B-05 | 已做（lab，仅 VPS 本地实例，目标零请求） | PB 0.35.0 假设已持 superuser：可续期/改 settings/建 collection+传文件/建备份+恢复，但备份名与文件名遍历全被净化、zip 仅含 db、view 查询多语句/ATTACH/DROP 全 400、备份下载 403；**无 superuser→任意文件写/命令执行/SQL 任意语句** | 该面封闭，不再投入 | `phase33_tx_b/pb_superuser_escalation_lab.py`、`phase33_tx_b/evidence/pb_superuser_escalation_lab_20261219.{md,raw.txt}` |
| PHASE33B-06 | 已做（目标 4 请求，1 匿名埋点残留） | 匿名 `POST app/hit`、`meet/hit` 返回 `{"ok":true/false}`，无 gate、无回显、无注入面（可刷计数，低危）；nginx 2026 年 41 条公告复扫：适用 1.20.1 的 RCE 类全为配置门控，无配置的仅 DoS/mail 模块；**无新无条件 Stage I** | 维持监控新公告；唯一可推进项仍是拿普通用户入口跑 `collect_host_snapshot_noroot.sh` | `phase33_tx_b/evidence/anon_beacon_and_nginx_advisory_sweep_20261219.md` |
| PHASE33B-07 | 已做（只读；1 测试账号已删；VPS lab 已停） | nginx 编码绕过直达 PB 后用公开注册 users token 测 PB 原生规则：`users` 匿名列表空、已认证仅见自己 1 条、可读删自记录；`tickets/messages/rcs_users/rcs_settings/rcs_uploads` 被网关按解码路径接管 401；`rcs_admins` 到 PB 但 403；`_superusers/settings/backups/crons/logs` 全 401。PB 直连数据面无新增泄露。tx 线公开面可做项归零 | 无线上动作；仅剩主机只读入口（非 root 采集器）或新 CVE 情报 | `phase33_tx_b/evidence/pb_direct_users_token_20261219.txt` |
| PHASE33B-08 | 已做（只读 16 GET） | users 集合 auth-methods：oauth2 关/providers 空、MFA/OTP 关、仅 email+password（CVE-2026-44166 不适用）；rcs_users 非 auth 集合(404)。新增 `tx_fingerprint_watch.py` + 基线 `tx_baseline_20261219.json`（7 探针，复跑 TOTAL_CHANGED=0），用于发现整改/升级 | 每次接手先跑指纹比对；仅主机只读入口或新情报能重开 | `phase33_tx_b/tx_fingerprint_watch.py`、`phase33_tx_b/evidence/users_auth_methods_and_watch_baseline_20261219.txt` |
| PHASE33B-09 | 已做（4 只读 GET + 1 TCP 尝试） | PB 管理 UI 编码路径 `/%5f/`、`/%5f/login`、`/%5f/index.html` 均 nginx 404（编码不绕过 `/_/` 规则）；目标 22 从 VPS 仍 Connection refused（REJECT 未解除）。tx 线无新增面 | 无线上动作；等主机入口或新情报 | `phase33_tx_b/evidence/pb_admin_ui_encoded_and_ssh_recheck_20261219.txt` |
| PHASE33B-10 | 已做（只读 + 被动 OSINT；测试账号已删） | DNS 无子域/通配符；80 端口确认 nginx/1.20.1；网关归一化（%61dmins 401、//admins 与 ./admins 301、其余 404）无绕过；PB JWT/users id 作 x-rcs-gate 均 401；Wayback 旧构建 index-CN2p3oiy.js 的 26 个 /api 路径全是现有矩阵子集，旧 admin 分片未归档；grep.app/GitHub 0 命中；NGINX2Root 公开情报与 gap map 一致（123007 T1、123633 T5、其余需 HTTP/3/resolver/mail） | 无线上动作；仍等主机入口或新情报 | `phase33_tx_b/evidence/recon_osint_and_norm_probe_20261219.txt` |
| PHASE33B-11 | 已做（反证审计；本轮目标 9 只读请求 + PB 0.27 lab 零目标请求） | 逐条回查既有结论：成立项见审计表；修正 3 处（B1 编码 tickets 匿名 404/带 token 才 401 网关；B2 users 自删走明文路径 204、编码单记录 404；B3 443 今日不再吐版本，仅 80 端口可见 1.20.1）；补齐：PB 0.27.0 lab 与 0.35 行为一致（superuser 仍无文件写/执行）、TX-01 复测仍有效、TRACE 405、CORS `*` 无凭据、netinfo `?ip` 被忽略、nginx 2026 命中 31 条无默认配置 RCE（137663 需 subrequest） | 无线上动作；结论不变（Stage I 0 / root 链 0） | `phase33_tx_b/AUDIT_RECONCLUSIONS_20261219.md`、`phase33_tx_b/evidence/pb027_range_lab_20261219.txt` |

#### 3.1.2 tx 当前能力与边界

- **能做的（已证明）**：匿名访客即可读全站工单元数据与手机号密文（TX-01）；可接管空 `user_id` 工单并取明文手机号（TX-02，未对真实单执行）；可读全站聊天消息（PH10-MSG-INJ-01，当前仅测试数据）；可匿名上传并公开托管任意文件（TX-05）；本地已验证 5 个 nginx CVE 的 PoC/崩溃，其中 123007 线上漏洞状态确认。
- **不能做的（已证明/已评估）**：无远程 shell / RCE（线上配置不命中 4 个配置依赖原语；123007 单连接 119GiB 不可行）；无法从 PB 拿管理员（`/_/` 被 nginx 拦截、OAuth2 关闭、CVE 不适用）；无法经 SSH 进入（仅 password、枚举阴性、22 已被封）；无法离线伪造 gate（服务端签发）；无法从 nginx 1.20.1 + CentOS7 直接组合到 root。
- **线上最后状态**：一切可用性正常（`/api/health` 200、`/` 200、`/api/collections/...` 鉴权正常），无新增真实数据损坏。
- **tx 当前唯一 pending / 有价值方向**：VPS 本地搭 `CentOS 7 + nginx 1.20.1 + glibc 2.17` 同构靶，把 `PoolSlip×Rift`（9256×42945）的 libc `system` 偏移、堆几何、`N_PAD/K_ESC/TARGET_OFF/REC_RUNS` 等重标定，在 1.20.1 上证明 worker 级 `system()`；成功前**不要**对线上发溢出/崩溃载荷（目标配置已证明无对应形态）。应用层继续纯外部探测收益已很低，可转修复建议交付。

### 3.2 阶段文件索引（tx 线目录）

| 目录 | 主题 | 关键产物 |
|---|---|---|
| `phase2/` | 初扫（仅引用其中 tx 相关段；该目录同时含其它线数据，交接时不引用） | tx 45 条端点 401 |
| `phase5/` | tx 专攻（访客模型） | TX-01..04；测试访客/工单残留 |
| `phase6_tx/` | tx 上传/OSINT | TX-05；上传残留清单 7 文件 |
| `phase7_tx/` | tx 主机面两法扫描 | 端口无新增；宝塔不可见 |
| `phase8_tx/` | tx 文件穿越收口 | 阴性 |
| `phase9_tx/` | tx PB 版本定界 + 老组件 CVE 面 | TX-06、CVE-PB-01/02 |
| `phase10_tx/` | **tx nginx CVE 专项（当前唯一推进线）** | PH10-01..05、KIT、SPEED、PATH、ALT-CVE、ROOT-CHAIN、MSG-INJ、ROUTEDIFF、ONLINE-TRIGGER、MSG-IMPACT |

> 注：`recon_20261217/phase22/` 目录内是无关的扫描脚本测试文件（testtree/verify_scan），不属于本项目，交接时忽略。

### 3.3 运行环境与遗留进程

- VPS `104.248.156.75`（`wb-src-pentest`，DO sgp1）：存放 `/root/phase10_tx/`（脚本、lab、证据镜像）及 `alt_cve/` 克隆仓库；本地 Docker 靶容器（`alt42945/alt9256/alt15176/alt42533/lab1201/lab318/lab319/rapid7-nginx-h2-default` 等）可能仍在运行，**只绑定本地回环/host 网络，对目标无影响**，可按需清理。VPS 上也保留了若干 `/tmp` 脚本；较新的证据在 `/root/phase10_tx/`（如 `online_trigger_20261218.json`、`msg_impact_20261218.json`）。
- DO 账号共 9 台 sgp1 droplet，最大 2 vCPU/4GB Basic；无高带宽机；更大规格需付费新建；**不要将任何 API token 写入仓库**。
- 工作区 `recon_20261217/` 约 224 MB；tx 原始证据保存在 `phase5/`、`phase6_tx/`、`phase9_tx/`、`phase10_tx/` 的 `evidence/` 下。

---

## 4. 纪律红线（硬约束，不可违反）

1. **目标与出口**
   - 对 `txzxkf.com / 38.55.99.8` 的所有请求**只从 VPS `104.248.156.75` 发出**；单出口、低频。禁止本机（Windows）直连目标，禁止经 Clash `168.144.131.3` 打 tx（已视为第三 IP，不再使用）；禁止使用任何会暴露操作者真实 IP 的路径。
   - **禁止再从 VPS 探测目标 22 端口**：`38.55.99.8:22` 已对 VPS IP 被 fail2ban/IPS REJECT（sshd 本身正常）；再有扫描/畸形 SSH 包会加深封禁。
   - 目标对单源高频请求有 IP 封禁历史：请求间隔 ≥0.5–1 s、单线程 ≤2.5 req/s，禁止并发扫/高并发 fuzz。

2. **成果底线：root，不是崩溃**
   - 操作者明确要求“**需要 root，不是把目标崩掉**”。不要把 worker 崩溃 / 整进程 DoS（如 123007 放大、42533/42945/9256/15176 触发、PB 82410）当作进展或交付；未经操作者明确批准与时间窗口，不得对线上发任何溢出/崩溃/放大载荷。
   - 已批准过的唯一线上触发是 2026-12-18 02:54 的 4 个单发触发（PH10-ONLINE-TRIGGER-01，已执行完毕且全未命中）；之后不再重复。
   - 123007 线上重放（约 119 GiB / 单连接 ≈14.8 h）在当前带宽下**判定不可行，不执行**；不要尝试用多连接/多 IP/家庭机分摊（计数在单 `ngx_http_v2_connection_t`）。

3. **数据与写入边界**
   - **不碰真实用户数据**：只做计数/元数据/自有测试数据读取；不读取或落盘真实用户的聊天 `content`、附件 URL 值、明文手机号/截图、真实工单私密字段；不对真实工单执行接管（TX-02）、解密（`privacy/ticket`）、状态篡改。
   - **不调用登录/口令接口**（`login-submit` 等）：全局失败计数 `fails=6` 不清零，再失败即锁 900s；不做口令爆破、验证码爆破。只允许只读 `lock-state`。
   - **不碰资金/支付/提现/退款/余额写接口**；一切写入仅限自建测试访客/测试工单/测试消息/测试上传，并在操作后尽量清理（无法自删的列入残留清单）；不得改 settings、不得改域名绑定、不得改其他账号资料、不得向真实客服会话/工单写入测试内容。
   - 测试数据命名：沿用现有测试标识并标注 `reason=zz_probe 测试工单（可忽略）`。

4. **操作审批与报告节奏**
   - 任何新的线上利用/写入/放大/触发：**先说明目标、载荷、预期副作用、回滚方式，取得操作者明确批准后再执行**；未批准只做本地靶/离线分析。
   - 每轮工作结束必须落盘：对应 phase `REPORT.md`（新小节）、`findings_*.json`、总 `README.md §21`、`.workbuddy/memory/2026-12-17.md`，并保存原始 JSON/日志到 `evidence/`；不得只口头汇报。
   - 所有对目标请求走 VPS 单出口并在报告中写明请求数/副作用；能零请求的评估不碰目标。

5. **文件与资料纪律**
   - 外部指南/参考资料目录（如 `pentest-stuck-qna`）**只读**，不得改动；本目录 `recon_20261217/` 是唯一数据落点；不要删除 `.workbuddy/`。
   - 禁止递归删除（`rm -rf`/`Remove-Item -Recurse`）及通配删除；清理单个文件用精确路径。
   - 凭据/token（如 `phase*/token*.txt`、测试账号口令所在 findings）为敏感交接件：**只在本工作区保存，不写入报告正文/不外传**；不要把 DO API token 落盘。
   - 交接/后续文档使用中文；不夸大结论：阴性就写阴性，未验证就写未验证。

6. **可用性保护**
   - 不得做会令目标网站/服务不可用的测试（例如 PB 82410 全进程 panic、nginx worker 重复崩溃、连接打满、未授权批量删除等）。
   - 若发现目标出现异常（502/超时/被封），立即停止该方向，查清是否为自身探测所致，并在报告中记录时间线与源 IP。

---

## 5. 踩过的坑与对策

### 5.1 出口与封禁

| 坑 | 表现 | 对策 |
|---|---|---|
| SSH 探针导致 22 被 fail2ban | `ssh_user_enum_probe.py` password 模式第 3 次连接起，VPS→22 返回 `Connection refused`；80/443 正常；check-host.net 4 节点证明 sshd 存活、仅 VPS IP 被 REJECT | **永久停止从 VPS 探测 22**；后续需要时用第三方 check-host 验证服务存活；已收集的枚举/Terrapin 数据足够，不再重测 |
| 本机/代理做替代出口不可行 | 本机 Windows→VPS 直连 25% 丢包、RTT 平均 813ms、SSH 上传 <0.07 MB/s 且 RST；经 Clash 仅 0.25–0.33 MB/s（第三 IP）；经 VPS 隧道 RST 清空累计状态 | 本机只做控制端；不要在 tx 上尝试家庭机/Clash 出口；换 VPS 也不提升（目标侧 2.4 MB/s 上限 + 单连接计数约束） |
| 阶段五曾用本机出口 | `phase5` 一度用本机出口 `123.88.240.169` 直连 | 之后已统一收紧；后续禁止再发生，全部经 VPS |

### 5.2 nginx CVE 与“崩溃 ≠ root”

| 坑 | 说明 | 对策 |
|---|---|---|
| 把 123007 当成可打 | 需 104 GiB `WINDOW_UPDATE` 在同一 `ngx_http_v2_connection_t`/同一 TCP+TLS+h2 连接，119 GiB；目标 ~2.4 MB/s → ≈14.8 h；kit 画像绑定 1.31.8 Debian13 glibc 2.41，在 1.20.1 上 15.24s 即 `runtime HTTP profile failed`（0 GiB）；kit 的 `--cmd` 身份仅 nginx worker uid 101，不是 root | 不再考虑线上 123007；kit 只能作为 1.31.8 参考实现，不能直接打 1.20.1 |
| 四个 1.20.1 PoC 是“配置依赖的崩溃” | 42945 需 rewrite 替换串含 `?` + `set $var $1`；9256 需重叠捕获 rewrite + 多捕获引用；42533 需 regex `map` + 输出前引用捕获 + 请求头 ≥16k 缓冲；15176 需 `alias`+rewrite+`$request_filename`。线上均未命中：`/api/*` 直达 PB、其他路径 SPA 兜底、16KB 头被 400 拦截（头缓冲 <16k） | 不再盲打线上；任何利用需先证明目标配置形态；配置不可见时只能本地同构靶重标定 |
| `PoolSlip×Rift` 参考链不能照搬 | 参考仓库绑定 nginx 1.30.0 / Debian13 glibc 2.41 堆几何（`LIBC_OFF_SYSTEM=0x53110`、`OFF_LIBC_LEAK=1729`、`TARGET_OFF=0xbd0` 等）；目标 glibc 2.17 / 1.20.1；且需 `limit_conn` + 反射 `$args` 的降级页 | 唯一可行路径是 VPS 本地搭同构靶（CentOS7+nginx1.20.1+glibc2.17）逐项重标定；未本地成功前不线上打 |
| `warn`/`gettext` 类格式串不是写原语 | 136270 在 CentOS7 stock setuid 上注入生效（`^[$B%*%W%7%g%s^[(B`），但 `__printf_chk` 遇可写格式串 `%n` 直接 SIGABRT；ja 目录转换只生成 `%s`/`%d`，**0 个 `%n`** → 仅泄露/崩溃 | 不要再把 136270 当提权利用；若换其他 locale/catalog 需验证 `%n` 生成与 FORTIFY 绕过 |
| 内核 LPE 多数不适配 3.10 | GhostLock el7 武器化需 root-in-namespace 特权容器（pagemap PFN/kcore）；Fragnesia 需 espintcp（5.6+）；CopyFail 需 algif_aead；nginx2root 的 SCTP 原语需 4.15+ | 先确认目标 kernel 小版本/配置；无 shell 前这些只是“拿到 shell 后可能用”的候选 |
| 把 worker 崩溃当进展 | 1.20.1 复现均为 `signal 6/11` worker 退出，master 拉起；目标配置不命中时线上只得到 200/404 | 与操作者目标（root）区分；报告写清“崩溃原语 ≠ RCE ≠ root” |

### 5.3 PocketBase / tx 应用层

| 坑 | 说明 | 对策 |
|---|---|---|
| SPA 兜底掩盖真实 404 | 大量路径 `/search/*`、`/lookup`、`/healthz`、`/uploads/...`、甚至 `../../../etc/passwd` 都返回 200 SPA index（33,752B），易误判“可读文件” | 先比对响应长度/md5 与 index；看 `Content-Type`/JSON 信封；对 PB 404 和 nginx 404 分别识别 |
| `/api/*` 直达 PocketBase | 探测显示 `/api/v1/*`、`/api/upload`、`/api/health` 等全部 PB JSON 404/200，不存在 nginx rewrite | 不要按常见 API 网关假设去构造 Rift 路径；线上配置形态已确认 |
| PB filter 语法与网关校验 | 网关要求 filter 含自有 `ticket='...'` / `user_id='...'`；注入用 `|| 1=1`、`|| id!=''` 成功；`AND 1=2`、小写 `or 1=1` 返回 400（PB filter 只认 `||`/`&&`，是语法拒绝不是修复）；其他集合（uploads/visits/replies/notes/settings/users）401、`rcs_admins` 403 | 只对 `tickets`/`messages` 测注入；修复必须服务端按访客强制作用域，不能只做关键字过滤 |
| messages 早期为空导致漏测 | phase5/8/9 时 `messages` 是 0 条，无法证明越权；phase10 出现 3+6 条后才复现成功 | 每次接手先查 `messages` 总数；任何新消息都意味着新影响面；当前 9 条全为测试工单，0 附件 |
| 把 82410 当可用 DoS | 版本命中 `[0.27.0,0.36.0)`，但 advisory 未给远程触发路径；成功即整进程崩溃（全站不可用） | 仅记录，不测试；不要为验证版本去打 |
| `/_/` 管理 UI 被 nginx 挡住 | `/_/` 是 nginx 404；但编码绕过 nginx 规则（`/api/%73ettings` 等）只绕过 nginx，PB 自身鉴权仍有效（TX-06 低） | 不要把编码绕过当授权绕过；`auth-methods` 显示 RCS 集合均非 auth 集合，OAuth2 全关 |
| 登录锁定不清零 | `fails` 达 5 锁 900s，到期计数不归零（现为 6）；再错 1 次即再锁 | 永远不要碰 `login-submit`/口令；接手先只读 `lock-state` 确认 |
| 上传/XSS 误判 | tx 上传 HTML 伪装 .png 时响应 `text/html` 但带 `Content-Disposition: attachment` + `nosniff` → 非内联 XSS | 上传类要同时看 `Content-Type`、`Content-Disposition`、`nosniff`、是否同源可执行 |
| 工具环境小坑 | VPS 无 `bc`（用 `date +%s` 算耗时）；Windows Git Bash 的 `/tmp` 与 Windows `python` 路径不一致（读 `/tmp` 文件用 `cat \| python` 或统一绝对路径）；nginx lab heredoc 正则未加引号会报 `directive "rewrite" is not terminated by ";"`；42533 lab 需把 `large_client_header_buffers` 调到 32k 才能触发（线上 16k 直接 400） | 命令写脚本再上传；引号/编码检查；不凭猜测改目标/配置 |

---

## 6. 关键文件索引与推荐阅读顺序

1. `recon_20261217/README.md` — 总览（先看 §1–§3、§10（tx）、§21 阶段十 tx）。
2. `recon_20261217/phase10_tx/REPORT.md` — tx 线全部细节（§0 总表；§3.7 速度；§3.8 出口；§3.9 其他 CVE；§3.10 root 链；§3.11–§3.16 线上结果与本地阶段 I/II）；正式整改清单：`recon_20261217/phase10_tx/REMEDIATION_TX.md`。
3. `recon_20261217/phase10_tx/alt_cve/ROOT_CHAIN_PLAN.md`、`CANDIDATES.md`、`make_labs.py` — root 链矩阵、4 个本地 1.20.1 靶配置与触发命令。
4. `recon_20261217/phase10_tx/evidence/` — 关键证据：`online_trigger_20261218.*`、`msg_impact_20261218.*`、`msg_leak_confirm_20261218.*`、`pb_route_diff_20261218.*`、`root_chain_local_20261218.txt`、`alt_cve_local_repro_*`、`speed_probe_target.txt`。
5. `recon_20261217/phase5/REPORT.md`、`phase6_tx/REPORT.md`、`phase9_tx/REPORT.md` — 应用层 TX-01..06、PB 版本定界/CVE 核对。
6. 结构化数据：各目录 `findings*.json`；总表在各 `phase*/REPORT*.md` 顶部。
7. 敏感文件（不要在汇报/外部复制）：`phase*/token*.txt`、`phase5/` 中含口令的 findings、`phase10_tx/kit_provided/`（课程工具包）。

---

## 7. 接手第一天检查清单

1. 确认工作区状态：文件是否存在；读本文件 + `phase10_tx/REPORT.md §0/§3.13/§3.14`。
2. 确认 VPS 可达性（仅从控制端 SSH 到 `104.248.156.75`，不要在 VPS 上向目标 22 发任何包）；检查 `/root/phase10_tx/` 脚本与本地 Docker 靶容器状态（可清理，仅本地）。
3. 确认目标可用性基线（如操作者要求做只读检查）：经 VPS 单出口 `GET /api/health`（应 200/51B）、`GET /`（应 200/33,752B）；不要调用登录、不要扫 22。
4. 向操作者确认当前优先级：① 本地同构靶移植 PoolSlip×Rift（推荐，唯一理论 root 方向，需先搭靶不碰线上）；② 仅做修复建议交付（TX-01/02/03/05、PH10-MSG-INJ-01、nginx/PB 升级建议、SSH 源 IP 限制）。
5. 如果继续推进：先在 VPS 本地编译/准备 `CentOS 7 + nginx 1.20.1 + glibc 2.17` 靶（可参考 `phase10_tx/` 下克隆源码与 `alt_cve/lab*` 配置），移植 `y198nt/Nginx-chain-Rift-Poolslip@b92f65aa` 常量并本地验证 worker `system()`；**任何线上触发前再次取得操作者明确批准**。
6. 每轮结束按纪律更新：新 `REPORT` 小节、`findings`、`README §21`、`.workbuddy/memory/2026-12-17.md`、`evidence/` 原始文件。

---

## 8. 当前未闭环事项（交接给下一位）

| 事项 | 状态 | 需要的动作/权限 |
|---|---|---|
| tx PoolSlip×Rift 移植到 nginx 1.20.1 / glibc 2.17 | **已完成（本地）**：`c7nginx` 上 worker 级 `system()` 连续 2 次成功（PH10-RIFT-LAB-01，REPORT §3.15）；目标零请求 | 线上配置不命中（§3.13），无线上动作；后续仅在操作者批准窗口内讨论 |
| tx 136270 写原语 | **已穷举关闭（本地阴性）**：79 语言 167 .mo × 1,178 字符集仅 32 条转换生成 `%n`，均不达 setuid 非 FORTIFY sink；91 个 sink msgid 转换 `%n`=0（PH10-STAGE2-01，REPORT §3.16） | 阶段 II 无可用链；CVE-2024-2961 已本地验证关闭（未修 2.17-317 有 3B 越界但被 gettext 8B 余量吸收，PH10-STAGE2-02） |
| tx worker→root 本地审计（阶段 II-B） | **已做（本地阴性）**：`c7nginx` 以 nginx 身份只读审计——`CapEff=0`、仅日志可写、无 world-writable（/tmp 外）、无 cron/systemd/docker.sock、`newuidmap/newgidmap` 被空 subuid+属主校验拦、SUID 14 个不变、setuid 不 import iconv；sysctl 为宿主 6.8 值仅参考（PH10-STAGE2-03，REPORT §3.17） | 阶段 II 无本地路径；运营侧加固见 `REMEDIATION_TX.md §3.3` |
| tx 阶段 I 移植（EL7 RPM 构建） | **已完成（本地）**：`c7rpm`（nginx-1.20.1-1.el7.ngx，glibc 2.17-317）上 PoolSlip×Rift worker 级 `system()` 2/2 成功（`H0_OFF=0xfc030`、`CMD_HOLDER_OFF=0x27680`，PH10-RIFT-RPM-01，REPORT §3.18）；目标零请求 | 线上配置不命中（§3.13），无线上动作；仅操作者批准窗口内讨论 |
| tx RPM 默认安装面审计（阶段 II-C） | **已做（本地阴性）**：worker 可写仅 2 日志 + 5 个 700 nginx:root 缓存临时目录；日志目录/run/配置/logrotate/unit/二进制均不可写，root 消费者对象不可篡改（PH10-RPM-SURF-01，REPORT §3.19） | 无本地路径；运营加固见 `REMEDIATION_TX.md §3.3` 第 4 条 |
| tx 真实 CentOS 7 / 3.10 内核默认面（阶段 II-D） | **已做（本地，阶段 II 闭合）**：真实 3.10 VM 实测默认 sysctl 与 27 项 SUID；未升级 2009 ISO 默认带 setuid `pkexec`(polkit-0.112-26.el7) → PwnKit 实测 `uid=0(root)`（PH10-VM310-01，REPORT §3.20） | 线上补丁状态未知（目标零请求）；升级 polkit/sudo 或去 pkexec setuid + 显式 dmesg_restrict=1/yama ptrace_scope=1/perf_event_paranoid=3（REMEDIATION_TX §3.3） |
| tx 修复验证（阶段 II-E） | **已做（本地，修复有效）**：VM 内升级 polkit-0.112-26.el7_9.1 + sudo-1.8.23-10.el7_9.3 后 PwnKit 复测失败；dmesg_restrict=1/yama ptrace_scope=1/perf_event_paranoid=3 生效（PH10-VM310-02，REPORT §3.21） | 线上按 REMEDIATION_TX §3.3 第 3/4 条执行升级与 sysctl |
| tx SELinux worker 域 PwnKit 可达性（阶段 II-F） | **已做（本地，默认配置阴性）**：Enforcing + systemd（httpd_t）+ `httpd_tmp_exec=off` → AVC 阻断 worker→PwnKit；`httpd_tmp_exec=on` → 受限 root（httpd_t uid 0）；unconfined 启动/非强制 → 完全 root（PH10-VM310-03，REPORT §3.22） | 线上只读核对 `getenforce; ps -eo label,args | grep nginx; getsebool httpd_tmp_exec`（需批准）；保持 Enforcing/布尔 off/systemd 启动 |
| tx 非 systemd 启动 nginx 的 SELinux 域（阶段 II-G） | **已做（本地，完全 root 实证）**：手工从 root shell 启动 nginx → unconfined_t，worker 域 PwnKit 得完全 root 并读 /etc/shadow；systemd 启动则 httpd_t 被默认布尔阻断（PH10-VM310-04，REPORT §3.23） | 线上核对 worker 标签须为 `system_u:system_r:httpd_t:s0`（需批准）；不要用面板/rc.local 手工启动 nginx |
| tx 线上面板/管理入口只读指纹（PH10-PANEL-01） | **已做（只读）**：2083/8443 同站无独立面板；隐藏管理入口 `/mgr-k7v3q9x2tn8w` + 网关 `/api/rcs/*` admin API；未认证 401；无 root 路径（PH10-PANEL-01，REPORT §3.24） | 应用层整改：隐藏路径移出公开路由表、管理面 IP 限制、gate 缩短、服务端验证码/锁定、关闭或限制 2083/8443 |
| tx 修复建议交付 | **已交付**：`phase10_tx/REMEDIATION_TX.md`（P0–P3 整改清单：TX-01/TX-02/messages 注入、PH10-01 nginx 升级、TX-03/05、PB≥0.39.7、SSH/TLS；残留清理清单；16 条回归断言；阶段 I/II 状态说明；2026-12-18） | 运营方按清单整改与复测；对目标无待执行动作 |
| tx 管理网关 admin API 未认证矩阵（PH10-PANEL-02） | **已做（只读阴性）**：27 条未认证 GET，admin 端点全部 401（网关统一 `x-rcs-gate`），6 个公开端点无敏感数据；新增破坏性 `data/purge` 端点已归入整改 | 无线上动作；`data/purge` 加固见 REMEDIATION_TX 管理面条目 |
| tx 网关/PB 发现扫描 + @collection + POST 矩阵 + APK（PH10-GWDISC-01/JOIN-01/POST-01/APP-01） | **已做（只读阴性）**：无隐藏网关端点/无集合 oracle/无鉴权绕过；`@collection` 被 PB 403 拦截；APK 旧后端已死、token 在当前网关无效（建议下架/轮换） | 无线上待执行动作；root 主线不变 |
| tx 登录面 | 已放弃爆破（`fails=6` 锁定计数不清零） | 仅运营清零后再议；默认不做 |
| tx 残留清理 | 2 测试访客、2 测试工单、9 测试消息、7 上传文件 | 运营在管理端/DB 清理 |
| tx 同构靶与线上触发窗口 | 仅本地；线上需另批准 | 先本地证明 worker `system()`，再谈线上 |
| tx CVE 缺口逐服务排查（PH10-CVEHUNT-01/02/03） | **已做（公开情报，目标零请求）**：nginx 1.20.1 2026-12 批 5 项全配置依赖；OpenSSL/OpenSSH/PB/Go 无补缺口条目；3.10 新 LPE 全不适用；新阶段 II 候选 CVE-2026-41651 PackageKit（待本地 VM 核对安装与 PoC） | 本地起 3.10 VM 核对 `rpm -q PackageKit libblockdev udisks2` 并跑 PoC（可选，目标零请求）；无线上动作 |
| tx 阶段 II PackageKit 候选（PH10-VM310-PKGKIT-01） | **已做（本地 VM 实证）**：CentOS 7.9 + PackageKit 1.1.10 上 labuser→root 2/2；最小化安装不带 PackageKit；httpd_t 域未测 | 无需线上动作；若运营确认装了 PackageKit，按 REMEDIATION_TX 升级 PackageKit ≥1.3.5 或移除 |
| tx root 链缺口对照 + 前提能否创造（PH10-GAPMAP-01） | **已做（分析，目标零请求）**：4 条端到端候选 + 10 阶段 II 候选 + 全部 nginx 1.20.1 CVE 的缺口分类（T1–T5）；补缺口 CVE = 0；可造的只有 T3 状态且仅 DoS/崩溃级 | 无线上动作；剩余不确定性需主机内只读命令（`nginx -T`、`ps -eo label`、`rpm -q`、`getsebool`），需操作者授权 |
| tx worker 域阶段 II 可达性（PH10-VM310-HTTPD-01） | **已做（本地 VM 阴性，闭环）**：`httpd_t` 下 PackageKit D-Bus 被 SELinux 拒；sudo 已修且无域转换；3.10 无 `algif_aead/espintcp/tls` 模块 → 默认 systemd+Enforcing 形态 worker 域无 LPE；仅 unconfined 启动（面板/手工）可用 | 无需线上动作；如运营确认 nginx 非 systemd 启动且 polkit 未升级，则阶段 II 在「已有 shell」前提下成立（shell 仍为 0） |

---

*本文档由当前执行者于 2026-12-18 03:05 CST 整理（仅覆盖其负责的 txzxkf.com 线）；后续任何新发现请追加到对应 `REPORT`/`findings` 并同步更新本文件的“精确进度”与“未闭环事项”。*

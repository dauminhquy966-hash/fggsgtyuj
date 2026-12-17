# 目标主机详细画像（yjkftzczczc.yjkft.bbroot.com / 206.187.201.175）

> 数据来源：本工作区 phase1–phase21 的黑盒侦察与授权测试记录（`README.md` §1–§28、`phase13/`、`phase17/`、`phase18/`、`phase20/` 等）。
> 说明：**没有服务端源码/部署材料**，以下全部为外部可观测事实或明确标注的推断；未能观测的项目列在 §7「未知项」。所有主动请求均经 Clash 出口/自有 VPS 探针，未使用本机出口。

---

## 1. 资产与网络归属

| 项 | 值 | 证据/备注 |
|---|---|---|
| 目标域名 | `yjkftzczczc.yjkft.bbroot.com` | 输入来源 `yumem.myddns.me`（无 A 记录）→ 参数解出的落地域 |
| DNS | A `206.187.201.175`；`bbroot.com` NS `a/b.nic.dnshe.org`（DNSHE 动态域名） | 出口 VPS `dig` 与 DoH 一致 |
| IP | `206.187.201.175` | 单一 A 记录 |
| 归属 | 香港；AS401701 cognetcloud INC | 扫描记录；标称 bbr 专线 |
| 关联资产 | `txzxkf.com` (`38.55.99.8`) 为**另一台**主机（OpenSSH 7.4 / nginx 1.20.1 / PocketBase） | 与本文目标无关，避免混淆 |
| 扫描历史行为 | 对同源高频探测会封禁/限速（VPS 出口 08:18 UTC 被封；16178 出口亦被封）；nmap 全端口易卡死 | 用 naabu 慢速 + 第二出口控制集复核 |

## 2. 公网暴露面（外部扫描 + 两种方法并集）

| 端口 | 状态 | 指纹 |
|---|---|---|
| 22/tcp | open | `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7`；`auth_none` 返回 `allowed=['password']`（仅密码认证） |
| 80/tcp | open | `301 → https://<host>/`；`Server: nginx`（隐藏版本） |
| 443/tcp | open | nginx TLS 终结 → Node.js/Express；TLS 1.3，ALPN 协商 `h2` |
| 2083/8443/8080/8888/3306/6379 | 外部 filtered/closed | 全端口 naabu 1–65535 + 控制集复核 |
| 3000 | 外部不可达（filtered） | 仅本机 `127.0.0.1:3000` 与 `172.17.0.1:3000` 可达（经 SSRF 重绑定确认） |

## 3. 主机/系统层（指纹级）

- **OS 推断**：Debian 11 (bullseye)。依据 `Debian-5+deb11u7` 包后缀 + nginx Debian 风格 404；Debian 11 LTS 已于 2026-08-31 结束。
- **libc**：glibc（Debian 构建，非 musl）。
- **OpenSSH**：`1:8.4p1-5+deb11u7`（bullseye 最终 LTS 包，DLA-4584-1，2026-05-15）；仅密码认证；SSHole CVE-2026-123158 因 musl 前置不符实测失败；regreSSHion 对 bullseye 不适用。
- **Web**：nginx 作为 80/443 反代；版本被隐藏（Debian 11 默认分支通常为 1.18.x，**推断未证实**）；404 有 548B 默认页与 9B 最小响应两类；对 `/api/license*`、`/api/admin/license*` 在 nginx 层返回 404 屏蔽。
- **Docker**：主机存在 **docker0**，网关 `172.17.0.1` 从本机可达：
  - `172.17.0.1:80` → nginx 404、`:443` → HTTP 400、`:3000` → Express 200，与 `127.0.0.1` 结果一致；
  - `2375/2376` 关闭（无 Docker TCP API）；
  - `172.17.0.2–.6` 全部 `EHOSTUNREACH`（无其它存活容器）；
  - `172.18.0.1`、`10.0.0.1`、`192.168.1.1` 不可达。
- **云元数据**：`169.254.169.254` 经重绑定无 HTTP 响应 → 未见可用的元数据服务。
- **内核/主机名/时区/架构**：未知（无 shell）。

## 4. 本机回环端口（经 DNS 重绑定 SSRF 观测，仅 GET/状态与错误回显）

| 端口 | 观测 | 结论 |
|---|---|---|
| 22 | SSH banner / 非 HTTP 响应 | 开放 |
| 80 | 404（nginx） | 开放 |
| 443 | 对纯 HTTP 返回 400 | 开放（TLS） |
| 3000 | 200 Express SPA（`title=官方客服`） | 开放（Node） |
| 3306 | 非 HTTP 服务响应（无 HTTP/MySQL 明确握手） | 开放；**疑似 MySQL/MariaDB，未确认** |
| 1, 25, 81, 5001, 5432, 6379, 8080, 8000, 9000, 2375, 2376, 27017, 9200 | `ECONNREFUSED 127.0.0.1:<port>` | 关闭 |
| 3001, 3002, 11211 | guard 拦截/超时，无定论 | 未判定 |

限制：SSRF 仅 GET、不能带 `Authorization` 头、只回显 `title/price/image/description` 或错误串；无法读响应体。

## 5. 应用层指纹（Node/Express + Vue SPA）

- **前端**：Vue 3.5.39 + Vite SPA；入口 `/assets/main-qt99bf9e09.js`、`/assets/index-6d52af5d.css`，附加 `/kft-theme.css`、`/announce-fix.js`；PWA 公开文件 `/manifest.webmanifest`(541B)、`/sw.js`(1547B)；无 `sourceMappingURL`，`.map` 全 404；未知路径回退 SPA 首页。
- **后端**：Node.js/Express（版本不可见，`X-Powered-By` 已去除）监听 `:3000`（本机/桥接可达，公网 filtered）；统一响应 `{code,msg,data}`；默认 404 `Cannot GET ...`；畸形 JSON 返回 `{"code":1,"msg":"Unexpected end of JSON input"}` 无栈；错误仅回 `err.message` 无绝对路径/模块名。
- **响应头**：`ETag: W/"bb7-..."`、`Accept-Ranges: bytes`、`Cache-Control: public, max-age=0`、`Vary: Origin`。
- **TLS**：Let's Encrypt YR1 单域证书（无更多细节）。
- **认证**：JWT（字段含 `sub`/`role`/`tokenVersion`/`iss=YujiWeb`，有效期 7 天）；已知 34 个用户，唯一管理员 `kftzc`（id=7）；低权 `@xk5520`（role=user）。
- **路由规模**：bundle 已知约 171 个端点 + 隐藏路由；内部 `/api/license/info`、`/api/admin/license` 内部 401（nginx 外部 404）。
- **SSRF 面**：`/api/caiji/xianyu`、`/api/caiji/jiaoyiyou`、`/api/order/upload-remote-image`（任意登录用户可用，GET 外部 URL，DNS 重绑定可绕过守卫打本机）。
- **上传**：`/uploads/common`、`/uploads/app-icons`、`/uploads/avatars`；匿名可读，无目录列举，`.php` 只回显源码不执行；`/api/admin/upload` 黑名单可被 `.xhtml/.shtml` 绕过（BBR-26），任意登录用户可用 `icon` 上传任意扩展名（BBR-24）。
- **settings**：观测到 27→39 个键（部分为测试期间新增默认键），无构建/路径/命令类键；`oss_*`/`huobi_*`/`telegram_*` 为死配置；`custom_admin_path` 仅前端注入。
- **运行时内部指标（应用自报，phase15）**：内存 30/61.4MB、threadCount 8、uptime 13h7m、sessions 2220 —— 属应用进程指标，不代表主机总内存。

## 6. 关键安全问题（主机视角关联）

| 编号 | 级别 | 一句话 |
|---|---|---|
| BBR-25 | Critical | `POST /api/auth/verify-second-password` 对无二级密码账号匿名签发完整 JWT（含 admin） |
| BBR-27 | High | 三个 URL 抓取入口 DNS 解析 TOCTOU，重绑定可盲打 127.0.0.1 / 172.17.0.1 |
| BBR-26 | Medium | `/api/admin/upload` 黑名单挡 `.html/.js/.svg` 但放行 `.xhtml/.shtml`（同源活动文档） |
| BBR-24 | Medium | `meeting-app/config` 图标上传不校验扩展名/MIME → 任意扩展名落盘，可托管 HTML/SVG |
| BBR-28/29/30/31/32 | Info/Low | 隐藏 `/api/license*` 全 401；隐藏 `/api/upload` 白名单严格；配置字段无类型校验等 |

## 7. 未知项（需要源码或主机运行态快照才能确认）

1. **内核版本/发行版小版本/架构**（`uname -a`、`/etc/os-release`）。
2. **Node/Express/npm 及全部依赖精确版本**（lockfile、`node -v`）。
3. **Node 进程真实身份**：UID/GID/Groups、`CapEff`、`NoNewPrivs`、`Seccomp`、cgroup/namespace；是否在容器内；容器 UID 0 与宿主 root 的区分。
4. **服务管理**：systemd unit / pm2 的 `User=`、`ExecStart=`、`EnvironmentFile=` 文件权限；nginx 实际版本与 vhost 配置。
5. **数据库**：`127.0.0.1:3306` 是否为 MySQL/MariaDB；应用实际使用 MySQL 还是 SQLite（**不能仅凭端口或前端推断**）；schema、凭据位置、`FILE`/`secure_file_priv` 配置。
6. **文件系统**：站点根/源码路径、`uploads` 与代码目录属主/权限/挂载（是否对 Node 可写、是否只读 bind mount）。
7. **主机安全策略**：iptables/nftables、fail2ban/IPS、SSH `PermitRootLogin`/`PasswordAuthentication` 配置、cron/备份/日志轮转脚本。
8. **Docker 详情**：daemon 配置、镜像/已停止容器、是否挂载 `docker.sock`（当前只知有 docker0、无运行容器、无 TCP API）。
9. **源码与部署材料**：未取得；相关线上探测（463 条路径）全阴性。

## 8. 复现/补证命令（需授权在目标主机执行，只读）

见 `phase21/STATIC_AUDIT_PLAYBOOK.md` §2 E（E1–E6）与 `phase21/source_audit.sh` 末尾的运行态清单；核心：`/etc/os-release`、`uname -a`、`ps -eo pid,user,group,args`、`/proc/<pid>/status` + `uid_map` + `cgroup` + `ns`、`stat`/`findmnt`、`systemctl show/cat`、`ss -lntp`、`crontab -l`、`SHOW VARIABLES LIKE 'secure_file_priv'`（仅确认 MySQL 后）。

# 交接文档（HANDOVER_BBR）— bbr 专线：`yjkftzczczc.yjkft.bbroot.com`

> **适用线**：`yjkftzczczc.yjkft.bbroot.com` → `206.187.201.175`（香港 AS401701 cognetcloud INC，bbr 专线）。
> 另有 tx 线（`txzxkf.com` / `38.55.99.8`）见同目录 `HANDOVER.md`，**本文件只覆盖 bbr 线**，两线资产、凭据、进度不得混用。
> 整理时间：2026-12-18 03:15 CST（UTC 2026-12-17 19:15）
> 2026-12-19 注：最新交接文档见工作区根目录 `HANDOVER_BBR_20261219.md`（最终目标 / 精准进度 / 规则红线 / 踩过的坑）；本文件保留为阶段记录，阶段三十三B/三十四A/三十四B 行已就地标注为历史结论。
> 工作区：`C:\Users\austin\WorkBuddy\spaces\2026_12_15_22-01-34\recon_20261217\`（唯一数据落点，约 224 MB）
> 证据真源：各 `phase*/REPORT*.md`、`findings_*.json`、`evidence/*`；`README.md` §1–§29 为总报告。

---

## 0. 30 秒结论

- **最终目标未达成：bbr 线尚未拿到 shell / root / 任意命令执行。**
- 已做到的最强立足点：**严重级 BBR-25 —— 匿名调用 `POST /api/auth/verify-second-password` 对 `kftzc`（唯一管理员，`role=admin`）直接签发完整 JWT（7 天）**，即"管理员会话接管"。
- 以管理员 token + DNS 重绑定盲 SSRF（BBR-27）已把能想到的线全部试完：**本机 22/80/443/3000/3306、内部 Express `:3000` 的隐藏 `/api/license*`（401 封死）、docker0（存在 Docker 但无 2375/2376 API、无其它容器）、云元数据 `169.254.169.254`（不可达）、vhost 旁路、路径穿越、POST 隐藏路由、settings 39 键（无 build/路径/命令类）、meeting-app 打包门禁（55 组字段模糊全无感）** —— 均为阴性或仅信息级。
- 线上取源码/部署材料全阴性（463 条路径仅 2 个公开 PWA 文件；无 source map、无栈/路径泄露、公开代码库无此项目）。
- **剩余理论方向只有三条**：① 能带 `Authorization`/POST body 的 SSRF 入口（目前 bundle 里 URL 入口仅 `caiji/xianyu`、`caiji/jiaoyiyou`、`order/upload-remote-image`，均 GET）；② 授权方交付真实源码/运行态快照后做静态执行边界审计（工具与手册已就绪）；③ 主机层 OpenSSH 8.4p1 / Debian 11 组件新 CVE（当前无可用未认证 RCE）。
- **当前没有任何正在运行的后台任务，也没有待执行的线上动作。**

---

## 1. 最终目标与验收标准

**最终目标（操作者口径）**：不是"列漏洞/打崩站点"，而是**从外部入口走到目标宿主机 root**，给出可复现的完整证据链。

验收标准：
1. 拿到可复现的 shell / root（至少：命令执行原语 → 可验证回显或回连 → 权限提升到宿主 root 的完整闭环，且不依赖破坏性 DoS）。
2. 若与授权方协作后确认无可行远程 root 链：交付"阴性结论 + 全部证据 + 修复建议 + 未闭环项"，**不得把管理员接管、数据越权、页面存储型 XSS、worker 崩溃包装成 root 进展**。
3. 全程遵守第 4 节纪律红线；所有测试副作用有清单、可移交运营清理。

**最高优先级子目标（用户 2026-12-18 02:30 指示，目前未满足）**：获取真正的服务端源码和部署材料（Express 路由/中间件、`child_process` 与构建任务、上传/解压/路径处理、DB→文件系统、Node 进程身份/容器边界、系统服务权限）。**结论：线上渠道没拿到，源码只能等授权方交付。**

---

## 2. 目标资产与凭据速览

### 2.1 基础画像

| 项 | 值 |
|---|---|
| 域名 / IP | `yjkftzczczc.yjkft.bbroot.com` → **`206.187.201.175`** |
| 来源链 | 输入 `yumem.myddns.me`（当前无 A 记录）→ `yushao` base64 参数解出落地域；`bbroot.com` 为 DNSHE 动态域名（NS `a/b.nic.dnshe.org`） |
| 归属 | 香港，AS401701 cognetcloud INC（标称 bbr 专线） |
| 公网开放端口（naabu SYN + 第二出口 + Clash SOCKS 复核） | **仅 22 / 80 / 443** |
| 22 | `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7`；`auth_none` 仅允许 `password` |
| 80 | `301 → HTTPS`，`Server: nginx`（版本隐藏） |
| 443 | nginx（版本隐藏，TLS1.3，ALPN `h2`）→ 反向代理 Node.js Express；Let's Encrypt YR1 单域证书 |
| 前后端 | Vue 3.5.39 + Vite SPA（`/assets/main-qt99bf9e09.js`、`index-6d52af5d.css`，另有 `kft-theme.css`、`announce-fix.js`、`manifest.webmanifest` 541B、`sw.js` 1547B）；Node.js Express（`{code,msg,data}`，`Cannot GET/POST`，弱 ETag `W/"bb7-..."`，无 `X-Powered-By`） |
| OS 推断 | Debian 11 (bullseye) + glibc（依据 SSH 包 `Debian-5+deb11u7`、Debian 风格 404）；Debian 11 LTS 已于 2026-08-31 结束；**内核版本未知** |
| 目标限速特性 | 对同一源 IP 高频扫描会限速/封禁；VPS 与第二出口都出现过被封；nmap 全端口易卡死，优先 naabu 慢速高重试 + 第二出口控制集 |

### 2.2 本机回环（经 BBR-27 重绑定 SSRF 观测，仅 GET、无 Authorization 头、仅 title/price/image 回显）

| 端口 | 观测 | 结论 |
|---|---|---|
| 22 / 80 / 443 | SSH banner / nginx 404 / 纯 HTTP 400 | 开放 |
| 3000 | 200 Express SPA（title「官方客服」） | 开放；公网 filtered；内部 `/api/license/info` 401、`/api/auth/me` 401、`/api/q7k2nonexistent` 404 |
| 3306 | 非 HTTP 响应，无明确握手 | 开放；**疑似 MySQL/MariaDB，未确认** |
| 1/25/81/2375/2376/5001/5432/6379/8000/8080/9000/9200/27017 等 | `ECONNREFUSED 127.0.0.1:<port>` | 关闭 |
| 3001/3002/11211 | 拦截/超时 | 未判定 |

### 2.3 内网横向画像（phase20）

- `172.17.0.1`（**docker0 网关，说明宿主机装有 Docker**）：80→nginx 404、443→400、3000→Express 200，与 `127.0.0.1` 完全一致；`2375/2376/3306/8080/9000` → `ECONNREFUSED`（**无 Docker API**）。
- `172.17.0.2–.6`：全端口 `EHOSTUNREACH`（**docker0 上无其它存活容器**）；`172.17.0.7` 未测完。
- `172.18.0.1`、`10.0.0.1`、`192.168.1.1`：timeout（非本机接口/不可达）。
- `169.254.169.254`：经重绑定无 HTTP 响应（无云元数据面）。

### 2.4 凭据与身份（仅引用文件，不在本文件写明文密钥/token）

| 项 | 值 / 存放 |
|---|---|
| 低权账号 | `@xk5520`（口令 = 账号名；`role=user`；bbr 注册已关闭，该号为已知可用登录态） |
| 管理员 | `kftzc`（唯一 admin，`id=7`；另有 34 个用户，其余均非 admin） |
| 管理员 JWT | `phase15/admin_token.txt`（`sub=kftzc, role=admin, tokenVersion=4, iss=YujiWeb`，7 天；由 BBR-25 匿名签发） |
| 低权 JWT（phase19） | `phase19/token_xk5520_p19.txt` |
| 线上真实管理员 token 泄露面 | `POST /api/auth/login` 之外的 `admin-login-user`（需 admin）、`verify-second-password`（匿名可签，BBR-25） |
| JWT 密钥 | 非弱口令（离线撞库 209,174,259 候选，3 轮，0 命中） |

> 凭据/token 属敏感交接件：只在本工作区，不写入报告正文、不放公开仓库、不对外发送。GitHub 同步仓库时 JWT 已统一脱敏为 `<REDACTED_PUBLIC_REPO>`。

---

## 3. 精确进度

### 3.1 阶段总表（bbr 线，按时间）

| 阶段 | 目录 | 主题 | 核心结果 |
|---|---|---|---|
| 初扫 + 阶段二 | `phase2/` | 未授权面排查 | BBR-01 聊天图片未授权遍历；BBR-02 交易详情遍历；BBR-03 订单未授权；BBR-04 匿名清/覆盖头像；BBR-05 verify-agent 泄露 kftzc；BBR-06 匿名访问记录 |
| 阶段三/四 | `phase3/`、`phase4/` | 登录点 + 低权功能面 | BBR-07 弱口令（`@xk5520` 账号=密码）；BBR-08 匿名图片上传（仅扩展名校验）；BBR-09 image-stats 跨客服统计泄露；低权注册/登录/设备/会话基线；登录限速规则（Remaining 20→…） |
| 阶段五/六 | `phase5/`、`phase6/` | JS 深挖 / XSS / WS / 原型链 / 账号=密码 | BBR-10 存储型 XSS 链（`lastMessage` `innerHTML` 零转义、可写任意 `agentAccount` 会话、等管理员上线）；WS-01 `subscribe(sessionId)` 无归属校验；JWT 密钥离线撞库 209M 阴性；原型链污染阴性 |
| 阶段八/九 | `phase8/`、`phase9/` | 其他漏洞面 + 鉴权复核 | BBR-11 匿名建订单（id=713 残留）；BBR-12 在线状态伪造；BBR-13 匿名读写已读游标；BBR-14 匿名 track-visit；BBR-15 kakou-card 归属校验缺失（待验证线索）；隐身命名规范确立（随机 base36） |
| 阶段十/十一 | `phase10/`、`phase11/` | 放款客服 token 泄露 + 会话元数据 / 订单与交易单全量遍历 | BBR-16 高：放款客服 token 泄露（匿名 `loan-officer/public/by-product` 回 24 位 token，可冒充放款客服读写会话）；BBR-17 跨客服会话详情；BBR-18 会议 exists 匿名；BBR-19 高：订单 1–715 全量匿名遍历（含 imagePath 图片匿名 200）；BBR-20 高：交易单详情全量遍历（交付码/custuuid 群链接等） |
| 阶段十二 | `phase12/` | 会议鉴权限速 + verify-agent 别名回退 | BBR-21 会议 verify 无限速（会议密码 1–8 位纯数字可爆破）；BBR-22 verify-agent 未知账号回退管理员；BBR-23 对象型 sessionKey 被字符串化成 `[object Object]` 残留消息 |
| 阶段十三 | `phase13/` | 公网 CVE 检索 + PoC 尝试 | 目标栈 Debian 11 / OpenSSH 8.4p1 / nginx(hidden) / Express；CVE-2026-123158 (SSHole) 因 glibc 不符实测 `AUTH_REJECTED`；CVE-2024-6387 不适用；无未认证 RCE/root；附带 BBR-23 |
| 阶段十四 | `phase14/` | 应用层 RCE 面深挖 | BBR-24 中：`meeting-app/config` 的 `icon` 上传不限扩展名（`.html` 活动文档可执行）；BBR-04 扩展到可覆盖管理员头像；命令注入时间盲测阴性；穿越阴性；`meeting-app/generate` 恒"打包环境未就绪" |
| **阶段十五** | `phase15/` | **匿名签发管理员 JWT** | **BBR-25（严重）** `POST /api/auth/verify-second-password` 对 `hasSecondaryPassword=false` 账号直接签发完整 JWT（`kftzc` role=admin、`@xk5520` 亦命中、无限速）；**BBR-26（中）** `POST /api/admin/upload` 黑名单可被 `.xhtml`/`.shtml` 绕过（匿名 200 活动文档）；管理员只读侦察（settings 27 键含明文 `vapid_private_key`、34 用户、设备、dashboard 内存 30/61.4MB、uptime 13h） |
| 阶段十六 | `phase16/` | 管理员权限下 root 链深挖 | landingFile 穿越阴性；SSRF 守卫黑名单阴性（当时未测重绑定）；火币配置外发阴性（充值副作用已回滚 `balance=1314451`）；meeting-app 命令注入阴性；域名绑定注入阴性；`PUT /api/admin/domains/3/landing-file` 原样入库但不可读回 |
| **阶段十七** | `phase17/` | **DNS 重绑定绕过 SSRF 守卫** | **BBR-27（高）**：TTL=0 `rbndr.us` 域 `68f89c4b.7f000001.rbndr.us`（自有 VPS `104.248.156.75` ⇄ `127.0.0.1`）绕过 DNS 解析 TOCTOU；盲打本机 22/80/443/3000/3306；触达被 nginx 屏蔽的内部 Express `:3000`（`/api/license/info` 401）；临时 VPS :80 探针与 ufw 规则已清理；9 端点 ×7 SQLi 阴性 |
| 阶段十八 | `phase18/` | 路由矩阵 + license 模块 | 216 条内外 GET 路由矩阵，仅 2 条差异（`/api/license/info` 404→401、`/api/admin/license` 404→401）；**BBR-28** 隐藏 license 模块确认（内部全 401，24 种 nginx 绕过全失败）；云元数据、vhost、穿越、`custom_admin_path` 均阴性 |
| 阶段十九 | `phase19/` | POST 隐藏路由枚举 | **BBR-29（低）** 隐藏 `POST /api/upload`（bundle 无、匿名 401、任意登录用户可用、白名单严格、随机文件名、无活动类型）；**BBR-30（信息）** `meeting-app/generate {}` 自动建配置记录；1144 条 POST 探测无隐藏 admin/exec/backup 路由 |
| 阶段二十 | `phase20/` | meeting-app 门禁模糊 + docker0 横向 | **BBR-31（信息/低）** config 可存任意字段（55 组 `envReady/skipEnvCheck/force/gradle/buildCmd/...` 全入库回显）但 `generate` 全无感 → 门禁在服务端本地环境，配置层绕不过；docker0 横向阴性（见 §2.3）；VPS 探针清理完毕 |
| 阶段二十一 | `phase21/` | 源码/部署材料获取尝试 + 审计手册 | 线上获取全阴性（463 条静态/备份/VCS 路径 → 仅 `manifest.webmanifest`、`sw.js`；无 sourceMap；错误只回 `err.message` 无栈/路径；grep.app/GitHub/Web 无公开源码）；settings 39 键无 build/路径/命令键；**BBR-32（低）** 缺类型校验（object/array/number 的 `meetingId`/`password` 可入库/建会）；交付 `STATIC_AUDIT_PLAYBOOK.md` + `source_audit.sh` |
| 阶段二十二 | `phase22/` | 扫描器 v2 + 判据收紧 + 主机画像 | `source_audit.sh` v2（去 `eval`、数组参数、`--hidden --no-ignore`、扩展类型、DB 引擎判定、Git 历史）；合成测试树回归 **37 PASS / 0 FAIL**；Playbook 收紧（uploads 可写 ≠ RCE；先定 DB 引擎；容器内 UID 0 ≠ 宿主 root）；`TARGET_HOST_PROFILE.md`；**未交付源码，未对真实代码做静态审计** |
| **阶段二十三** | `phase23/` | 交接复核 + 离线 bundle 外联复查 + 候选 A/B 验证 + 子树枚举 + 修复建议交付 | 8 只读 GET 复核（token 有效、bundle 一致、基线勘误）；**BBR-33（中）** `POST /api/push/subscribe` endpoint 未校验 → 新消息触发服务端向任意 HTTPS 地址 POST（VAPID web-push 盲 SSRF）；候选 B 阴性（upload-remote-image 按 Content-Type 校验图片）；28 个 depth-2 子树 POST 隐藏路由枚举（2,968 组合）；交付 `REMEDIATION_BBR.md`（含 BBR-33） |
| **阶段二十四** | `phase24/` | 披露后复核 + BBR-34 低权闭环 + 上传白名单实测 + 28 子树 GET 隐藏路由枚举 | 披露后未修复（admin/低权 token 仍有效、`vapid_private_key` 仍在 settings）；低权 `@xk5520` 对 4 条隐藏路由全部可达（`pangxie/create`→id=8、`panzhi/create`→id=9）；`files/upload` 白名单：json/pdf/csv/webp/txt 允许，svg/js/xml/htm/shtml/css/html/xhtml 拒绝，响应带 nosniff；1008 条 GET 枚举（404×924、真实 200×12）→ **BBR-35（信息/低）** 3 条隐藏 GET 路由 `pangxie/list`、`panzhi/list`、`user/info`（需登录、按本人隔离、无 IDOR）；无新 RCE/root 路径 |
| **阶段二十五** | `phase25/` | 无源码黑盒续挖：方法/参数/归属三维度复核 | 全阴性：`POST /api/user/renew` 价格/天数/类型篡改无效（取服务端套餐表+余额校验）；PUT/DELETE/PATCH × 32 前缀 × id=999999（96 条）仅 9 条 bundle 已知参数路由；低权对 announcement/cardkey/registerkey/admin 写路由 403，对自建 payment/anti-red/card/合成会话的改删全部被归属校验拦截；`upload-remote-image` 拒 SVG；`/api/files` 与 nginx 静态穿越阴性；无新增漏洞，无残留（测试对象已全部删除） |
| **阶段二十六** | `phase26/` | 新 SSRF 入口排查（OSS 配置 / Telegram 代理 / 重定向逐跳 / 协议白名单） | 全阴性：`storage_type=oss`+`oss_endpoint=webhook.site` 后 6 个上传路由仍落本地、webhook 0 请求；telegram token+proxy_host 写入后 16s 无出站；caiji 重定向到 127.0.0.1/169.254.169.254/10.0.0.1 一律 403 拦截（逐跳校验）；file/gopher/dict 被拒；settings 已还原、webhook 令牌已删；无新入口 |
| **阶段二十七** | `phase27/` | HTTP/2 指纹 + body-parser br 探测 | ALPN h2/TLS1.3 确认，SETTINGS 为 nginx 默认值、版本仍隐藏；`identity`/`gzip` 200 解析成功，`br` 415 `unsupported content encoding "br"` → body-parser 1.x（Express 4），CVE-2026-111497 经请求体路径排除（残留 fetch 消费恶意 Brotli 响应的 SSRF 路径未测）；空 body 登录无副作用 |
| **阶段二十八** | `phase28/` | SSRF 客户端 Brotli 解压验证（CVE-2026-111497 fetch 路径） | `caiji/xianyu` 指向 httpbin.org/brotli → 200 `采集成功`；伪 `Content-Encoding: br/gzip` 头 + 明文体 → 500 → 客户端确实解压；CVE-2026-111497 的 fetch 路径功能可达，利用取决于 Node 版本（未知，18/20/25 EOL 或 22<22.23.4 / 24<24.22.1 / 26<26.12.1）；未发恶意流；无写入 |
| **阶段二十九** | `phase29/` | 未测端点扫描 #1（public settings / auth 写接口 / renew purchase） | 全阴性：`/api/settings/public/<key>` 白名单过滤（vapid_private_key 等 data:null，无私钥泄露）；auth 写接口匿名 401、低权按本人（guest-permissions 写本人键，settings 前后 0 变化）；`renew/purchase` 价格/天数篡改无效 |
| **阶段三十** | `phase30/` | 未测端点扫描 #2（api-links / anti-red / channel / blocked-sessions 鉴权） | 全阴性：低权 api-links 按本人；blocked-sessions 忽略 agentAccount；anti-red apply/cancel 与 api-links cancel 不存在 id 报记录不存在；channel/toggle 与 admin/domains block 403 仅管理员 |
| **阶段三十一** | `phase31/` | Node2Shell（CVE-2026-111497）原理/适用性 + 逐链缺口→CVE→前提可造性 | 请求体路径 415（body-parser 1.x）结构不可达、外部不可造；响应体路径（caiji/xianyu 解 br）公开 PoC 矩阵只到 crash/DoS，RCE 需 non-PIE/`UV_THREADPOOL_SIZE=1`/单 worker/fd19/supervisor/ASLR（不可造）+ 缺交付宿主（VPS 目标侧不可达；httpbin 不能同时给任意 body 与 CE 头）；Node ≥ 20（V8 ≥ 11.3 JSON 报错集）；`POST /api/caiji/jiaoyiyou` 404 后端不存在（phase17 误记）；14 条链 0 条可推进到 root |
| **阶段三十二A** | `phase32a/` | BBR Node Runtime / Web Push Boundary Review（零生产请求） | BBR-33 勘误：web-push 3.x（≥3.5.0，据 urgency+aes128gcm 头推断）固定 `https.request`、不跟重定向、默认校验证书 → 打不到内网（:3000/:80 明文收 TLS、:443 单域证书校验不过、VAPID≠Bearer、密文体、无回读），降为低；Node2Shell 保留为有条件应用进程 RCE 候选，待只读快照（Node/brotli 版本、-17 常量、PIE、UV_THREADPOOL_SIZE、UID/CapEff/Seccomp/cgroup）；产物 REPORT.md/findings.json/runtime_requirements.md |
| **阶段三十三A** | `phase33a/` | BBR Node Brotli Response RCE Reassessment（零生产请求） | phase31「HTTP 客户端只到 DoS」过早降级：Imperva（官方 Node 24.22.0 arm64 fetch 响应 RCE）与 ELLIO（x86-64 裸 node:http/node:24.22.0-slim/Express 5.3.0/Koa 3 全拿 shell；官方构建非 PIE、版本特定偏移、socket fd、开 ASLR 平均 5 次）反证；BBR 实际客户端/解压 API/Node 精确版本/PIE/身份均 UNKNOWN；结论 **C**（架构可行，缺部署与运行态证据） |
| **阶段三十三B** | `phase33b/` | BBR Debian Kernel Post-RCE Boundary Assessment（零生产请求） | 【历史结论，已被阶段三十六B 修订：SCTPhantom 自 Debian 5.10.272-1 起已修，仅 < 5.10.272-1 适用；Dirty Wrap 在 5.10.275-1 未修（源码核实）；详见阶段三十六B】无内核快照 → 全字段 UNKNOWN；Dirty Wrap（CVE-2026-145930，≥4.20，5.10 在范围，记录 bullseye 无修复）与 SCTPhantom（CVE-2026-64564，自 2.6.25，Docker 逃逸已证，记录 bullseye 无修复）均为**条件候选**；需内核包/changelog、tls/sctp 模块、userns、seccomp/AppArmor、容器身份；不写成已适用/已提权 |
| **阶段三十四A** | `phase34a/` | BBR Node 运行时核验（黑盒，无源码；任务 A） | 客户端库族锁定 **node-fetch v2.x**（phase17 错误串 `network timeout at: <url>` / `request to <url> failed, reason: …` 与 2.6.7 源码逐字一致；timeout≈15s）；br 响应走**流式** `zlib.createBrotliDecompress()`（v2 默认 `Accept-Encoding: gzip,deflate` 但服务端强制 br 仍解压，与 phase28 一致；旧「v2 不支持 br」勘误）；**流式不再等于只到 DoS**（phase33a 结论 C）；Node 精确版本/补丁/PIE/UID/容器/重启策略黑盒不可得 → UNKNOWN【历史记录：精确版本已由阶段三十五A 锁定 20.19.5–20.20.2；node-fetch v2 流式 br 路径已由 phase36a 源码确认；详见阶段三十五A/三十六A】；00:09–00:16 目标经 Clash 不可达（HTTP 502 / TLS EOF，10s 超时），webhook 请求头捕获未执行，脚本就绪 |
| **阶段三十四B** | `phase34b/` | BBR 内核与宿主边界核验（黑盒 + ELTS tracker；任务 B） | Debian 11 LTS 已于 2026-08-31 结束；Freexian ELTS tracker（2026-12-19）：【历史结论，已被阶段三十六B 修订】ELTS tracker 记 bullseye `linux` 5.10.275-1 对 CVE-2026-145930 / CVE-2026-64564 均 **vulnerable**、5.10 分支 `end-of-life` 无修复（源码级复核：Dirty Wrap 确实未修；SCTPhantom 自 Debian 5.10.272-1 已修，仅 < 5.10.272-1 适用）；仅 bullseye `linux-6.1` 回移包已修（6.1.195-1~deb11u1 / ELA-1946-1；6.1.187-1~deb11u1 / ELA-1821-1）；目标内核版本黑盒无泄露 → UNKNOWN；tls/sctp/userns/seccomp/AppArmor/容器身份全 UNKNOWN；两候选维持条件候选，不写已适用/已提权 |
| **阶段三十五A** | `phase35a/` | BBR Node 精确版本指纹定位（黑盒校准，22 个官方 Node 构建） | 目标 Node 锁定 **20.19.5–20.20.2**：V8 JSON 报错无 `(line 1 column N)`（Node 20 V8 11.3 独有；21+/22+/24/25/26 均带后缀；18 为旧措辞）排除 18/21/22/24/25/26；llhttp 长文本 `Expected HTTP/, RTSP/ or ICE/` 在 20.x 中自 **20.19.5**（llhttp 9.3.0）出现 → 下界 20.19.5，上界 20.20.2（20.x 末版 2026-03-24）。Node 20 EOL 无修复，`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` 全部 20.x ABSENT（仅 22.23.4 为 -17）→ **CVE-2026-111497 版本条件满足、目标受影响**；窗口内 5 个补丁号不可再分（llhttp 9.3.0/9.3.1 16 项畸形响应文本一致）。本轮 0 请求（目标仍不可达）；`p35a_version_oracle.py` 待 live 复核 |
| **阶段三十六A** | `phase36a/` | Node2Shell 目标适用性审查（三档结论 + 迁移矩阵 + 身份边界） | 官方 linux-x64 20.19.5/20.20.2 ELF：`ET_EXEC` 非 PIE、静态内嵌 brotli（DT_NEEDED 无 libbrotli）、无 `FORMAT_BLOCK_SWITCH` 字符串（22.23.4 有）→ 未修；node-fetch 2.6.7：默认 `Accept-Encoding: gzip,deflate` 但精确 `Content-Encoding: br` 即 `body.pipe(zlib.createBrotliDecompress())`（流式、无线程池选项）；**三档**：① 内存损坏=成立（版本+路径，未在目标执行）② 代码执行=目标路径 UNVERIFIED（Imperva 24.22.0 arm64 fetch()/Express 5；ELLIO 24.22.0 x86-64 fetch/axios/got/SuperAgent/body-parser 2；均不覆盖 node-fetch v2）③ 稳定执行=不成立（ASLR 开平均 5 次、关 60 失败、跨版本 10000 失败、野外 50/50 失败）；Datadog 未找到公开复现（不计入）；RCE=服务账号，容器 UID 0≠宿主 root，目标 UID/容器 UNKNOWN（SSRF 见宿主 loopback → 宿主进程或 host 网络容器更可能）。0 完成请求（01:38 探测 502/000） |
| **阶段三十六B** | `phase36b/` | 内核 root 边界审查（独立复核 + 5.10 适用性 + 候选矩阵审计） | Dirty Wrap：ELTS 记 bullseye 5.10.275-1 vulnerable，v5.10.275/276 `tls_sw.c` 无修复（`tls_clone_plaintext_msg` 不设游标；sendpage 仍 `curr=end/copybreak=0`）、Debian 5.10.275-1 changelog 无 → 确实未修；SCTPhantom：ELTS 记 vulnerable 但 5.10.y 回移 `a9ce31be4cb1`（2026-08-19）在 v5.10.275 中、Debian `5.10.272-1`（2026-10-16）changelog 已列该修复 → ≥5.10.272-1 已修（仅 <5.10.272-1 适用），tracker 为 EOL 默认标记；矩阵审计：ELTS open issues 12,594 行，bullseye vulnerable 6,374 / fixed 6,202；2026 KEV 10 条内核 CVE 与公开 LPE 在 bullseye 均 fixed；补 KVM Januscape（CVE-2026-53359/46113，VM 威胁模型）、排除 CVE-2026-23111（5.10 无该函数，tracker 假阳性）；目标内核 UNKNOWN，0 提权 |
| **阶段三十七A** | `phase37a/` | 文档同步修订收口 + Node2Shell 同版本同路径隔离验证（仅本机回环，零生产流量） | 旧文档就地修订（ROOT_CHAIN_INVENTORY §6.3/6.4/6.8/6.9/6.10/§七 + §6.16；HANDOVER 阶段三十三B/三十四A/三十四B 标历史；phase34b/33b/36a/36b 勘误与运行态声明）；隔离实验：官方 Node 20.19.5 win-x64（sha256 对官方 SHASUMS256；brotli 1.1.0；BLOCK_SWITCH ABSENT）+ node-fetch 2.6.7（与 phase36a evidence 同 sha256）+ caiji/xianyu 同构流式 br 服务；对照 22.23.4（-17）：合法 br 200 一致、伪 br 500 一致、8B/13B 短流无差分（均 Z_BUF_ERROR，无自旋）、**drain23m 23,068,764B：20.19.5 3/3 接受（200/66B），22.23.4 3/3 拒 -17** → 版本+库+流式 API 三维匹配下复现补丁行为差分；未观察到 crash/OOB/代码执行；win-x64 PE 非 linux-x64 ELF（Linux 运行时未执行），目标运行态全 UNKNOWN；02:19 可达性复核 HTTP 502 / HTTPS 000，0 完成请求 |
| **阶段三十八A** | `phase38a/` | Node2Shell 同版本同路径隔离验证——Linux x64 运行时（DO 一次性 droplet `wb-r147`，仅回环，目标 0 请求） | 官方 Node 20.19.5 linux-x64（sha256 对 SHASUMS256；ET_EXEC 非 PIE；brotli 1.1.0；BLOCK_SWITCH ABSENT）+ node-fetch 2.6.7（同 sha256）+ caiji/xianyu 同构流式 br 服务；对照 22.23.4（-17）：合法 br 200、伪 br 500、8B/13B 短流无差分（Z_BUF_ERROR，无自旋）、**drain23m 20.19.5 3/3 接受（200/66B）vs 22.23.4 3/3 -17**，与 phase37a win-x64 逐项一致；未观察到 crash/OOB/代码执行；droplet 已删除（GET 404、同名计数 0）；02:43 Clash 未运行未复核目标，0 请求 |
| **阶段三十九A** | `phase39a/` | 只读运行态快照采集包（给授权方）+ 可达性状态记录（目标 0 请求） | `collect_bbr_runtime_snapshot.sh`（只读：主机/内核/包/模块/sysctl、Node 进程身份与 cgroup/ns/systemd、Node 运行时常量与 ELF/NEEDED/ldd/dpkg/sha256、容器边界、可选 lockfile 版本行；无写/无安装/无重启/无网络；env 仅白名单）；`RUNTIME_SNAPSHOT_REQUEST_BBR.md`（运行方式、采集/不采集清单、判定映射）；02:54 Clash 7897 监听但上游超时（nodejs.org 6s 000）→ 未复核目标、未直连；最近复核仍 02:19 502/000 |
| **阶段四十A** | `phase40a/` | Node2Shell 隔离验证 v2：窗口上界 20.20.2 + 流式负载变体（DO 一次性 droplet `wb-r148`，仅回环，目标 0 请求） | 官方 20.20.2 linux-x64（sha256 对 SHASUMS256；ET_EXEC；ABSENT）与 20.19.5 一致：drain23m 200/66B，22.23.4 -17；分块 1KB/16KB/256KB 均 200/66B；截断 25/50/75/99%/len-1 均 Z_BUF_ERROR；+64 字节仍 200/66B；短流+尾 Decompression failed；UV_THREADPOOL_SIZE=1/8 同；47 例全 exit 0，无 crash/超时/自旋；droplet 已删（404）；03:01 Clash 恢复后单点复核 502/000 |

### 3.2 漏洞总表（BBR-01 … BBR-32、WS-01）

| ID | 级别 | 一句话 | 当前状态（以 `findings_*.json` / `REPORT` 为准） |
|---|---|---|---|
| BBR-01 | 高 | 匿名遍历聊天图片 `/api/chat/image/{id}` | 已实测；残留文件均我方测试 |
| BBR-02 | 高 | 匿名遍历交易详情 `pangxie/panzhi detail/{id}` | 已实测（10 条） |
| BBR-03 | 中 | 匿名订单 `/api/order/{id}` | 已实测 |
| BBR-04 | 中 | 匿名 `POST /api/zagent/avatar` 覆盖/清除客服头像 | 已实测；已恢复基线 |
| BBR-05 | 低 | 匿名 `chat/verify-agent` 泄露 kftzc role=admin | 已实测 |
| BBR-06 | 低 | 匿名 `register-visit` 写访问记录 | 已实测 |
| BBR-07 | 高 | 客服账号弱口令（`@xk5520` 账号=密码） | 已实测；仅登录 1 次/轮，注意限速 |
| BBR-08 | 中 | 匿名图片上传（仅扩展名白名单、无内容校验） | 已实测 |
| BBR-09 | 低 | image-stats 跨客服统计泄露 | 已实测 |
| BBR-10 | 高 | 存储型 XSS 链：`lastMessage` 零转义、可写任意 `agentAccount` 会话，等管理员上线；已给 kftzc 名下会话植入 `<img onerror>`，回写 `token/user` 到收集会话 | **未命中（kftzc 全程离线）**；payload 仍在，收集器 `monitor_collector.py` 7200s 已结束；被 BBR-25 取代（已有 admin token） |
| BBR-11 | 中 | 匿名 `POST /api/order/create` 建单（id=713 残留） | 已实测；无删除接口 |
| BBR-12 | 低 | 匿名伪造在线状态 | 已实测 |
| BBR-13 | 低 | 匿名读写已读游标 | 已实测 |
| BBR-14 | 低 | 匿名 track-visit 刷量 | 已实测 |
| BBR-15 | — | kakou-card 归属校验缺失（待验证线索） | 未证实；无第二客服凭据 |
| BBR-16 | 高 | 放款客服 token 泄露 + 归属校验缺失（可匿名读/冒充放款客服） | 已实测（4 个活跃 token 在册，未读正文） |
| BBR-17 | 低 | `chat/session/<key>` 跨客服会话详情 | 已实测 |
| BBR-18 | 低 | 匿名 `meeting/exists` 状态/agentAccount | 已实测 |
| BBR-19 | 高 | 订单 1–715 全量匿名遍历（含图片直链） | 已实测 |
| BBR-20 | 高 | 交易单详情全量遍历（交付码/群链接） | 已实测 |
| BBR-21 | 低 | `meeting/verify` 无限速（1–8 位数字密码可爆破） | 已实测 |
| BBR-22 | 信息/低 | `verify-agent` 未知账号回退管理员 kftzc | 已实测 |
| BBR-23 | 低 | `chat/send` 对象型 sessionKey → `[object Object]` 残留消息 33290 | 已实测；无法删，待运营清 |
| BBR-24 | 中 | meeting-app `icon` 上传不限扩展名（`.html` 活动文档托管） | 已实测；文件已留清单 |
| **BBR-25** | **严重** | `POST /api/auth/verify-second-password` 对无二级密码账号匿名签发完整 JWT（admin `kftzc`） | **已实测，当前最强立足点**；管理员 token 只在本地文件 |
| BBR-26 | 中 | `/api/admin/upload` 黑名单被 `.xhtml`/`.shtml` 绕过 | 已实测；2 个活动文档残留待清理 |
| **BBR-27** | **高** | caiji×2 / upload-remote-image 的 SSRF 守卫 DNS 解析 TOCTOU，用 rbndr 重绑定绕过，盲打本机端口与内部 `:3000` | **已实测**；仅 GET、无自定义头、只回显 title 等字段，未直接升级 |
| BBR-28 | 信息 | nginx 屏蔽 `/api/license*` 与 `/api/admin/license*`；内部 401 封死 | 已实测；24 种 nginx 绕过失败 |
| BBR-29 | 低 | 隐藏 `POST /api/upload`（任意登录用户、严格白名单、随机名） | 已实测；不构成 RCE/XSS |
| BBR-30 | 信息 | `meeting-app/generate {}` 自动建配置记录 | 已实测；记录残留 |
| BBR-31 | 信息/低 | `meeting-app/config` 任意 JSON 字段可入库回显 | 已实测；门禁绕不过；config 已重置 |
| BBR-32 | 低 | `meeting-app/config|generate`、`meeting/create` 缺类型校验；500 回显 `err.message`（无栈） | 已实测；仅数据污染 |
| BBR-33 | 中 | Web Push 订阅 endpoint 未校验 → 服务端向任意 HTTPS 地址发 POST（盲 POST-SSRF，VAPID 头 + aes128gcm 体） | 已实测（phase23）；任意登录用户可订阅、匿名 `chat/send` 触发；未升级 ；**phase32a 修正**：非重定向，web-push 3.x 固定 https.request，仅能盲打证书有效的公网 HTTPS 主机，打不到内网明文/内网证书，VAPID≠Bearer，密文体，无回读 → 建议降为低 |
| BBR-34 | 低 | 4 条隐藏 depth-2 路由（`files/upload`、`pangxie/create`、`panzhi/create`、`user/renew`） | 已实测（phase23）；phase24 低权闭环：4 条均可达、空 body 建记录 |
| BBR-35 | 信息/低 | 3 条隐藏 GET 路由 `pangxie/list`、`panzhi/list`、`user/info`（bundle 未引用） | 已实测（phase24）；匿名 401、低权仅见本人数据、无 IDOR |
| **BBR-33** | **中** | `POST /api/push/subscribe` 的 Web Push `endpoint` 未校验：任意登录用户可订阅任意外部 URL，匿名 `/api/chat/send` 触发新消息后服务端（206.187.201.175）向该 URL 发 POST（VAPID `Authorization: vapid t=…`、`aes128gcm` 加密体、`TTL`/`Urgency` 头）——盲 POST-SSRF（仅见 https 落地；无响应回读） | 已实测（webhook.site 收到 4 次 POST，1–2s 内）；http:// 端点被升级/重定向到 https；内网无可用 HTTPS 目标，未升级；订阅已 unsubscribe 回滚 ；**phase32a 修正见 §3.2/阶段三十二A：定性降为低，原「http→https 升级」系 web-push 3.x https.request 默认 443 所致，非重定向** |
| WS-01 | 中 | `/ws/chat` `subscribe(sessionId)` 无归属校验，可订阅他人会话 | 已实测 |

> 级别沿用各阶段 `findings_*.json` 原始标注；本表只做索引，**以原始 findings 为准**。

### 3.3 已证明能力 vs 封死面

**已证明（可复现）**
- 匿名读大量业务数据：订单全量（BBR-19）、交易单详情（BBR-20）、聊天图片（BBR-01）、客服会话路径（BBR-17）、放款客服 token（BBR-16）。
- 匿名/低权写入：订单（BBR-11）、访问记录/在线状态/已读游标/埋点（BBR-06/12/13/14）、图片上传（BBR-08/24/26/29）。
- 管理员接管：BBR-25 匿名签 admin JWT；管理员面只读 `settings`（39 键）、`users`、设备、dashboard。
- 盲 SSRF 打本机（BBR-27）：可判端口开闭、可触达内部 `:3000` 的 401/404/200 状态码级差异。
- 上传托管活动文档：`.html`（icon 无校验）、`.xhtml/.shtml`（admin upload 绕过）在 `/uploads/*` 以 `text/html` 200 返回 → 同源存储型 XSS，需管理员点击。

**封死/阴性（不要再重复投入，除非前提变化）**
- 公网端口：只有 22/80/443，无面板、无宝塔、无 3306/6379 外露。
- JWT 密钥离线爆破 2.09 亿候选无命中。
- `/api/admin/upload` 低权 14 种路径/头绕过全 403；`settings` 写各键无命令注入延迟（`telegram_*`/`huobi_*` 死配置）；landingFile/域名/穿越全 404/400。
- DB→文件系统：9 个列表端点 ×7 类 SQLi payload 无差异；MySQL `INTO OUTFILE` 分支**未确认引擎前不成立**；SQLite `ATTACH` 分支**同样未确认**（这正是不该假设引擎的原因）。
- SSRF 横向：无 Docker API、无其它容器、无云元数据、无 vhost 旁路、`/api/license*` 401 封死。
- meeting-app 打包门禁：55 组字段绕不过；settings 39 键无 build 类键；错误只回 `err.message` 无栈。
- nginx 1.20.1 / OpenSSH 8.4p1 / Debian 11：当前公开 CVE 无未认证 root；SSHole 实测 `AUTH_REJECTED`。
- 源码获取：463 条路径、source map、错误面、公开代码库全阴性。

### 3.4 残留副作用与清理清单（交接时必须连同报告交给运营）

- `/uploads/common/`、`/uploads/app-icons/`、`/uploads/avatars/`、`/uploads/image/` 等：累计约 50+ 个测试文件（phase14 9 个、phase15–17 约 25 个含 2 个活动 `.xhtml`/`.shtml`、phase19 17 个；另有 phase17 4 个 `.txt`）。上传接口无删除能力，清单在各 `REPORT_p*.md` / `evidence/p*cleanup*.json`。
- 订单：`id=713`（title 含测试标记，无法改/删，待清库）；phase16 充值订单 2/3（failed）、4（success，余额已回滚）；phase16 测试 domain id=4 已解绑；phase16 meeting id=5 已结束并覆写；phase20 `zzbuwi95jrvf` 配置记录已重置为 `{"meetingId":"zzbuwi95jrvf"}`；phase19 `zzbuwi95jrvf`、phase21 新建会议 id 7–12 已全部 end；phase21 配置记录 `zzbuwi95jrvf` 等残留（无删除接口）。
- 会话/消息：kftzc 名下合成会话含 XSS payload 32466、测试消息 32713/32715；`[object Object]` 会话消息 33290；收集会话 read-position 32465；`track-visit linkId=999999` 1 条；`@xk5520` 名下测试会话若干（部分已删）。
- settings：新增默认键 `storage_type=local`、`oss_*=""`、`huobi_*`/`telegram_*` 空；`custom_admin_path` 已恢复 `""`。
- 设备会话：各轮 `@xk5520` 登录设备已踢并复查 401；`phase19/token_xk5520_p19.txt` 仍在本地（可能已失效/有效需复核）。
- VPS `104.248.156.75`：phase17/20 临时 :80 探针（systemd `q7k2probe`）、`/tmp/q7k2srv`、`ufw allow 80/tcp` 规则均已停/删；**接手后如需再起探针，用完必须同样清理**。
- 本地靶容器（签名/解包类）：未确认是否仍有残留，若后续在 VPS 建同构靶，仅绑本地回环。

### 3.5 未闭环事项 / 下一步（按优先级）

| 优先级 | 事项 | 状态 | 需要什么 |
|---|---|---|---|
| P0 | **授权方交付真实后端源码 + 部署材料** | 未收到 | 源码树（含 `.git`）、`package-lock.json`、线上 `.env`（脱敏）、pm2/systemd unit、nginx vhost、meeting-app builder、DB schema、运行态快照（`ps -eo user,pid,args`、`ss -lntp`、`crontab -l`、`ls -la`、`/proc/<pid>/status`、`/proc/self/uid_map`、`mountinfo`、`capsh --print`、`systemctl cat`） |
| P0 | 源码到手后静态执行边界审计 | 工具就绪 | `bash phase21/source_audit.sh <SRC_DIR> audit_report.txt`，按 `phase21/STATIC_AUDIT_PLAYBOOK.md` 五大边界（A 路由/中间件 → B child_process/构建任务 → C 上传/解压/路径 → D 先定引擎再查 DB→文件 → E 进程身份/容器/systemd）+ 逐条回答"外部可控 → 文件/执行 → 当前部署可达" |
| P1 | 能带 `Authorization` / POST body 的 SSRF 入口 | 未发现（phase23 新识别 2 个未验证候选） | bundle 里 URL 入口只有 caiji×2 与 upload-remote-image，均 GET、无头可控；需新入口或新参数。**phase23 候选 A**：`POST /api/push/subscribe {endpoint,p256dh,auth}`（服务端持 vapid 私钥，新消息触发服务端 POST 到 endpoint）；**候选 B**：`upload-remote-image` 落盘回读（重绑定命中 `127.0.0.1:3000` 时内部响应存为公开文件）。验证设计见 `phase23/REPORT_p23.md` §5，待批准 |
| P1 | depth-2 子树 POST 隐藏路由枚举 | 未做（phase23 识别缺口） | 28 个子树（chat/order/payment/push/recharge/files/meeting/license/loan-officer…）从未做 POST 隐藏路由枚举；phase19 只覆盖 `/api/`、`/api/admin/`、`/api/auth/`、`/api/meeting-app/` |
| P1 | meeting-app 打包环境就绪后的命令拼接 | 不可达 | 门禁在服务端本地环境；只有拿到源码/主机快照才能知道它检查什么、能否造条件 |
| P2 | 主机层 CVE（OpenSSH 8.4p1 / Debian 11 / 隐蔽 nginx 版本） | 无可用项 | 需要版本精确信息（需 shell 或授权方快照）；当前公网无未认证 RCE |
| P2 | BBR-15 kakou-card 归属校验 | 待验证 | 需第二客服凭据或真实卡扣记录（不要读真实 PII） |
| P3 | 修复建议交付 | **已交付**（phase23） | `phase23/REMEDIATION_BBR.md`：BBR-01..32、WS-01 的整改清单（P0/P1/P2/P3 分级 + 12 条回归验收断言 + 残留清理清单） |

---

## 4. 纪律红线（硬约束，不可违反）

### 4.1 出口与流量
1. **对 bbr 的一切请求必须走 Clash 代理 `http://127.0.0.1:7897`（出口 `168.144.131.3`）**，绝不使用本机出口（真实 IP）；也不从 VPS 直连 bbr 作为主通道（除非明确切回并记录）。历史上第二个出口 `16178` 已被目标按源 IP 封过。
2. 目标对同源高频探测有 IP 封禁史：请求间隔 ≥0.5–1 s、单线程、禁止并发扫/高并发 fuzz；nmap 全端口易卡死，改用 naabu 慢速高重试 + 第二出口控制集核对。
3. 用 DNS 重绑定（rbndr）做 SSRF 时，自建 VPS 探针（`104.248.156.75:80`）用完立即停服务、删 `/tmp` 目录、删 `ufw allow 80/tcp` 规则并复核（`ss -lntp`、`ufw status`）。**不要**把 VPS 暴露成长期服务。
4. 任何外部目标不得直连本机；`txzxkf.com`（`38.55.99.8`）是另一条线，别把它的 VPS 单出口纪律混到 bbr 上。

### 4.2 数据与写入边界
1. **不破坏真实用户数据**：不读/不落盘真实聊天 `content`、附件 URL、明文手机号、真实客服私密会话正文；对真实用户记录只做"是否存在/计数/状态码"级观测。
2. **不碰资金/支付/充值/余额写接口**，除非有明确批准且有可验证回滚；phase16 充值试验已回滚 `balance=1314451`，不要再试。
3. 写操作仅限自建测试数据；测试串一律用 6–8 位随机 base36（如 `k7f2q9m`、`p9x4k2m7`）——**禁用 `WB_`/`TEST`/中文"勿用"等可读标记**（隐身命名规范，phase9 起固定）。
4. 能零请求的评估不碰目标；能只读的不写；能匿名的不登录。
5. 任何新利用/写/放大/触发前：说明目标、载荷、预期副作用、回滚方式，**取得操作者明确批准**后再执行。未批准只做本地靶/离线分析。
6. 发现目标异常（502/超时/被封/worker 重启）立即停止该方向，查清是否自身探测所致，记录时间线与源 IP。

### 4.3 凭据与文件
1. 凭据/token 只存本工作区（`phase*/admin_token.txt`、`phase*/token_*.txt`），**不写入报告正文、不外传、不打印到对话**；GitHub 同步仓库时 JWT 一律脱敏为 `<REDACTED_PUBLIC_REPO>`。
2. 工作区 `recon_20261217/` 是唯一数据落点；`pentest-stuck-qna` 等外部指南目录**只读**。
3. **禁止递归删除**（`rm -rf`、`Remove-Item -Recurse`、`rmdir /s`）与通配删除（`del *.*`、`*.log`）；清理只删单个精确路径。
4. 不动、不删 `.workbuddy/` 目录（项目记忆与技能数据）。
5. GitHub 仓库 `dauminhquy966-hash/fggsgtyuj` 目前是 **public**；若要放未脱敏内容，必须先改为 private 再重推。仓库里的 `phase10_tx/kit_provided/.../nginx-rce-target-1.31.8.tar.gz` 66MB > GitHub 50MB 建议值但可入库；`phase6/wordlists/rockyou.txt` 139MB 已排除。

### 4.4 报告与审批节奏
1. 每轮结束必须落盘：对应 phase `REPORT_p*.md`（新小节）、`findings_p*.json`、`README.md` 追加 §N、`.workbuddy/memory/2026-12-17.md` 追加记录、原始证据进 `evidence/`；**不得只口头汇报**。
2. 结论不夸大：阴性写阴性，未验证写未验证；worker 崩溃 ≠ RCE ≠ root；管理员接管 ≠ root；uploads 对 Node 可写 ≠ RCE。
3. 交接文档（本文件）只做索引与结论固化，细节以各 `REPORT`/`findings`/`evidence` 为准；后续新发现同步更新本文件 §3 与 §6。
4. 同步 GitHub 仓库时：复制新 phase 目录、JWT 脱敏、`git add -A`、commit、`git push origin main`，并核对远端 `main` = 本地 HEAD。

---

## 5. 踩过的坑与对策

### 5.1 出口、扫描与封禁
| 坑 | 表现 | 对策 |
|---|---|---|
| 高并发 connect 扫描 bbr | 600 线程 pysweep 到 186–285 段时批量返回 0（82 个假 open），随后 VPS 出口对该 IP 全端口超时（被 IPS/防扫描封） | 丢弃假阳性（`connect_bbr.json` 仅留档）；改用 naabu 慢速 + 第二出口控制集；不复用该脚本 |
| nmap 全端口卡死 | `206.187.201.175` 卡 17 分 13 秒无输出（大量 DROP） | 优先 naabu（`-rate 500 -retries 5 -timeout 2s`），nmap 只做 `-sV` 单端口 |
| 16178 第二出口被判死 | 高并发（>24 线程）丢结果，把 tx 8443 误判 not-open；之后 16178 出口访问 bbr 全部超时 | 判断以控制集 + 双出口一致为准；第二出口已被目标封过，别当主通道 |
| Clash 出口偶发把外部探针打断（SSL UNEXPECTED_EOF） | 用 httpbin/example.com 做外网探针时会 TLS 失败 | 改用自有 VPS 探针与 rbndr 域名；外网探针走 `curl --proxy` 长超时 |
| 本机 SSH 22 不可用 | 本机无法直连 GitHub/目标 22 | GitHub 用 `ssh.github.com:443` + Clash ProxyCommand；不要从本机直连目标 |

### 5.2 SSRF 与 DNS 重绑定（BBR-27）
| 坑 | 说明 | 对策 |
|---|---|---|
| SSRF 守卫是解析后校验 + fetch 再解析的 TOCTOU | 普通黑名单（`127.0.0.1`、`localhost`、`2130706433`、`0x7f000001`、`[::1]`、userinfo、`%00`）全被拦 | 用 TTL=0 轮换 A 记录域名 `68f89c4b.7f000001.rbndr.us`（VPS `104.248.156.75` ⇄ `127.0.0.1`）让两次解析结果不同 |
| 盲 SSRF 判据 | 只靠响应文本区分：`不允许访问内网地址`=检查命中 127；`network timeout`=放行但落到不可达公网 IP；`ECONNREFUSED 127.0.0.1:<port>` 或内部状态码=本机命中 | 每端口多次重试取多数；`rbndr` 概率轮换，单次结果不可靠 |
| SSRF 能力上限 | 仅 GET、不能带 `Authorization` 头（`?token=` 等无效）、caiji 只回显 title/price/image/description | 不要假设能"带 admin token 打内部接口"；需要能带头的入口才有新面 |
| 内部 `:3000` 与外部 nginx 差异 | 外部 404 原生页 548B（nginx），内部 404 150–190B `Cannot GET`（Express） | 用响应长度/文本区分 nginx 404 与 Express 404；`/api/license/info` 外部 404→内部 401 是唯一确定差异 |
| rbndr 直连 127.0.0.1 的端口 80/443/3000 | 80=nginx 404、443=400、3000=200 SPA，与 `172.17.0.1` 一致 | 不要把 `172.17.0.1` 误判为"另一台主机"；它就是 docker0 网关，服务仍是同一 nginx/Express |
| VPS 80 探针被 ufw 拦 | 首轮 `ufw allow 80/tcp` 前 SSRF 拿到 timeout | 起探针后确认 `ss -lntp` 与公网 `curl` 通；用完 `systemctl stop` + 删规则 + 复核 `grep -c "80/tcp"` 为 0 |

### 5.3 上传、XSS 与"可写 ≠ RCE"
| 坑 | 说明 | 对策 |
|---|---|---|
| `.php` 上传只是源码回显 | `/uploads/app-icons/*.php` 返回 `application/x-httpd-php` 但只回显源码，不执行 | 只有 `text/html`/`xhtml` 的 `.html/.xhtml/.shtml` 是可执行上下文；`.ejs/.pug` 仅静态回显 |
| 上传扩展名黑名单易绕过 | `/api/admin/upload` 拉黑 `.html/.js/.svg/.php/.sh`，但放行 `.xhtml`（`application/xhtml+xml`）与 `.shtml`（`text/html`） | 判活动文档看响应 `Content-Type` + 是否同源可执行；`.txt` 改 `.png` 之类不算 XSS |
| 把"uploads 对 Node 可写"当 RCE | Playbook 已收紧：必须同时证明 ① 攻击者能控制写入目标/路径/覆盖对象（非服务端随机名）；② 文件会被 `require/import`、模板渲染、解压执行，或被高权限任务（cron/builder/备份）消费；③ 写入身份与消费进程权限闭环。随机名 + 白名单 + 只静态返回 → 只是存储型 XSS/文件托管 | 结论写"存储型 XSS（需点击）"，不要写 RCE |
| 存储型 XSS 等管理员上线 | BBR-10 已给 `kftzc` 会话植入 payload，但 `kftzc` 全程离线，收集器无命中 | 被 BBR-25 绕过（管理员 token 直接可签）；收集器 `monitor_collector.py` 已结束，无需再等 |
| XSS 回写路径 | 收集会话 `pz2026_wbxscol_@xk5520` 可读，但 token 回写要管理员点击 payload 才发生 | 拿到 BBR-25 admin token 后这条线已无必要 |
| `/uploads/` 目录列举误判 | `/uploads/`、`/uploads/common/` 返回 SPA index 200（Vue 回退），不是目录列表 | 先比长度/md5 与 `/` 是否一致（SPA fallback） |
| 活动文档残留 | phase15 `.xhtml/.shtml`、phase14 `.html/.svg/.php` 等留在 `/uploads` | 清理清单已列；**不要自己用 admin 接口去删**（无删除接口），交运营 |

### 5.4 meeting-app 与"打包环境未就绪"
| 坑 | 说明 | 对策 |
|---|---|---|
| 以为写配置能绕过门禁 | `POST /api/meeting-app/config` 可存任意 JSON 字段（55 组 `envReady/skipEnvCheck/force/gradle/javaHome/sdkPath/buildCmd/scriptPath/buildServer/buildUrl/...` 全入库回显），但 `generate` 对所有字段无感，恒 `code 1 打包环境未就绪，配置已保存` | 门禁检查服务端本地环境，配置层绕不过；不要再堆字段 |
| settings 里有 build 键吗 | `GET /api/settings` 全 39 键无 build/apk/路径/命令类键 | 别去 settings 造条件 |
| `generate {}` 自动建记录 | 空 body 会新建配置记录（`zzbuwi95jrvf`） | 每次测 generate 要带已有 `meetingId`；残留记录无删除接口，记入清单 |
| 命令注入时间盲测 | `appName/version/origin` 填 `;sleep 6;#` 无延迟（良性 310/366ms） | 当前不可达 shell；等环境就绪或源码 |

### 5.5 数据库引擎与 SQLite/MySQL 判据
| 坑 | 说明 | 对策 |
|---|---|---|
| 把 3306 当"Express 用 SQLite" | `127.0.0.1:3306` 只证明本机有非 HTTP 3306 监听（疑似 MySQL/MariaDB，未确认），**不能据此认定应用用 MySQL，也不能默认 SQLite** | 先由 `package.json` 直接依赖、`require()`、连接配置、schema 方言确认引擎；`source_audit.sh` §0b 会输出 `DB_ENGINE_VERDICT`；未确认只记录不结论 |
| 引擎分支选错 | SQLite 分支才查 `ATTACH`/`VACUUM INTO`/`load_extension`；MySQL 分支才查 `INTO OUTFILE/DUMPFILE`、`LOAD_FILE`、`LOAD DATA`、UDF | Playbook D 组已拆成 `D3a SQLITE-ONLY` / `D3b MYSQL-ONLY` |
| SQLi 已测范围 | 9 个列表端点 ×7 类 payload 无差异；`order/1.0` 被 `parseInt` 规整；`1'`/`1 OR 1=1` 只回业务"不存在"无 SQL 报错 | 不要在没有源码前假设还有注入点；管理员 `admin-login-user {userId:"7 OR 1=1"}` 也未见注入 |

### 5.6 容器/主机与 root 判据
| 坑 | 说明 | 对策 |
|---|---|---|
| 看到 docker0 就以为能打 Docker API | `172.17.0.1` 存在只说明宿主机有 Docker；`2375/2376` 关闭、无 API、无其它容器 | 别再扫 docker0；无 API 无横向 |
| 把"容器内 UID 0"当"宿主 root" | 二者不是同一结论 | 必须看 `uid_map` 是否 `0 0 1`、user/mnt/pid namespace、`Capabilities`/`Seccomp`/`NoNewPrivs`、可写宿主路径、`docker.sock`；结论分别写明"容器内 root"或"宿主机 root" |
| 运行态快照不完整 | 只查 `ps/ss/crontab/docker.sock` 不够 | 需补：内核/发行版小版本、Node 进程 `Uid/Gid/Groups/Caps/NoNewPrivs/Seccomp`、cgroup/ns/`uid_map`/`mountinfo`、服务/配置/上传目录属主权限挂载、systemd `User=/ExecStart=/EnvironmentFiles=` 及环境文件权限 |
| 主机层 CVE 误判 | `CVE-2026-123158` SSHole 需 musl，目标 glibc，实测 `AUTH_REJECTED`；`CVE-2024-6387` 8.4p1 不适用；nginx 2026 一批 CVE 无公开未认证 root PoC | 不要在公网 CVE 上反复试；精确版本需 shell 或授权方快照 |
| 内部 3306 经 HTTP 打不动 | 盲 SSRF 打到 3306 只得到 Parse Error，无法交互 | 不要把 3306 当可注入面 |

### 5.7 扫描器 v2 与审计手册（phase21/22）
| 坑 | 说明 | 对策 |
|---|---|---|
| `eval "$@"` + 未加引号 `--glob *.js` | 源码根存在顶层 JS 时 Shell 会把 `*.js` 展开成文件名，改变 rg 过滤参数 | 已移除 `eval`，rg/grep 参数全数组传递并加引号；顶层 `server.js` 存在时 rg 收到字面量 `*.js`（shim 验证） |
| rg 默认忽略隐藏/ignore 文件 | `.env`、`.config` 等扫不到 | 加 `--hidden --no-ignore`，显式排除 `.git/**`；grep 回退本身递归隐藏文件 |
| 类型覆盖窄、无 Git 历史 | 不覆盖 json/sh/sql/yaml/.env*/service/Dockerfile/compose | 已扩展类型；新增 §F Git 历史（删除/改名文件、`-G` 密钥路径、`-E -G` 提交与新增行） |
| 本机无 `rg`、无 `shellcheck` | 功能测试走 grep 回退；rg 分支用 shim 记 argv 验证 | 在装有 rg 的机器重跑 `phase22/verify_scan.sh` 覆盖真实路径；不要再假设本机有 rg |
| `.env` 打印值 | 会把密钥打印进审计输出 | 脚本只打印键名；报告/仓库不放值 |

### 5.8 工具环境小坑
- Windows Git Bash 下 `/tmp` 与 Windows Python 的路径视图不一致：读临时文件用 `cat file | python` 或统一绝对路径。
- 本机 `ssh` 到 GitHub 直连 443 上传 80MB 包会在 `Writing objects 4%` 被服务器断开（`Timeout, server ssh.github.com not responding`）且偶发 DNS 失败：已在 `~/.ssh/config` 给 `Host github-fggsgtyuj` 加 `ProxyCommand 'C:/Users/austin/.workbuddy/binaries/python/versions/3.13.12/python.exe C:/Users/austin/.ssh/authsys_proxycmd.py http://127.0.0.1:7897 %h %p'` 走 Clash，推送成功。
- GitHub deploy key：`~/.ssh/fggsgtyuj_deploy`（ed25519）+ `fggsgtyuj_deploy.pub`（公钥在 `recon_20261217/` 与工作区根各一份）；已加到仓库 Deploy keys（Allow write access）。本地暂存仓库 `C:\Users\austin\WorkBuddy\2026-12-17-18-25-37\fggsgtyuj_repo`，remote `git@github-fggsgtyuj:dauminhquy966-hash/fggsgtyuj.git`，`main` 当前 = `90e992b`。
- 退出等待脚本 `gh_push_wait*.py` 仅留作本地脚本，不再运行；`gh_push_done.flag` 存在。
- VPS 无 `bc`：算耗时用 `date +%s`。
- nginx lab heredoc 正则未加引号会报 `directive "rewrite" is not terminated by ";"`；测试 42533 需把 `large_client_header_buffers` 调到 32k 才能触发（线上 16k 直接 400）。
- 目标 404 两套：nginx 原生 548B（或 9B 空页）、Express `Cannot GET` 150–190B；SPA fallback 返回 `index.html` 33,752B（md5 `a2f3cd05d688d413669d5375a434db8f`）。判断命中前先看长度/类型。

---

## 6. 关键文件索引与接手命令

```
recon_20261217/
├─ HANDOVER.md               tx 线交接（另一条线，勿混用）
├─ HANDOVER_BBR.md           本文件（bbr 线）
├─ README.md                 总报告 §1–§29（bbr 相关：§1–§4、§12–§29）
├─ phase2/                   未授权面（BBR-01..06）
├─ phase3/ phase4/           登录点 + 低权面（BBR-07..09）
├─ phase5/ phase6/           JS/XSS/WS/原型链/撞库 2.09 亿
├─ phase8/ phase9/           BBR-11..15、命名规范
├─ phase10/ phase11/         BBR-16..20
├─ phase12/                  BBR-21..23
├─ phase13/                  CVE 尝试（SSHole 等）
├─ phase14/                  BBR-24（icon 任意扩展名）
├─ phase15/                  BBR-25/26 + admin_token.txt + REPORT_p15.md
├─ phase16/                  landing/SSRF/火币/打包/域名 阴性 + 清理记录
├─ phase17/                  BBR-27 重绑定 + 端口扫描 evidence
├─ phase18/                  BBR-28 路由矩阵 + license 401
├─ phase19/                  BBR-29/30 隐藏 POST /api/upload
├─ phase20/                  BBR-31 + docker0 横向
├─ phase21/                  PLAYBOOK + source_audit.sh + BBR-32
├─ phase22/                  TARGET_HOST_PROFILE.md + verify_scan.sh + testtree + verify_result.txt
├─ phase23/                  交接复核 + p23_offline_audit.py + REMEDIATION_BBR.md + REPORT_p23.md + findings_p23.json
├─ phase4/bbr_client.py      HTTP 客户端（send/jbody/multipart）
└─ .workbuddy/memory/2026-12-17.md   工作区日志
```

**接手后 5 分钟复核**
```bash
cd /c/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/recon_20261217
# 1) 读结论
sed -n '1,40p' HANDOVER_BBR.md
# 2) 核对凭据文件在不在（不要打印内容）
ls -la phase15/admin_token.txt phase19/token_xk5520_p19.txt phase4/bbr_client.py
# 3) 核对总报告章节
grep -n '^## ' README.md | tail -8
# 4) 核对 GitHub 同步
cd /c/Users/austin/WorkBuddy/2026-12-17-18-25-37/fggsgtyuj_repo && git log --oneline -1 && git ls-remote origin main | head -1
# 5) 只有需要时才发线上只读探测（必须经 Clash，低频）
#    POST/GET 用 phase4/bbr_client.py，proxy="http://127.0.0.1:7897"
```

**源码到手后（P0）**
```bash
cd /c/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/recon_20261217
mkdir -p phase23
bash phase21/source_audit.sh <SRC_DIR> phase23/audit_report.txt
# 重点看：§0b DB_ENGINE_VERDICT、B 组 child_process/构建任务、C 组 fs 写入链、
#         D3a(仅 SQLITE) / D3b(仅 MYSQL)、E 组进程身份/容器、§F Git 历史
# 对照 phase21/STATIC_AUDIT_PLAYBOOK.md §4 的 30 分钟 triage 顺序出 phase23/REPORT_p23.md
```

**合成测试树回归（验证扫描器没退化）**
```bash
cd /c/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/recon_20261217
bash phase22/make_testtree.sh /tmp/audit_tree
bash phase22/verify_scan.sh /tmp/audit_tree   # 期望 37 PASS / 0 FAIL
```

**GitHub 同步（每次新 phase 后）**
```bash
SRC=/c/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/recon_20261217
REPO=/c/Users/austin/WorkBuddy/2026-12-17-18-25-37/fggsgtyuj_repo
cp "$SRC/README.md" "$REPO/README.md"
cp "$SRC/HANDOVER_BBR.md" "$REPO/HANDOVER_BBR.md" 2>/dev/null
cp -r "$SRC/phaseNN" "$REPO/phaseNN"
cp /c/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/.workbuddy/memory/2026-12-17.md "$REPO/.workbuddy/memory/2026-12-17.md"
# 提交前检查 JWT 脱敏（仓库内历史文件已是 <REDACTED_PUBLIC_REPO>）
grep -rIl 'eyJ[A-Za-z0-9_-]\{30,\}' --exclude-dir=.git "$REPO" | head
cd "$REPO" && git add -A && git -c user.name=austin -c user.email=austin@local commit -m "sync phaseNN" && git push origin main
```

---

## 7. 接手第一天检查清单

1. 读本文件 §0–§4 + `README.md` 最近 6 节（§24–§29）+ `phase22/TARGET_HOST_PROFILE.md`。
2. 确认 `admin_token.txt` 是否仍有效：如失效，用 BBR-25 匿名重签（`POST /api/auth/verify-second-password {"account":"kftzc","secondPassword":"000000"}`，经 Clash）；低权 `@xk5520` 如需重登，注意登录限速（每轮 ≤1 次）。
3. 确认目标可用性基线（只读、经 Clash）：bbr 实测 `GET /`=200 **2,999B**（`ETag W/"bb7-…"`）、`GET /api/health`=**404**（Express）、`GET /api/license/info` 外部=404（nginx 548B）；`/api/auth/me`（admin token）=200 `role=admin`。（注：旧版此处写的 33,752B / health 200 是 tx 线 PocketBase 基线，已勘误。）
4. 向操作者确认当前优先级：① 等/催授权方交付源码与运行态快照（P0）；② 是否授权继续线上探测（新 SSRF/meeting-app 等）；③ 是否先整理修复建议交付。
5. **除非操作者明确批准，不要对目标发新的利用/写入/放大/触发**；不要重复已封死的方向（§3.3）。
6. 每轮结束按 §4.4 落盘并同步 GitHub；发现新漏洞编号从 `BBR-33` 续编，不回改历史编号。

---

## 8. 交接状态签名

| 项 | 状态 |
|---|---|
| 最终目标（shell/root） | **未达成** |
| 最强立足点 | 管理员会话接管（BBR-25）+ 盲 SSRF 打本机（BBR-27） |
| 后台任务 | 无（监控已结束，推送等待器已退出） |
| 待审批线上动作 | 无 |
| 待外部输入 | 授权方源码树 + 部署材料 + 运行态快照 |
| GitHub 仓库 | `dauminhquy966-hash/fggsgtyuj`（public），`main` 与本地 HEAD 一致（已同步 phase23），JWT 已脱敏 |
| 工作区体积 | ~224 MB |

*本文件由当前执行者于 2026-12-18 03:15 CST 整理；后续任何新发现请追加到对应 phase 的 `REPORT`/`findings`/`evidence`，并同步更新本文件 §3 与 §8。*

# tx 线整改建议交付（REMEDIATION_TX）

> 适用资产：`txzxkf.com` / `www.txzxkf.com` → `38.55.99.8`（香港 AS42960 VH Global）
> 范围：TX-01 … TX-06、CVE-PB-01/02、PH10-01 … PH10-05、PH10-KIT-01、PH10-ALT-CVE-01、PH10-ROOT-CHAIN-01、PH10-MSG-INJ-01、PH10-MSG-IMPACT-01、PH10-ROUTEDIFF-01、PH10-ONLINE-TRIGGER-01、PH10-RIFT-LAB-01、PH10-STAGE2-01/02，及阶段五至阶段十的主机/传输观察。bbr 线（`yjkftzczczc.yjkft.bbroot.com`）不在此文件内。
> 口径：按「先止血、再堵面、后治本」排序；每条给出整改动作与可复测的验收断言。复测命令一律使用占位符（`TARGET`、`VISITOR`、`TICKET`、`ENDPOINT`、`PAYLOAD`、`FILE_ID`），由运营方/授权方填入实际值后执行。
> 依据：`README.md` §10/§11/§16/§21、`phase5/REPORT.md`、`phase6_tx/REPORT.md`、`phase9_tx/REPORT.md`、`phase10_tx/REPORT.md`、`phase10_tx/findings_phase10.json`、`HANDOVER.md` §3.1.1/§8。

---

## 0. 优先级总览

| 优先级 | 处置时限 | 条目 | 一句话 |
|---|---|---|---|
| **P0 立即止血** | 24h 内 | TX-01、PH10-MSG-INJ-01/IMPACT-01、TX-02、PH10-01 | 访客 filter 注入全量读工单与聊天消息 / 空绑定工单可被接管并解出明文手机号 / nginx 1.20.1 HTTP/2 内存破坏已确认 |
| **P1 高危面** | 7 天内 | TX-03、TX-05、CVE-PB-01/PH10-04、PH10-03 + SSH、TX-06 | 访客 mass assignment / 任意类型上传公开托管 / PocketBase 升级 / SSH 收敛 / 管理路径规则 |
| **P2 中低危面** | 30 天内 | TX-04、TX-OBS-4、附件与隐私接口、TLS、限速审计 | 默认 users 注册、验证码与锁定计数、传输加固、配额与日志 |
| **P3 治本与加固** | 持续 | 访客身份模型、网关权威作用域、PB 规则、管理端隔离、EOL 迁移、密钥轮换（§4） | 不把 nginx 字符串校验当唯一防线；CentOS 7 EOL 必须迁出 |

**当前线上确认结论（供排期参考）**：应用层可被任意匿名访客利用的高危项为 TX-01 + TX-02 + messages 同类注入（P0 第 1、2 项）；组件层已确认漏洞为 PH10-01（CVE-2026-123007，目标 443 非破坏性 oracle 返回 `ACCEPTED_OVER_QUEUED`，未执行放大段）；阶段 I（worker 级 `system()`）仅在本地同构靶证明、目标配置不命中；阶段 II（worker→root）本地评估无可用链（详见 §7）。

---

## 1. P0 立即止血（24 小时内）

### 1.1 TX-01 + PH10-MSG-INJ-01 / PH10-MSG-IMPACT-01（严重）访客 filter 注入：匿名读全站工单与聊天消息

- **问题**：访客令牌（`POST /api/collections/rcs_users/records` 匿名创建返回的记录 id，经 `x-rcs-visitor: <id>` 使用）调用 `GET /api/collections/tickets/records?filter=...` 时，网关只校验 filter 字符串中出现 `user_id='<自己的访客id>'`，随后把整段表达式透传给 PocketBase 执行。追加 `|| 1=1` 或 `|| id!=''` 即把范围扩到全表。
  - `tickets`：基线 `user_id='<V1>'` → 1 条；`user_id='<V1>' || 1=1` → **7 条（5 张真实 + 2 张测试）**。返回字段含 `ticket_no`、`status`、`reason`、`user_id`、`contact_phone`（密文 `e1:…`）、`phone_tail`、`minor_profile`、`screenshot_url`、`owner`、`owner_code`、`owner_name`、`admin_note`、`recharge_amount`、`refund_amount`、`approved_amount`、`last_message_at`、`created`、`handled`、`work_cleared`、`unread_*`。
  - `messages`：基线 `ticket='<自有工单>'` → 6 条；`ticket='<自有工单>' || 1=1` → **9 条（全库）**；`|| id!=''` 同样 9 条；`perPage=5&page=2` 可翻页取完。返回键含 `content`、`attachment_url`、`sender_id`、`sender_type`、`customer`、`owner`、`read_status`、`message_type`、`ticket`。当前全库 9 条均为测试工单数据（6+3，全 `text`/`agent`、0 附件），真实聊天/附件一旦产生即被任意访客全量读取。
  - 注入面仅 `tickets` 与 `messages`；`rcs_uploads`/`rcs_visits`/`rcs_replies`/`rcs_notes`/`rcs_settings`/`rcs_users` 对 `filter=1=1` 返回 401，`rcs_admins` 403。`AND 1=2`、小写 `or 1=1` 返回 400 是 PB 语法拒绝，**不是访问控制**。
- **根因**：网关用「字符串包含自有 id」做校验（可被逻辑或绕过）+ 客户端 filter 原样直通 PB；PB 侧 `tickets`/`messages` 的 list/view rule 未绑定访客归属，完全依赖网关。
- **整改**：
  1. **网关丢弃客户端 `filter`**：对 `tickets`/`messages` 的列表请求，由服务端按访客身份构造强制作用域并参数化拼装——`tickets`: `user_id = '<当前访客 id>'`；`messages`: `ticket IN (<该访客名下全部工单 id>)`。如需保留筛选，只允许服务端可枚举字段的等值过滤，做严格语法白名单（拒绝 `||`、`&&`、`'`、`"`、`(`、`)`、`~`、`!` 及未知字段），白名单外一律 400。
  2. **PB 规则兜底**：把 `tickets`、`messages` 的 listRule/viewRule 绑定到访客归属（`messages` 经 relation 到 `tickets.user_id` 等于当前访客身份）；若网关改用 superuser 访问 PB，也必须显式拼服务端作用域，禁止把用户输入并入表达式。
  3. **不要只做关键字黑名单**：`||`、`&&` 的大小写/空格变体、`id!=''`、恒真常量都能绕过；修复判据是「注入后返回条数 = 基线自有条数」，不是「特定 payload 被拒」。
  4. **附件访问控制**：`messages.attachment_url` 为 `/api/files/...` 形式；确认其是否匿名可读，若匿名可读改为受控代理下载并校验工单归属（与 §2 TX-05 一并做）。
- **验收**（经 VPS 单出口、低频；`VISITOR`=测试访客 id、`TICKET`=其名下测试工单 id）：
  ```bash
  # 基线：只返回自有数据
  curl -s "https://$TARGET/api/collections/tickets/records?perPage=50&filter=user_id='$VISITOR'" \
    -H "x-rcs-visitor: $VISITOR" -H "x-rcs-client: web" -H "x-rcs-gate:" -H "x-rcs-epoch: 50"
  # 注入：返回条数必须等于基线（或 400/403），不得出现其他 user_id 的记录
  curl -s -G "https://$TARGET/api/collections/tickets/records" --data-urlencode "perPage=50" \
    --data-urlencode "filter=user_id='$VISITOR' || 1=1" \
    -H "x-rcs-visitor: $VISITOR" -H "x-rcs-client: web" -H "x-rcs-gate:" -H "x-rcs-epoch: 50"
  # messages 注入：同理，且翻页 perPage=5&page=2 不得出现其他 ticket 的消息
  curl -s -G "https://$TARGET/api/collections/messages/records" --data-urlencode "perPage=50" \
    --data-urlencode "filter=ticket='$TICKET' || id!=''" \
    -H "x-rcs-visitor: $VISITOR" -H "x-rcs-client: web" -H "x-rcs-gate:" -H "x-rcs-epoch: 50"
  ```
  断言：① 两种注入的 `totalItems` 均等于基线；② 返回记录中不存在 `user_id != $VISITOR` 的工单或 `ticket != $TICKET` 的消息；③ 基线自有查询功能不变。

### 1.2 TX-02（严重）未绑定工单可被任意访客接管，随后明文手机号可被读取

- **问题**：正常流程为访客建单（`user_id:""`）后前端 `PATCH /api/collections/tickets/records/<id>` 写 `{"user_id":"<访客id>"}` 完成绑定；网关允许任意访客 PATCH **`user_id` 为空的任意工单**。实测（仅自有测试单）：V2 建单 → V1 PATCH `user_id` → 200 接管 → 原属 V2 变 401 → `POST /api/rcs/privacy/ticket?id=<id>` 返回 `{"contact_phone":"13900000000", ...}` 明文。5 张真实工单 `user_id` **全部为空**（其中 2 张含 `e1:` 手机号密文，`phone_tail=7106`；1 张有 owner `uxehcu9sp24loaj` / owner_code `xnvnnufu`），机制上均可被接管并解出明文（我方未对真实工单执行）。
- **整改**：
  1. **`user_id` 服务端写入**：创建工单时由服务端从访客会话/令牌写入 `user_id`，PATCH 字段白名单直接剔除 `user_id`（客户端写 `user_id` → 400/403 或忽略）。
  2. **历史空 `user_id` 工单**：运营在管理端按客户凭证核验后回填归属；若开放自助认领，须「工单号 + 手机号后四位/短信验证」二次核验，不得凭记录 id 直接绑定。
  3. **`privacy/ticket` 归属校验**：仅当当前访客 = 工单 `user_id` 时解密返回；他人已绑定工单 403（现行为正常）；未绑定/不存在统一 403/404，不区分存在性。
  4. **泄露评估**：修复前任意访客可读全部工单（含 `e1:` 密文 + 后四位 + 原因/金额/owner 等），5 张真实工单建议按已暴露处理（客户告知/风控由运营方按合规要求决定）；若 `e1:` 隐私密钥曾出现在日志/前端缓存，做一次密钥轮换。
- **验收**：
  ```bash
  # 新访客尝试接管空 user_id 工单：必须 400/403，且工单 user_id 仍为空
  curl -s -X PATCH "https://$TARGET/api/collections/tickets/records/$TICKET" \
    -H "x-rcs-visitor: $NEW_VISITOR" -H "x-rcs-client: web" -H "x-rcs-gate:" -H "x-rcs-epoch: 50" \
    -H "Content-Type: application/json" -d '{"user_id":"'$NEW_VISITOR'"}'
  # 非归属访客请求明文手机号：必须 403
  curl -s -X POST "https://$TARGET/api/rcs/privacy/ticket?id=$TICKET" \
    -H "x-rcs-visitor: $NEW_VISITOR" -H "x-rcs-client: web" -H "x-rcs-gate:" -H "x-rcs-epoch: 50"
  ```
  断言：接管 PATCH 不生效；`privacy/ticket` 对非归属工单返回 403；新建工单由服务端自动带 `user_id`，客户端无法改写。

### 1.3 PH10-01（严重）CVE-2026-123007：nginx 1.20.1 HTTP/2 流控内存破坏（nginx2root）

- **问题**：nginx 1.9.5–1.31.8（修 1.30.7/1.31.9）的 HTTP/2 连接级 `WINDOW_UPDATE` 校验只计算 `send_window`、不计算已排队未发送的 DATA（`send_queued`），可造成记账超额 → 内存破坏/潜在 RCE。非破坏性 oracle 实测：本地 1.20.1 与 1.31.8 返回 `ACCEPTED_OVER_QUEUED`，1.31.9 返回 `REJECTED`；**目标 `38.55.99.8:443`（TLS1.3+h2）返回 `ACCEPTED_OVER_QUEUED`（PING ACK=true、无 GOAWAY）**，与漏洞版一致。本地 1.20.1 已用 Rapid7 PoC 与 `rapid7_target_ready.py`（目标形态：`/index.html` 33,752B + `Range: bytes=0-895`）完整复现 worker `signal 11` 崩溃；课程 kit 在 1.31.8 上 576.97s / 119.02 GiB 实现未认证 RCE（`--cmd` 身份为 nginx worker uid 101，非 root）。**未对线上执行放大段。**
- **同批需一并覆盖的 2026-12 公告条目（影响 1.20.1）**：CVE-2026-137663（丢弃请求体 UAF）、CVE-2026-141128（TLS1.3 keepalive 段错误）、CVE-2026-141133（`$document_root` 内存泄露）、CVE-2026-123633（HTTP/2 UAF）、CVE-2026-123634（resolver 响应处理 UAF）、CVE-2026-118899（TLS1.3 请求体死循环）、CVE-2026-125283（alias+try_files 溢出，1.31.9+/1.30.7+ 修复线）；CVE-2026-141132（`underscores_in_headers`）仅影响 1.23.0+，不涉及 1.20.1。
- **整改**：
  1. **升级 nginx 至 1.31.11+ / 1.30.9+**（2026-12 公告批全部条目修复；仅 123007 单项修复线为 1.31.9+/1.30.7+）。CentOS 7 已 EOL、无官方新包 → 使用 nginx.org 官方仓库/源码编译，或随 OS 迁移（§3.3）一并换新。
  2. **升级前止血**：若业务不依赖 HTTP/2，在 443/2083/8443 关闭 `http2`（`listen 443 ssl;` 去掉 `http2` 参数，并确认 ALPN 不再协商 h2）；若必须保留 h2，临时对 h2 入口做连接/流数限制与 WAF 规则（只降风险，不修复内存破坏）。
  3. `server_tokens off`；保持 nginx 配置中不存在 Rift/PoolSlip/alias/map 触发形态（线上已证不存在：`/api/*` 直达 PB、其余 `try_files` 兜底、16KB 头被 400 拦截），升级或改配置时不得引入 `rewrite ... ? ...` + `set $var $1`、重叠捕获 `((.*))`、`alias`+rewrite+`$request_filename`、regex map 捕获前置引用。
  4. 升级后对 443/2083/8443 三入口均做回归（同一 nginx 实例、同一站点）；升级前备份 `nginx.conf` 与站点配置，保留回滚包。
- **验收**：
  ```bash
  # 版本与入口：server 头不带版本号；nginx -v 达到 1.31.11+/1.30.9+
  curl -sI "https://$TARGET/" | grep -i '^server:'
  # 升级后用同一非破坏性 oracle 复测：应为 REJECTED（GOAWAY/close），不再是 ACCEPTED_OVER_QUEUED
  # 脚本：phase10_tx/h2_accounting_probe.py（经 VPS 104.248.156.75 单出口）
  ```
  断言：oracle 返回 `REJECTED`（或 h2 已关闭、ALPN 不协商 h2）；`GET /api/health` 仍 200/51B、`GET /` 仍 200/33,752B；升级后 2083/8443 同样修复。

---

## 2. P1 高危面（7 天内）

| 编号 | 级别 | 位置 | 整改动作 | 验收 |
|---|---|---|---|---|
| TX-03 | 中 | `PATCH /api/collections/tickets/records/<自有工单>` | 字段白名单：访客仅可改 `contact_phone`/`minor_profile`/`reason`（按业务最小化）；`status`/`handled`/`admin_note`/`owner`/`owner_code`/`owner_name`/`recharge_amount`/`refund_amount`/`approved_amount`/`work_cleared`/`unread_*`/`user_id` 全部服务端只读，仅管理端接口可改；状态变更走状态机校验与审计 | 访客 PATCH `status=rejected`、`approved_amount`、`owner`、`admin_note`、`user_id` → 400/403 且原值不变 |
| TX-05 | 中 | `POST /api/collections/rcs_uploads/records`（multipart `file`）；`/api/files/rcs_uploads/{id}/{file}` | 服务端按白名单校验类型（图片 jpg/png/webp + 文档 pdf/docx/xlsx/pptx/txt/csv/zip/rar/7z）+ 魔数校验 + 图片重编码去元数据 + 强制随机文件名；非图片强制 `Content-Disposition: attachment` + `nosniff` + 沙箱 CSP；文件读取改为鉴权/签名 URL 或受控代理（校验工单归属）；加访客/IP 配额与单文件大小上限；上传域名与主站隔离（独立无 Cookie 域或独立子域） | 上传 `.html`、`.svg`、HTML 伪装 `.png` 被拒（400/415）；匿名 `GET /api/files/rcs_uploads/<id>/<file>` 返回 401/403（或仅允许图片经签名 URL 读取）；超限返回 413/429 |
| CVE-PB-01 / PH10-04 | 中 | PocketBase 服务端（当前版本 ∈ `[0.27.0, 0.36.0)`） | 升级至 **≥0.39.7**（修 CVE-2026-82410：worker goroutine 未捕获 panic 导致整进程 DoS，无公开触发路径）；升级前完整备份 `pb_data` 与自定义网关；升级后核对 `_superusers`/`users` 仅密码、OAuth2/OTP/MFA 保持关闭；核对 `/api/rcs/*` 自定义端点兼容；`_superusers` 口令轮换 | 新版本响应特征生效（`POST /api/sql` 仍 404 属正常；以官方发布说明与 `GET /api/health` 回归为准）；备份可回滚；错误信封不暴露内部路径 |
| PH10-03 + OpenSSH | 中 | 22 端口（OpenSSH 7.4p1，仅 password 认证，弱算法开启） | ① 安全组/iptables 仅放行运维固定源 IP（含把 VPS `104.248.156.75` 的封禁状态作为既定事实，不重开探测）；② 禁用 password，改公钥认证；③ 关闭弱算法：`dh-group1-sha1`、`group-exchange-sha1`、`group14-sha1`、`ssh-rsa`、CBC/3DES、`hmac-sha1`/`umac-64`；④ 升级 OpenSSH 或打 `kex-strict` 补丁修 CVE-2023-48795 Terrapin；⑤ fail2ban 白名单运维 IP，保留 fail2ban 日志 | 非白名单源连 22 超时/拒绝；`ssh -vv` 仅协商 `curve25519`/`chacha20-poly1305` 或 `aes*-gcm` + `ssh-ed25519`，不再出现 CBC/`ssh-rsa`/sha1 kex；仅 publickey 成功 |
| TX-06 | 低 | nginx 对管理路径的拒绝规则（`/api/settings`、`/api/backups`、`/_/` 等） | nginx 拒绝规则改在归一化后的 `$uri` 上匹配（`if ($uri ~ ^/(api/settings|api/backups|_/)) { return 404; }` 或等价 `location` 精确匹配）；同时确认 PB 端管理路由本身已鉴权（当前 `/api/%73ettings` → PB 401 说明 PB 鉴权有效，nginx 规则只是额外层）；若 PB 端无业务需要，直接下线相关自定义管理路由 | `/api/%73ettings`、`/api/%62ackups` 返回 nginx 404 或 PB 401（不得 200 泄露配置）；`/api/collections/%5Fsuperusers/auth-methods` 仅返回 `password` 且无敏感信息；`/_/` 404 |

---

## 3. P2 中低危面（30 天内）

### 3.1 应用层

| 编号 | 级别 | 位置 | 整改动作 | 验收 |
|---|---|---|---|---|
| TX-04 | 低 | `POST /api/collections/users/records`（PocketBase 默认 `users` 集合匿名注册） | `users` 集合 `createRule` 置空（禁止匿名注册）；若无业务使用，删除该集合；若保留，关闭公开注册并加邮箱验证/限频 | 匿名注册返回 400/403；`/api/collections/users/auth-with-password` 对未注册账号统一失败 |
| TX-OBS-4 | 信息 | `POST /api/rcs/login-submit`、`POST /api/rcs/lock-state` | 验证码改服务端一次性 token（签发-校验-失效），不再仅前端 canvas 校验；锁定计数到期清零或改指数退避；按「账号 + 来源 IP」分桶，避免全局单次失败再锁 900s 被用作 DoS；`lock-state` 不返回内部 `fails` 计数（或仅管理端可见）；运营在管理端把当前 `fails=6` 清零（不要靠再失败触发锁定） | 无/错/过期验证码登录 400；连续 5 次失败锁定，到期后计数归零；锁定不影响其他账号 |
| 附件与隐私接口 | 中 | `messages.attachment_url`、`POST /api/rcs/privacy/ticket`、`/api/files/rcs_uploads/...` | 附件统一走鉴权下载并校验工单归属；`privacy/ticket` 仅归属访客可调（已列 §1.2）；对 `privacy/ticket` 加每访客/IP 限速与审计日志；`e1:` 隐私密钥按周期轮换并审计下发记录 | 匿名/非归属附件请求 401/403；高频 `privacy/ticket` 返回 429 |
| 网关通用 | 中 | 全部 `/api/collections/*`、`/api/rcs/*` 访客面 | 统一错误处理：不返回 PB 原始错误/内部字段；访客创建、上传、列表、privacy 接口加限速（按访客 + IP 双维度）；保留 ≥90 天访问日志并对注入特征（`||`、`1=1`、`id!=''`、`%73ettings`、`%5F`）与异常 401/403 告警；`x-rcs-epoch` 保持校验；`x-rcs-gate` 仅接受服务端签发值 | 注入特征请求触发告警；超阈值 429；错误响应无堆栈/内部路径 |
| 上传响应头 | 低 | `/api/files/rcs_uploads/...` | 非图片强制 `Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: sandbox; default-src 'none'`；图片响应也加 `nosniff`；禁止目录列举 | 响应头满足；`.html`/`.svg` 不再以可执行上下文返回 |

### 3.2 传输与 TLS（443 / 2083 / 8443）

1. 三入口统一：关闭 TLS 1.0/1.1，仅保留 TLS 1.2/1.3；禁用 CBC 套件与 RSA 密钥交换套件（保留 ECDHE + AES-GCM/CHACHA20）。
2. 开启 HSTS：`Strict-Transport-Security: max-age=31536000; includeSubDomains`（当前 2083/8443 为 `max-age=0`）；80 端口全站 301 到 https。
3. 2083/8443 若业务不需要（当前与 443 同站同证书同首页），直接关闭或仅放行白名单来源；保留则同步上述 TLS 配置与 §1.3 的 nginx 升级。
4. 证书自动续期监控（当前 LE 证书有效期至 2027-03-09）；开启 OCSP stapling。
5. **验收**：`nmap --script ssl-enum-ciphers -p 443,2083,8443 $TARGET` 无 TLS1.0/1.1、无 CBC/`TLS_RSA_*`；`curl -sI https://$TARGET/ | grep -i strict-transport-security` 的 `max-age>=31536000`。

### 3.3 主机与操作系统

1. **CentOS 7 已于 2024-06-30 EOL**：迁移至 Rocky/Alma 8/9 或 Debian 12（与 §1.3 nginx 升级、§2 PocketBase 升级合并为一个变更窗口）；迁移前无法升级的过渡期至少把 glibc 打至 `2.17-326.1+`（CVE-2024-2961 修复）、shadow-utils/util-linux/pam 升到 7.9.2009 最新。
2. 主机防火墙默认拒绝入站，仅放行 22（限源）、80/443（及按业务保留 2083/8443）；宝塔类面板端口（8888/888/8889/2086/2087/2095/2096/8181）已确认 closed，保持关闭；若实际装有面板，改绑 `127.0.0.1` + 安全入口 + IP 白名单。
3. **本地 LPE（真实 CentOS 7.9 2009 ISO 默认安装已闭合，PH10-VM310-01）**：默认 `polkit-0.112-26.el7` 的 setuid `/usr/bin/pkexec` 可被 CVE-2021-4034（PwnKit）从任意本地 uid 直接提权到 root（本地 3.10 VM 实测 uid 1000 → `uid=0(root)` 并读 `/etc/shadow`；该实测进程域为 unconfined_t——SELinux Enforcing 下经 systemd 启动的 nginx worker 域 httpd_t 默认被 `httpd_tmp_exec=off` 阻断，见 PH10-VM310-03），`sudo-1.8.23-10.el7` 亦低于 CVE-2021-3156 修复版 `1.8.23-10.el7_9.1`。修复：`yum update` 至少把 `polkit` 升到 `≥ 0.112-26.el7_9.1`、`sudo` 升到 `≥ 1.8.23-10.el7_9.1`；不用 polkit 则 `chmod 0755 /usr/bin/pkexec`（去 setuid）或卸载 `polkit`；最终随 CentOS 7 EOL 迁移离 3.10 内核。**已在真实 3.10 VM 验证（PH10-VM310-02，REPORT §3.21）**：升级到 `polkit-0.112-26.el7_9.1` + `sudo-1.8.23-10.el7_9.3` 后同一 PwnKit PoC 以 labuser 复测 `exploit_rc=1`、pkexec 仅打印用法、无 root 证明文件。
4. **主机 sysctl 与本地权限面基线（对应阶段 II-B / II-C worker 视角审计，PH10-STAGE2-03、PH10-RPM-SURF-01）**：`/etc/subuid`、`/etc/subgid` 保持 `root:root 0644` 且为空（禁用 `newuidmap/newgidmap` 映射助手被滥用）；nginx 运行账户除 `/var/log/nginx/*.log` 与 `/var/cache/nginx/{client,proxy,fastcgi,uwsgi,scgi}_temp` 外不得拥有任何可写目录/文件（nginx.org EL7 RPM 默认即如此）；`/etc/ld.so.preload` 不存在，`/etc/ld.so.conf.d`、nginx 配置、二进制、`/etc/logrotate.d/nginx`、systemd unit 均保持 `root:root` 且组/其他不可写；`/run/nginx.pid` 位于 root-only 的 `/run`；真实 CentOS 7.9 3.10 默认已为 `kernel.kptr_restrict=1`、`fs.protected_hardlinks/symlinks=1`、`user.max_user_namespaces=0`（userns 关闭）、非 root `bpf()` 返回 EPERM，但默认 `kernel.dmesg_restrict=0`、`kernel.yama.ptrace_scope=0`、`kernel.perf_event_paranoid=2` → 应显式设 `kernel.dmesg_restrict=1`、`kernel.yama.ptrace_scope=1`、`kernel.perf_event_paranoid=3`（保留 kptr_restrict=1、protected_*、userns=0 默认）；**已在真实 3.10 VM 验证生效（PH10-VM310-02）**：写入 `/etc/sysctl.d/99-hardening.conf` 后非 root `dmesg` 返回 `Operation not permitted`、`perf_event_open` 仍 `EACCES`、`bpf()` `EPERM`、`unshare -U` `EINVAL`、kallsyms 全 0；`/tmp`、`/var/tmp` 保持 sticky 位；**SELinux 保持 `Enforcing` 且 `getsebool httpd_tmp_exec` 保持 `off`（默认）**，nginx 必须由 systemd unit 启动使 worker 落入 `httpd_t` 域（`ps -eo user,pid,label,args | grep nginx` 应见 `system_u:system_r:httpd_t:s0`，不要用面板/rc.local/shell 以 `unconfined_t` 启动；不得开启 `httpd_tmp_exec`）——真实 3.10 VM 实测：Enforcing + httpd_t + 默认布尔下 worker 无法执行 /tmp 自建文件（`httpd_tmp_t`），PwnKit 被 SELinux 阻断（AVC `denied { execute }`）；`httpd_tmp_exec=on` 时可得 httpd_t 域受限 root（读 `/etc/shadow` 仍拒），unconfined_t 启动时得完全 root（PH10-VM310-03，REPORT §3.22）；**已实证（PH10-VM310-04，REPORT §3.23）**：从 root shell 手工执行 `/usr/sbin/nginx -c /etc/nginx/nginx.conf`（面板/rc.local/init 脚本同形态）→ master/worker 全部 `unconfined_u:unconfined_r:unconfined_t:s0`，worker 域 PwnKit 得 `uid=0(root)` 并读 `/etc/shadow`（完全 root）——因此**禁止**用面板/rc.local/手工方式拉起 nginx，必须 `systemctl start nginx` 并核对 `ps -eo user,pid,label,args | grep nginx` 显示 `system_u:system_r:httpd_t:s0`。
5. **验收**：`nmap -sS -p- $TARGET` 仅见预期端口；非白名单源无法连 22；`uname -r`/`cat /etc/redhat-release` 为新系统；`rpm -q glibc` ≥ 2.17-326.1（过渡期）；`ls -la /etc/subuid /etc/subgid` 为 root 空文件；`find / -xdev \( -user nginx -o -group nginx \)` 仅日志路径。

---

## 4. P3 治本与基础设施加固

1. **访客身份模型改造（根因）**：当前「访客记录 id 即 bearer 凭证」（`x-rcs-visitor: <id>`）——id 会出现在日志、Referer、前端存储中，一旦泄露即可冒充。改为服务端签发 HMAC/签名令牌（HttpOnly Cookie 或 `Authorization`），记录 id 不再作为凭证；所有 RCS 端点从令牌解析访客主体，忽略客户端传入的 `x-rcs-visitor`。
2. **网关权威作用域**：所有面向访客的读写接口由服务端构造查询（tickets 按 `user_id`、messages 按 `ticket IN` 自有工单、uploads 按创建者），不接受原始 `filter`/`sort`/`expand` 直通；请求 DTO 白名单化（字段、类型、长度）。
3. **PocketBase 规则基线**：所有集合默认拒绝（rule=null），逐集合按角色显式开放；`tickets`/`messages`/`rcs_uploads` 归属规则；`_superusers` 仅内网/管理端可达；`/api/settings`、`/api/backups` 不暴露公网；管理 UI（`/_/`）与 `/mgr-...` 管理前端改独立子域或 IP 白名单 + 强认证（建议 2FA）。
4. **管理端隔离**：管理 API 不走公网 PB 直连；管理端路径（当前 `/mgr-k7v3q9x2tn8w/` 为可预测字符串，属隐蔽式安全）加 IP 白名单/独立域名与二次认证。**破坏性端点加固（PH10-PANEL-02，2026-12-18）**：`POST /api/rcs/data/purge`（scope ∈ messages/tickets/visits/users/uploads，可清空全库）仅允许 `super_admin`、要求二次确认（重输口令或一次性确认 token）、单次上限 ≤ 3,000 条并写操作审计日志；未认证矩阵已确认该端点当前受 `x-rcs-gate` 保护（401），加固后复测 `curl -s -o /dev/null -w '%{http_code}' -X POST https://$TARGET/api/rcs/data/purge -H 'Content-Type: application/json' -d '{"scope":"messages","limit":1}'` 应为 401。
5. **CI 回归**：把 §6 的 16 条断言做成自动化用例，每次发版/配置变更执行；加 filter 语法 fuzz（`||`、`&&`、引号、括号、`~`、`!`、Unicode 归一化变体）。
6. **监控与审计**：注入特征请求、连续 401/403、上传非白名单类型、高频 `privacy/ticket`、批量枚举（顺序翻页）告警；访问日志保留 ≥90 天；管理端操作审计（登录、状态修改、金额修改、解密手机号）。
7. **密钥与凭据**：PocketBase superuser 强口令 + 定期轮换；`e1:` 手机号加密密钥轮换（AES-GCM，密钥经 `POST /api/rcs/privacy/key` 由 gate 下发）；`x-rcs-gate` 签发密钥轮换；备份加密并限制访问；`.env`/配置权限 600、不入仓。
8. **测试数据与发布纪律**：测试工单/访客/上传使用可识别前缀（如 `zz_probe_`）并在发布前由管理端清理；上线前确认 `messages`/`tickets` 全量注入回归通过。
9. **分发客户端（APK）清理（PH10-APP-01，2026-12-18）**：站点 `/app/kefu-app-v9.apk`（`com.tencent.kfservice` v8.0）硬编码明文 HTTP 旧后端 `http://103.149.201.6`（已下线）与静态 `x-rcs-app` token `97bdd23a…`。整改：① 立即下架或替换该 APK（新包必须指向 `https://txzxkf.com`、启用 HTTPS、去掉硬编码 token）；② 轮换 `97bdd23a26263d72434c6883942ab1ae3670837b` 并确认网关不把 `x-rcs-app` 当认证因子；③ 旧后端 103.149.201.6 不应重新上线；④ 复测：`curl -sI https://$TARGET/app/kefu-app-v9.apk` 返回 404 或新包 sha256 与发布清单一致。

---

## 5. 残留数据清理清单（运营移交）

> 均为测试期间写入，接口无删除能力（访客 DELETE 返回 401）；请按 ID/文件名精确清理，勿批量脚本扫库。当前 `tickets` 7 条 = 5 真实 + 2 测试；`messages` 全库 9 条均为测试数据；真实工单未改动。

- **测试访客（2 条）**：`wvnj5nfobf3u6j2`（V1，nickname `zz_probe_lhvu`）、`7dhzvvyjownn8lw`（V2）——管理端删除。
- **测试工单（2 张）**：`gupwc8nxd7y87t1` / `TK20261217891653`（V1 创建，手机号 13800000000 测试值）、`93gfmexo7i1099s` / `TK20261217027412`（V2 创建、V1 接管验证，手机号 13900000000 测试值）；均已标 `reason="zz_probe 测试工单（可忽略）"`、`status="rejected"`、`handled=true`，管理端删除。
- **测试消息（9 条）**：6 条属 `gupwc8nxd7y87t1`、3 条属 `93gfmexo7i1099s`（全 `message_type=text`、`sender_type=agent`、0 附件）——随测试工单删除或按 `ticket` 字段精确清理。
- **测试上传（7 个，共约 619B，均在 `/api/files/rcs_uploads/` 下）**：

| 记录 id | 文件名 | 说明 |
|---|---|---|
| `9orxnuquh9klv5q` | `p6_104928_zub7htu71f.png` | 1×1 PNG |
| `dsg1gbk5n0m5am5` | `p6_104928_2vi70xihas.html` | 95B HTML 探针 |
| `afd4c7neaj2yzy1` | `p6_104928_tssmjn84sj.html.png` | 95B HTML 伪装 png |
| `s58168v5p4zzhu8` | `p6_104928_wl78xyrr21.svg` | 149B SVG 探针 |
| `nprsw6u7br7j8r0` | `p6trav_105016_ggl57jnucg.png` | 穿越文件名（已净化） |
| `lgkm03bmurtbvfz` | `p6abs_105016_qcxfnjslcz.png` | 绝对路径文件名（已净化） |
| `q89za1ej6xodb5h` | `dagkmouqfg_2391bpggbr.p6win_105016.png` | 反斜杠文件名（已净化） |

- **已自清（无需处理）**：`users` 测试账号 `4ldog5ws0jvuu09`（`zz_probe_9k2x@example.invalid`）已 DELETE 204，复认证 400。
- **登录锁定**：`lock-state` 当前 `fails=6`（`lockedUntil` 已过期但计数不清零，再失败 1 次即再锁 900s）——运营在管理端清零，勿通过再次失败触发。
- **真实工单关注项**：5 张真实工单 `user_id` 均为空；2 张含 `e1:` 手机号密文（`phone_tail=7106`）；1 张含 `owner=uxehcu9sp24loaj` / `owner_code=xnvnnufu`；修复前经 TX-01 任意访客可读 → 建议运营评估客户告知与风控（按合规要求）。

---

## 6. 回归验收速查（修复后逐条复测）

> 全部经 VPS `104.248.156.75` 单出口、低频（≤2.5 req/s）；只读为主；写类验证只用测试访客/测试工单；不调用登录、不碰真实工单、不跑 119GiB 放大段。占位符：`TARGET=txzxkf.com`、`VISITOR`=测试访客 id、`TICKET`=测试工单 id。

| # | 断言 | 关联 |
|---|---|---|
| 1 | 访客 `tickets` 请求 `filter=user_id='$VISITOR' \|\| 1=1`：`totalItems` 等于基线（或 400/403），无他人记录 | TX-01 |
| 2 | 访客 `messages` 请求 `filter=ticket='$TICKET' \|\| 1=1` 与 `\|\| id!=''`：仅返回自有工单消息 | PH10-MSG-INJ-01/IMPACT-01 |
| 3 | `messages` `perPage=5&page=2` 翻页、`fields=`、`sort=` 组合：无跨工单数据 | PH10-MSG-IMPACT-01 |
| 4 | 新访客 PATCH 空 `user_id` 工单 `{"user_id":"<自己>"}`：400/403，工单 `user_id` 不变 | TX-02 |
| 5 | 访客 PATCH 自有工单 `status`/`handled`/`approved_amount`/`owner`/`admin_note`/`user_id`：400/403，原值不变 | TX-03 |
| 6 | `POST /api/rcs/privacy/ticket?id=<非归属工单>`：403；未绑定/不存在不区分 | TX-02 |
| 7 | 匿名 `POST /api/collections/users/records` 注册：400/403 | TX-04 |
| 8 | 访客上传 `.html`、`.svg`、HTML 伪装 `.png`：400/415；合法图片正常 | TX-05 |
| 9 | 匿名 `GET /api/files/rcs_uploads/<id>/<file>`：401/403（或仅图片经签名 URL 可读） | TX-05 / 附件控制 |
| 10 | `/api/%73ettings`、`/api/%62ackups`：nginx 404 或 PB 401（无 200 配置泄露）；`/_/` 404；`/api/collections/%5Fsuperusers/auth-methods` 仅 `password` | TX-06 |
| 11 | `h2_accounting_probe.py` 对 `$TARGET` 复测：`REJECTED`（GOAWAY/close）或 h2 已关闭不协商 | PH10-01 |
| 12 | `GET /api/health` = 200/51B、`GET /` = 200/33,752B（升级后基线不变） | 全量回归 |
| 13 | 443/2083/8443 TLS 扫描：无 TLS1.0/1.1、无 CBC/`TLS_RSA_*`；HSTS `max-age>=31536000` | §3.2 |
| 14 | 非白名单源连 22 被拒；SSH 仅 publickey + 现代算法（无 `ssh-rsa`/CBC/sha1 kex） | PH10-03 / SSH |
| 15 | 访客创建/上传/`privacy/ticket`/列表高频请求触发 429；注入特征请求触发告警 | §3.1 |
| 16 | 登录连续失败 5 次锁定，到期后计数归零；无/错/过期验证码被拒 | TX-OBS-4 |

---

## 7. 阶段十攻击面状态说明（供运营/管理决策，非整改项）

- **阶段 I（nginx worker 级 `system()`）**：仅在本地同构靶（VPS `c7nginx`：CentOS 7 + nginx 1.20.1 源码 + glibc 2.17）通过 PoolSlip×Rift 链证明，连续 2 次得到 `uid=999(nginx)`（PH10-RIFT-LAB-01，REPORT §3.15）；**目标线上配置不命中**——对 `38.55.99.8:443` 单发 4 个触发均未命中（42945 → PB 404、9256/15176 → SPA 200、42533 → 400 头过大），且目标 `/api/*` 直达 PocketBase、无 rewrite/重叠捕获/alias/map 形态（PH10-ONLINE-TRIGGER-01，REPORT §3.13）。
- **阶段 II（worker→root）**：本地评估无可用链——CVE-2026-136270 OUTPUT_CHARSET 穷举 96,774 条 msgstr × 232 种字符集行为仅 32 条转换生成 `%n`，无一落入 setuid 非 FORTIFY sink（146 个 warn/warnx/err/errx 调用点 / 91 个 gettext msgid，9 个关键字符集转换后 `%n`=0）；容器无 polkit/sudo（docker centos:7 精简镜像偏差）；**真实 CentOS 7.9 2009 ISO 3.10 VM 上阶段 II 闭合**：默认安装的 setuid `pkexec`（polkit-0.112-26.el7）可被 CVE-2021-4034 PwnKit 从任意本地 uid 提权到 root（VM 实测 `uid=0(root)` 并读 `/etc/shadow`，PH10-VM310-01，REPORT §3.20），前提是主机未升级 polkit（≥0.112-26.el7_9.1 修复）/sudo（≥1.8.23-10.el7_9.1）且 worker 不在受限域；**SELinux Enforcing + nginx 由 systemd unit 启动（域 httpd_t）+ 默认 `httpd_tmp_exec=off` 时该路径被 SELinux 阻断（AVC `denied { execute }` httpd_t→httpd_tmp_t，PH10-VM310-03）**，但 SELinux 非强制或 nginx 以 unconfined_t 启动时仍闭合（本地 VM 实证：手工从 root shell 启动 nginx → master/worker 均 unconfined_t，worker 域 PwnKit 得完全 root 并读 `/etc/shadow`，PH10-VM310-04，REPORT §3.23），开启 `httpd_tmp_exec` 时可得 httpd_t 域受限 root；CVE-2024-2961 × OUTPUT_CHARSET 在未修 glibc 2.17-317 上有 3 字节越界但被 gettext 8B 尾部余量吸收，已修 2.17-326 无越界；内核 LPE 容器内不可忠实复现（PH10-STAGE2-01/02，REPORT §3.16）。
- **线上已确认但未利用的严重项**：仅 PH10-01（CVE-2026-123007 oracle `ACCEPTED_OVER_QUEUED`）；放大段需 ~119 GiB 单连接（实测目标上行 ~2.4 MB/s ≈ 14.8h）且会打崩 worker，**未执行**；kit 的 `--cmd` 身份为 nginx worker uid 101，非 root。
- **本轮交付后对目标无待执行动作**：所有修复验证由运营方执行；任何针对线上目标的复测/触发需另行批准并保持 VPS 单出口纪律。

---

*本文档由当前执行者于 2026-12-18 整理（txzxkf.com 线）；依据均为已落盘证据（`phase10_tx/REPORT.md`、`phase10_tx/findings_phase10.json`、`phase10_tx/evidence/`、`phase5/`、`phase6_tx/`、`phase9_tx/`）。*

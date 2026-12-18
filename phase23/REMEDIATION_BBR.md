# bbr 线整改建议交付（REMEDIATION_BBR）

> 适用资产：`yjkftzczczc.yjkft.bbroot.com` → `206.187.201.175`（香港 AS401701，bbr 专线）
> 范围：BBR-01 … BBR-33、WS-01 及基础设施观察（phase2–phase23）。tx 线（`txzxkf.com`）不在此文件内。
> 口径：按「先止血、再堵面、后治本」排序；每条给出整改动作与可复测的验收断言。
> 依据：`README.md` §12–§30、各 `phase*/REPORT*.md`、`phase*/findings*.json`、`phase22/TARGET_HOST_PROFILE.md`。

---

## 0. 优先级总览

| 优先级 | 处置时限 | 条目 | 一句话 |
|---|---|---|---|
| **P0 立即止血** | 24h 内 | BBR-25、BBR-07、BBR-27、BBR-10 | 匿名签管理员 JWT / 弱口令 / 重绑定 SSRF / 存储型 XSS 残留 |
| **P1 高危面** | 7 天内 | BBR-01、02、16、19、20、26、24 | 全量匿名遍历、放款客服 token 泄露、活动文档托管 |
| **P2 中低危面** | 30 天内 | BBR-03、04、05、06、08、09、11–14、17、18、21、22、23、29、32、WS-01 | 匿名写/越权读/信息泄露/类型校验 |
| **P3 治本与加固** | 持续 | 基础设施、配置、流程（§4） | 边界不靠 nginx 单点、上传域隔离、EOL 系统升级、密钥与审计 |

---

## 1. P0 立即止血（24 小时内）

### 1.1 BBR-25（严重）`POST /api/auth/verify-second-password` 匿名签发管理员 JWT
- **问题**：对 `hasSecondaryPassword=false` 的账号（含唯一管理员 `kftzc`）仅凭 `account + 任意非空 secondPassword` 即签发完整 7 天 JWT；不要求先通过 `/api/auth/login`，无速率限制。
- **整改**：
  1. 删除该接口"无二级密码直接签发完整 JWT"的分支；无二级密码账号返回 `{needSecondPassword:false}`，由 `/api/auth/login` 单独签发 token。
  2. 二级验证必须绑定第一步登录签发的**一次性 loginTicket**（服务端存 `account+ticket` 绑定、5 分钟过期、单次使用）。
  3. 对该接口加 `账号+IP` 双维度限速与失败锁定，与登录共用风控。
- **配套失效**：递增 `tokenVersion`（当前 4）或轮换 JWT 密钥，使已泄露的 7 天管理员 token 立即失效；审计该接口历史调用中的异常 IP/设备。
- **验收**：匿名调用返回 `401/403`；对无二级密码账号不再返回 token；连续 >N 次失败触发 429/锁定；旧 token 调 `/api/auth/me` 返回 401。

### 1.2 BBR-07（高）客服账号弱口令（`@xk5520` 账号=密码）
- **整改**：禁止口令等于账号、强制复杂度与首次登录改密；同账号/同源失败与成功登录频控与告警；公开订单/会话接口不得返回可登录账号名；缩短 JWT 有效期并保留/自动化设备踢出（`tokenVersion` 吊销）。
- **验收**：`@xk5520/@xk5520` 登录失败；同一账号 5 次失败后锁定/退避；重置后的口令不满足"账号=密码"。

### 1.3 BBR-27（高）SSRF 守卫 DNS 解析 TOCTOU（`caiji/xianyu`、`caiji/jiaoyiyou`、`order/upload-remote-image`）
- **问题**：先 `dns.lookup()` 校验私网、再由 `fetch` 二次解析 → TTL=0 轮换域名（rbndr）可让校验命中公网、连接命中 `127.0.0.1`，实测盲打 22/80/443/3000/3306 并触达内部 Express `:3000`。
- **整改**：
  1. **解析与连接用同一 IP**：自建 `undici.Agent` 的 `lookup` 或 `connect.lookup`，把校验阶段得到的 IP 固定给连接；或直接对 IP 发请求并手工设 `Host`。
  2. 连接建立后校验 `socket.remoteAddress` 是否落入禁止网段，落入即断开。
  3. 出站统一 egress 白名单/独立代理：禁止 `127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`::1`、`fc00::/7`；重定向逐跳校验且限跳数。
  4. `upload-remote-image` 增加内容魔数校验与重编码；`caiji` 增加目标域名白名单与配额。
- **验收**：`rbndr` 域（`<hex>.7f000001.rbndr.us`）反复请求只得到"不允许访问内网地址"或公网结果；无法再观测到 `ECONNREFUSED 127.0.0.1:<port>` / 内部状态码。

### 1.4 BBR-10（高）存储型 XSS 链（`lastMessage` 零转义 + 任意 `agentAccount` 会话可写）
- **问题**：`formatPreviewMessage()` 对会话列表 `lastMessage` 原样 `innerHTML`；匿名 `/api/chat/send` 可写入任意 `agentAccount` 会话 → 管理员上线即执行。已实测在 `kftzc` 名下会话植入 payload（消息 id=32466）。
- **整改**：
  1. `formatPreviewMessage` 输出前统一转义（或改文本节点渲染），仅白名单内联图片/表情标签走受控构造。
  2. `/api/chat/send` 校验 `sessionId` 归属与 `agentAccount` 一致性，禁止匿名向任意客服会话写入。
  3. 页面加 CSP（禁内联脚本/事件属性），降低二次 XSS 影响。
- **清理**：删除/中和 `kftzc` 会话 `pz2026_wbxskft_kftzc` 消息 32466 及收集会话 `pz2026_wbxscol_@xk5520` 相关测试消息（见 §5 残留清单）。
- **验收**：会话预览对 `<img onerror=...>` 显示为纯文本；匿名 send 到他人会话被拒。

---

## 2. P1 高危面（7 天内）

| 编号 | 级别 | 位置 | 整改动作 | 验收 |
|---|---|---|---|---|
| BBR-01 | 高 | `GET /api/chat/image/{id}` | 加鉴权 + 会话归属校验；改随机文件名/签名 URL（带过期）；`/uploads` 禁目录遍历与防盗链 | 匿名/越权返回 401/403；顺序 ID 不可枚举 |
| BBR-02 | 高 | `GET /api/pangxie/detail/{id}`、`/api/panzhi/detail/{id}` | 加鉴权 + 交易双方/客服归属校验；对外分享用不可预测随机 token | 匿名遍历返回 401/403；ID 改为随机 token |
| BBR-16 | 高 | `GET /api/loan-officer/public/by-product` 等 | 不再公开返回 24 位 `token`；改服务端签发、绑定会话与过期的签名凭据；`loan-officer/*` 读写全量校验归属 | 公开接口不再含 token；匿名读/写他人会话 401/403 |
| BBR-19 | 高 | `GET /api/order/{id}`、`/api/order/list`、订单图片直链 | 加鉴权 + `agentAccount` 归属校验（管理员例外）；公开查询另设脱敏只读视图；图片走鉴权/签名 URL | 匿名 `order/1..N` 返回 401/403；图片直链失效 |
| BBR-20 | 高 | `/api/pangxie/detail/*`、`/api/panzhi/detail/*` | 加鉴权 + 当事方/客服归属校验；`productCode`/群链接脱敏；群链接改短期签名 | 匿名遍历失效；非当事方不可见交付码/链接 |
| BBR-26 | 中 | `POST /api/admin/upload` | 黑名单改白名单（图片/文档），服务端按魔数校验并强制重写扩展名；`/uploads` 全域 `Content-Security-Policy: sandbox; default-src 'none'` 或独立无 Cookie 域；非图片加 `Content-Disposition: attachment` | `.xhtml/.shtml` 上传被拒；`/uploads/*` 不再以 `text/html` 同源可执行 |
| BBR-24 | 中 | `POST /api/meeting-app/config`（icon 上传） | 同上：图标白名单 + 魔数 + 重编码为 PNG 并强制 `.png` 文件名；`/uploads/app-icons/` 同上加固 | 任意扩展名/HTML/SVG 上传被拒；旧文件不可执行 |
| BBR-33 | 中 | `POST /api/push/subscribe`（Web Push `endpoint`） | 订阅 endpoint 白名单：仅允许已知推送服务域名（如 `fcm.googleapis.com`、`*.push.apple.com`、`*.mozilla.org` 等）且强制 `https`；拒绝私网/环回/链路本地/元数据地址；按用户限订阅数与频率；VAPID `sub` 去掉个人邮箱 | 任意外部/内网 endpoint 订阅被拒；触发新消息后不再向非推送服务域名发起 POST |

---

## 3. P2 中低危面（30 天内）

### 3.1 未授权读写（匿名面）

| 编号 | 级别 | 位置 | 整改动作 | 验收 |
|---|---|---|---|---|
| BBR-03 | 中 | `GET /api/order/{id}` | 同 BBR-19（鉴权 + 归属） | 匿名 401 |
| BBR-04 | 中 | `POST /api/zagent/avatar` | 强制客服/管理员会话鉴权；`agentAccount` 只从 token 解析，不得缺省回落到 `kftzc`；限制类型/尺寸并重编码 | 匿名上传/清除头像返回 401 |
| BBR-05 | 低 | `GET /api/chat/verify-agent` | 仅返回展示名与在线态；移除 `uid/role/isExpired` 等内部字段；未知账号返回不存在 | 响应不含 role/uid；未知账号不泄露 kftzc |
| BBR-06 | 低 | `POST /api/chat/register-visit` | 限频（IP/设备指纹）、校验来源域名与 `linkId` 有效性；异步聚合 | 高频触发 429；非法 linkId 拒绝 |
| BBR-08 | 中 | `/api/chat/upload-image`、`/api/order/upload-image` 等匿名上传 | 要求登录/归属；大小与频率限制；魔数校验 + 图片重编码；上传域隔离 | 匿名上传 401；改扩展名伪装的 HTML/脚本被拒 |
| BBR-11 | 中 | `POST /api/order/create` | 要求登录并绑定 `agentAccount`；限速与配额；字段白名单 | 匿名创建 401；重复/超量被限 |
| BBR-12 | 低 | `online-status` / `heartbeat` | 鉴权并把 `agentAccount` 绑定到 token 主体 | 匿名写 401；跨账号写 403 |
| BBR-13 | 低 | `chat/read-position` | 要求会话归属/登录；忽略客户端 `userType` | 匿名读写 401；跨会话 403 |
| BBR-14 | 低 | `chat/track-visit` | 限频 + `linkId` 存在性校验 + 按会话去重 | 刷量触发 429；非法 linkId 拒绝 |
| BBR-17 | 低 | `GET /api/chat/session/{key}` | 加归属校验（仅所属客服/管理员）；最小化返回字段（去 `senderIp/deviceInfo`） | 跨客服查询 403 |
| BBR-18 | 低 | `GET /api/meeting/exists` | 仅返回 `exists`；去掉 `status/agentAccount/createdAt` | 响应不含敏感元数据 |
| BBR-22 | 信息/低 | `verify-agent` 未知账号回退 `kftzc` | 未知账号返回 `exists:false/404`；不回退主管理员；剥离 `role/uid` | 未知账号响应不含管理员信息 |

### 3.2 低权 / 业务逻辑

| 编号 | 级别 | 位置 | 整改动作 | 验收 |
|---|---|---|---|---|
| BBR-09 | 低 | `GET /api/chat/image-stats?agentAccount=` | 非管理员只能查本人；或从 token 取 `agentAccount` | 低权跨客服查询 403 |
| BBR-15 | 待验证 | `/api/kakou-card/{check,latest,reset}` | 全量加归属校验（卡扣记录只允许本人/管理员）；如记录含 PII 需脱敏与审计 | 低权/匿名不可读他人卡扣记录 |
| BBR-21 | 低 | `POST /api/meeting/verify` | 每会议 + 每 IP 限速/退避/锁定；密码策略 ≥6 位含字母；`meeting/exists` 去元数据 | 连续错误触发锁定；弱密码不可设 |
| BBR-23 | 低 | `POST /api/chat/send` 的 `sessionKey` | 强制 `typeof === 'string'` 并做格式白名单（`^[A-Za-z0-9_@.\-]+$`）；拒绝对象/数组 | 对象型 sessionKey 返回 400 |
| BBR-29 | 低 | 隐藏 `POST /api/upload` | 删除遗留路由，或限制为管理员；保持白名单与随机文件名 | 低权调用 403/404 |
| BBR-30/31/32 | 信息/低 | `meeting-app/config|generate`、`meeting/create` | 字段类型校验（string 白名单）、config 字段白名单（不接受任意 JSON）、空 body 不建记录；500 统一返回通用文案不暴露 `err.message` | 非字符串/未知字段被拒；错误响应无底层消息 |
| WS-01 | 中 | `/ws/chat` `subscribe(sessionId)` | 订阅前校验会话归属（token 主体=会话 `agentAccount`，或管理员）；匿名 `?sessionId=` 模式取消或只允许只写 | 订阅他人会话被拒/不推流 |

---

## 4. P3 治本与基础设施加固

1. **不要把 nginx 当唯一防线（BBR-28）**：`/api/license*`、`/api/admin/license*` 仅靠 nginx 404 屏蔽，内部 Express `:3000` 仍装配且可经 SSRF 触达（401）。→ 未使用的 license 路由直接下线；保留则加独立鉴权 + 仅内网/白名单来源；Express 只监听 `127.0.0.1` 并加独立访问层。
2. **上传域隔离**：`/uploads` 与主站同源是 BBR-24/26 活动文档 XSS 的放大器 → 独立静态域（无 Cookie、无同源脚本）+ `CSP sandbox` + `nosniff` + `Content-Disposition: attachment`（非图片）；上传文件强制重命名 + 重编码。
3. **网络暴露面收敛**：Node `:3000` 与 MySQL `:3306` 仅绑 `127.0.0.1`；Docker 不暴露 2375/2376，不挂载 `docker.sock` 给应用容器；宿主机防火墙默认拒绝入站，仅放行 22/80/443；SSH 限制来源 IP。
4. **系统与组件升级**：Debian 11 LTS 已于 2026-08-31 结束 → 迁移 Debian 12/13；OpenSSH 8.4p1 改为仅密钥认证（或禁用密码认证）；nginx 升级到受支持分支并隐藏版本；Node/Express 及依赖按 `npm audit` 定期升级（依赖锁文件纳入变更管理）。
5. **密钥与凭据管理**：轮换 JWT 密钥与 `vapid_private_key`（当前以明文存在 settings 且管理员可读）；JWT 缩短有效期 + 刷新机制 + `tokenVersion` 吊销；所有密钥迁出 settings 表/进密钥管理；`.env` 权限 600、不入库不入仓。
6. **鉴权中间件统一化**：所有 `/api/*` 默认要求认证，逐路由显式声明公开白名单（当前大量"匿名可读/可写"源于缺省无鉴权）；管理接口二次校验 `role=admin`；`admin-login-user` 加审计与二次确认。
7. **输入校验与错误处理**：统一 DTO 校验（类型/长度/枚举），全局错误处理只回通用文案 + 请求 ID，日志留 `err.stack` 不返客户端（BBR-32）。
8. **风控与审计**：登录/二级验证/会议验证/发消息/上传/采集 全量限速；对 `verify-second-password`、`admin-login-user`、批量枚举（连续 ID 请求）建立告警；保留 90 天访问日志便于溯源。
9. **代码与部署基线**：上线前对 `child_process`/模板渲染/路径拼接做静态审计（工具已备：`phase21/source_audit.sh` + `phase21/STATIC_AUDIT_PLAYBOOK.md`）；meeting-app 打包功能在环境就绪前保持硬关闭，就绪后必须把 `appName/version/origin` 等字段从 shell 拼接改为参数数组（`spawn(cmd, [args])`）并做白名单校验。

---

## 5. 残留数据清理清单（运营移交）

> 均为测试期间写入，接口无删除能力；按 ID/文件名精确清理，勿批量脚本扫库。

- **上传文件**：`/uploads/common/`、`/uploads/app-icons/`、`/uploads/avatars/`、`/uploads/image/` 累计约 50+ 个测试文件（含 2 个活动文档 `1797518828300-ce173aed…xhtml`、`1797518831713-7dc4d57b…shtml`、phase14 的 `.html/.svg/.php`、phase17 4 个 `.txt`、phase19 17 个白名单类型文件）；明细见各 `REPORT_p*.md` 与 `evidence/p*cleanup*.json`。
- **订单**：`id=713`（测试标记，不可改删）；phase16 充值订单 2/3（failed）、4（success，余额已回滚 1314451）。
- **会议/配置**：meeting id=5 已结束并覆写；id 7–12 已结束；meeting-app 配置记录 `zzbuwi95jrvf` 等残留（无删除接口）；phase16 测试 domain id=4 已解绑。
- **会话/消息**：kftzc 会话 `pz2026_wbxskft_kftzc` 的 XSS payload 消息 32466、测试消息 32713/32715；`[object Object]` 会话消息 33290；收集会话 read-position 32465；`track-visit linkId=999999` 1 条；`@xk5520` 名下测试会话若干。
- **settings**：新增默认键 `storage_type=local`、`oss_*=""`、`huobi_*=""`、`telegram_*=""`、`custom_admin_path=""`（已恢复基线）；push 订阅 id 34（`https://example.invalid/pp`）建议清除。
- **账号/设备**：`@xk5520` 各轮登录设备已踢；建议复核 `kftzc` 设备表并清理异常代理出口设备记录（如 id=113）。

---

## 6. 回归验收速查（修复后逐条复测）

| # | 断言 | 关联 |
|---|---|---|
| 1 | 匿名 `POST /api/auth/verify-second-password {"account":"kftzc","secondPassword":"000000"}` → 401/403，无 token | BBR-25 |
| 2 | 旧管理员 token → `/api/auth/me` 401 | BBR-25 |
| 3 | `rbndr` 域反复打 `caiji/xianyu`、`upload-remote-image` 只回"不允许访问内网地址"或公网结果，无内部状态码/`ECONNREFUSED 127.0.0.1` | BBR-27 |
| 4 | `.xhtml/.shtml/.html/.svg` 在 `admin/upload`、`meeting-app/config icon`、`/api/upload` 全部被拒；`/uploads/*` 响应带 `nosniff` + 沙箱 CSP/attachment | BBR-24/26 |
| 5 | 匿名 `chat/image/1..N`、`order/1..N`、`pangxie/detail/1..N`、`panzhi/detail/1..N` 全部 401/403 | BBR-01/02/03/19/20 |
| 6 | 匿名 `chat/send`、`order/create`、`online-status`、`read-position`、`track-visit`、`register-visit` 全部 401 | BBR-06/11/12/13/14 |
| 7 | 低权 `loan-officer/public/by-product` 不再返回 token；跨客服 `chat/session/<key>`、`image-stats` 403 | BBR-16/17/09 |
| 8 | 对象型 `sessionKey`/`meetingId`/`password` 返回 400；500 响应不含底层 `err.message` | BBR-23/30/31/32 |
| 9 | WS 匿名/低权 `subscribe(他人 sessionId)` 被拒或不推流 | WS-01 |
| 10 | 登录/二级验证/会议验证/发消息 连续超阈值触发 429/锁定 | BBR-21/25/07 |
| 11 | 内网 `:3000` 外部不可达；`/api/license*` 下线或独立鉴权；`:3306` 仅回环 | BBR-28 + §4.3 |
| 12 | 会话列表预览对 `<img onerror=...>` 仅显示转义文本 | BBR-10 |
| 13 | `POST /api/push/subscribe` 提交 `https://webhook.site/<x>` 或 `http://<任意IP>/` 被拒；触发新消息后仅向白名单推送域名发 POST | BBR-33 |

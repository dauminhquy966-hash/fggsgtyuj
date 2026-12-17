# 阶段三报告：登录点测试（Q05）+ BBR-01 规模确认 + 低权账户复核（Q22/Q06）

- 日期：2026-12-17
- 指南：`pentest-stuck-qna`（只读，未改动）Q05 登录点 / Q22 第三步与第五步 / Q06 低权初查
- 出口：`txzxkf.com` = VPS `104.248.156.75`；`yjkftzczczc.yjkft.bbroot.com` = 本地 Clash `127.0.0.1:7897`（出口 `168.144.131.3`，VPS 出口仍被封）
- 产物：`recon_20261217/phase3/`（脚本、原始 JSON/CSV、`evidence/`、`findings_phase3.json`）

---

## 1. 摘要

| 项 | txzxkf.com (38.55.99.8) | yjkftzczczc.yjkft.bbroot.com (206.187.201.175) |
|---|---|---|
| 登录入口 | `/mgr-k7v3q9x2tn8w` → `POST /api/rcs/login-salt` → `POST /api/rcs/login-submit` | `POST /api/auth/login` |
| 口令校验 | 客户端 `PBKDF2-SHA256` 250,000 轮 + 随机 salt，摘要 `pbkdf2$sha256$250000$<salt>$<b64(dk)>` | 明文 JSON `{account,password,deviceInfo}`，签发 HS256 JWT（7 天） |
| 防爆破 | **全局锁定**：5 次失败 → 锁 900 秒；锁到期后 `fails` 不清零，再失败 1 次即再锁 900 秒；不按用户名/来源 IP 隔离 | **按来源 IP 限速**：`RateLimit-Policy: 20;w=900`（20 次 / 15 分钟）；无验证码、无锁定提示、无二级密码 |
| 用户名枚举 | 无（salt/lock-state 对存在与不存在账号响应一致） | 无（成功/失败与存在/不存在账号都返回 `{"code":2,"msg":"账号或密码错误"}`） |
| 本轮凭据尝试 | 4 次（`admin/123456`、`admin/admin123`、`admin/admin`、`admin/12345678`）全部失败 | 30 次（29 失败 + **1 命中**） |
| 结论 | 不具备弱口令/爆破条件；注意：测试触发了全局锁定 | **弱口令命中：`@xk5520` / `@xk5520`（账号=密码）**，已拿到 `role=user` 的有效 JWT |

**主发现（新增）**

1. **BBR-07（高）**：用匿名订单接口（BBR-03）泄露的客服账号 `@xk5520` 作为账号、同值作为密码，`POST /api/auth/login` 一次成功，签发 7 天有效 JWT（`role=user`，`uid=23449281-6ec4-4cf5-ab8e-39b378abfb42`）。带 token 可读该账号 24 条订单、9 个客服会话（含 `sessionKey`、客户昵称、`senderIp`、设备信息）、设备记录、专员记录等。
2. **BBR-01 规模更新**：`/api/chat/image/{id}` 有效 ID 为 **1–3093**（3094 起 404），约 **3,093 张**聊天图片可匿名下载（256 字节 Range 抽样 14 个点 + 二分边界，未批量下载）。
3. **低权账户越权复核（Q22 第五步 / Q06 初查）**：81 个只读 GET 带有效 token 重放；6 个管理面 GET 全部 403；`?agentAccount=kftzc` 跨客服查询 403；`/api/chat/session/{id}` 任意 id 均"会话不存在"；**未发现管理面越权或跨账号 IDOR**；JWT secret 离线字典 4,700 候选未命中。

**清理**：测试登录新增的设备 `id=103` 已 `POST /api/auth/devices/103/kick` 踢出，token 复查返回 401（已失效）。

---

## 2. txzxkf.com 登录点（Q05）

### 2.1 流程还原（`phase2/js/tx_index-CPFBfXs3.js`）

```text
1) POST /api/rcs/login-salt   header: x-rcs-u: <username>
   -> {"ok":true,"algo":"pbkdf2","iterations":250000,"salt":"<16字节 base64 去填充>"}
2) digest = "pbkdf2$sha256$250000$<salt>$" + base64(PBKDF2-HMAC-SHA256(password, b64decode(salt), 250000, 32))
3) POST /api/rcs/login-submit header: x-rcs-u / x-rcs-digest
   成功: 200 {"ok":true,"gate":"...","exp":...,"admin":{"id","username","role"}}
   失败: 401 {"fails":n,"lockedUntil":毫秒,"message":"账号或密码不正确"}
4) POST /api/rcs/lock-state   header: x-rcs-u（可选）
   -> {"enabled":true,"fails":n,"lockedUntil":毫秒}
```

### 2.2 实测结果

| 时间 (UTC) | 请求 | 结果 |
|---|---|---|
| 09:00 前 | 基线 `lock-state`（VPS 出口） | `{"enabled":true,"fails":2,"lockedUntil":0}`（含 phase2 的空提交探测累计） |
| 09:00 | `lock-state` 带 `x-rcs-u: admin/kftzc/xk5520/zz_nouser_9x2k` | 四个名字返回值完全相同（fails=2）→ 无用户名枚举，计数与用户名无关 |
| 09:01:2x | `admin/123456` | 401 `fails=3, lockedUntil=0` |
| 09:01:3x | `admin/admin123` | 401 `fails=4, lockedUntil=0` |
| 09:01:4x | `admin/admin` | 401 `fails=5, lockedUntil=1797498992594`（= 09:16:32 UTC，**锁 900 秒**） |
| 09:03 | 从另一出口 `123.88.240.169` 只读 `lock-state` | 仍为 `fails=5, lockedUntil=1797498992594` → **锁定状态不按来源 IP 隔离** |
| 09:16:39 | 锁到期后第 1 次尝试 `admin/12345678` | 401 `fails=6, lockedUntil=1797499900068`（= 09:31:40 UTC）→ **到期后 fails 未清零，下一次失败立即再锁 15 分钟** |

证据：`tx_login_attempts.json`、`tx_login_attempts_2.json`、`evidence/tx_lock_state_evidence.json`。

### 2.3 结论与副作用

- 保护有效：口令不弱、PBKDF2 250k、全局 5 次/15 分钟且失败累计不清零；**不具备弱口令爆破条件**（按 Q05 三个条件，不满足"没有锁定/限速"）。
- **副作用**：本轮失败导致 tx 管理端登录在 09:01–09:16 UTC 与 09:16–09:31 UTC 两段被全局锁定（第二次是本轮测试触发，运营方同期无法登录管理端）。**不要再尝试**，如需等待解锁时间为 2026-12-17 17:31:40 (+8)。

---

## 3. bbr 登录点与弱口令命中（Q05）

### 3.1 接口行为

- `POST /api/auth/login`，JSON：`{"account":"...","password":"...","deviceInfo":"..."}`；JS 中无验证码逻辑，无二级密码（命中账号 `/api/auth/me` 返回 `hasSecondaryPassword:false`）。
- 失败响应统一：HTTP 200 `{"code":2,"msg":"账号或密码错误","data":null}`（对不存在账号 `zz_nouser_9x2k` 与存在账号一致）→ 无用户名枚举。
- 服务端限速响应头（每次递减）：`RateLimit-Policy: 20;w=900`、`RateLimit-Limit: 20`、`RateLimit-Remaining: n`、`RateLimit-Reset: 秒`（按来源 IP）。
- 脚本 `bbr_login_probe.py` 读取 `RateLimit-Remaining`，≤2 即停；每次尝试间隔 1.5 s。

### 3.2 尝试记录（共 30 次凭据尝试 + 2 次结构探测）

| 批次 | 文件 | 次数 | 账号:密码 | 结果 |
|---|---|---|---|---|
| 结构探测 | — | 2 | `zz_nouser_9x2k` 错误口令 | 确认 `code=2` 与限速头 |
| 批次 1 | `bbr_login_attempts.json` | 10 | `kftzc:{kftzc,123456,kftzc123,12345678}`、`admin:{123456,admin123,admin,admin888}`、`xk5520:{123456,xk5520}` | 全失败；Remaining 20→8 |
| 批次 2 | `bbr_login_attempts_2.json` | 6 | `admin:{123456789,88888888}`、`kftzc:{123456789,888888,kftzc888}`、`yuji:123456` | 全失败；Remaining →2（触发脚本停止） |
| 等待窗口重置（约 09:15:16 UTC）后批次 3 | `bbr_login_attempts_3.json` | 10 | 前 9 次 `kftzc:{123123,kftzc520,kftzc@123,111111}`、`admin:{1234567,admin@123,123qwe,520520}`、`@xk5520:123456` 失败；第 10 次 **`@xk5520:@xk5520` 命中** | **HTTP 200 `code=0`**；Remaining 19→10 |
| 批次 4（命中后验证同类模式） | `bbr_login_attempts_4.json` | 4 | `@kftzc:@kftzc`、`zckft:zckft`、`@kf:@kf`、`@kefu:@kefu` | 全失败；Remaining 9→6 |

### 3.3 命中响应（`evidence/bbr_login_hit_masked.json`）

```json
{"code":0,"msg":"success","data":{
  "account":"@xk5520","role":"user","balance":0,"expireDays":38,
  "token":"<JWT HS256，253 字符，此处脱敏>","isExpired":false,"canUseChat":true
}}
```

JWT 解码（`header.payload`）：

```json
{"alg":"HS256","typ":"JWT"}
{"role":"user","tokenVersion":0,"sub":"@xk5520","isGuest":false,
 "deviceId":103,"iat":1797498936,"exp":1798103736,"iss":"YujiWeb"}
```

- 有效期 7 天（`exp = iat + 604800`）；`role=user`；`deviceId=103`。
- `GET /api/auth/me`（带 token）：`account=@xk5520`、`role=user`、`uid=23449281-6ec4-4cf5-ab8e-39b378abfb42`、`expireDays=38`、`hasSecondaryPassword=false`。
- `GET /api/auth/devices`：`id=103`（本次测试设备，`168.144.131.3`，2026-12-17 17:15:36）+ `id=25`（既有设备，`Safari on macOS`，`182.131.61.238`，最后活跃 2026-12-11 11:03:58）。

---

## 4. 低权账户功能面与越权复核（Q22 第五步 / Q06 初查）

脚本：`auth_probe.py`；输入 `requests_bbr_auth_get.tsv`（81 个去重只读 GET，来自 phase2 的只读清单 + 换方法清单），每条带 `Authorization: Bearer <token>`，与 phase2 无凭据基线对比；速率 2.5 req/s。

### 4.1 汇总

| 判定 | 数量 | 说明 |
|---|---|---|
| 鉴权通过(需读内容) | 30 | 无凭据 401 → 带 token 200，内容均为当前账号自身数据 |
| 公开(前后一致) | 30 | 无凭据/有凭据均 200 |
| 鉴权拒绝 | 6 | 管理面 GET 全部 403 `{"code":403,"msg":"无权限访问，仅管理员可操作"}` |
| 404 | 12 | 路由/资源不存在（如 `/api/auth/devices/1`、`/api/chat/mark-read`、`/api/license/info` 等） |
| P1 低权命中管理面(误报复核) | 3 | `/api/announcement/active`（公开）、`/api/announcement/list`（仅 1 条合规声明）、`/api/domain/list`（`systemDomain` + 空 data）——均非管理面数据 |

**6 个 403 的管理面 GET**：`/api/admin/monitoring/dashboard`、`/api/admin/users/my-permissions`、`/api/cardkey/list`、`/api/channel/admin/all`、`/api/recharge/admin/list`、`/api/registerkey/list`。

### 4.2 该账号可读到的自身数据（带 token，均为只读）

| 接口 | 结果摘要 |
|---|---|
| `GET /api/order/list` | 24 条订单（id `1–6,9–14,17,18,22–27,29,30,33,66`），`agentAccount` 全为 `@xk5520` |
| `GET /api/chat/sessions` | 9 个会话，全部 `agentAccount=@xk5520`；含 `sessionKey`、`customerName`、`senderIp`、`deviceInfo`、`lastMessageTime`（例：id 2793 `pzgroup_pzgroup_edfhmtaa_@xk5520_2QN7F5` / `222.215.25.63`；id 661 `pz2026_yeqea4sw_@xk5520` / `182.131.61.238`） |
| `GET /api/chat/messages?sessionId=<own sessionKey>&viewerType=agent` | 会话 2793、661 返回 `data: []`（无消息） |
| `GET /api/auth/devices`、`/devices/history` | 2 台设备；history 含 `userId: 22`、`ip`、`online` 等 |
| `GET /api/loan-officer` | 1 条记录：`officerName=螃蟹`、`productId=9`、`token=pdE5CUeOopW97YuLBIABFgRB`、`expiresAt=2026-12-01T12:36:34`（已过期） |
| `GET /api/user/api-links/available` | 1 条付费 API 链接（id 1826，price 20，purchaseCount 9，小红书链接） |
| `GET /api/chat/image-stats` | `{"totalCount":7,"existCount":7,"totalSize":903161}`（该账号维度） |
| `GET /api/renew/user-info` | `balance=0, expireDays=38, renewals=[]` |
| `GET /api/auth/second-password-status` | `hasSecondPassword=false, enabled=false` |

### 4.3 越权/IDOR 定向测试

| 测试 | 结果 |
|---|---|
| `GET /api/order/list?agentAccount=kftzc` | **403** `{"code":403,"msg":"无权查看其他客服的订单"}` |
| `GET /api/chat/sessions?agentAccount=kftzc` | **403** `{"code":403,"msg":"无权查看其他客服的会话"}` |
| `GET /api/chat/session/{2793,661,2792,2794,100,500,1000,1500,2000,2500,2700,2800}` | 全部 200 `{"code":1,"msg":"会话不存在"}`（含本账号会话 id，说明该路由参数不是数字 id 或不接受此类访问） |
| JWT HS256 secret 离线字典 | 4,700 个候选（yuji/yujiweb/yujikeji/kftzc/xk5520/txzxkf/通用弱 secret + 年份/数字/符号后缀）**未命中**（`evidence/jwt_secret_test.json`） |

### 4.4 未测（避免副作用）

- 未用有效 token 重放 109 个写/管理 POST（`/api/admin/*`、`/api/cardkey/*`、`/api/auth/*` 写接口、`/api/order/create`、`/api/chat/send` 等）。
- 未测 `/api/order/upload-remote-image`、`/api/order/upload-image`、`/api/auth/avatar/upload`、`/api/chat/upload-image`（上传/SSRF 面）。
- 未测 `/api/user/api-links/purchase/{id}` 等交易接口。

---

## 5. BBR-01 规模确认（只读，Range 256 字节）

脚本：`bbr_image_scale.py`（每条 `Range: bytes=0-255`，间隔 0.6 s）+ 二分边界脚本。

| 抽样 id | 状态 | 备注 |
|---|---|---|
| 1, 2, 3, 10, 50, 100, 200, 500, 1000, 2000, 2500, 3000, 3062, 3093 | 206 `image/jpeg` | `Content-Range: bytes 0-255/<总大小>`；抽样总大小 15,309–229,454 字节；magic `ffd8ffe0` |
| 3094, 3125, 3187, 3218, 3234, 3242, 3246, 3248, 3250, 3500, 4000, 4500, 4800, 4900, 4999, 5000, 10000, 20000, 50000 | 404 | `{"code":404,"msg":"图片不存在","data":null}` |

**边界：最大有效 ID = 3093，3094 起不存在 → 约 3,093 张图片可被匿名按序下载。** 只发送了 256 字节的 Range 请求，未批量下载整图。

证据：`evidence/bbr_image_scale*.json`、`evidence/bbr_image_boundary.json`。

---

## 6. 副作用与清理

| 目标 | 副作用 | 清理/状态 |
|---|---|---|
| txzxkf.com | 4 次登录失败使 `fails` 2→6；管理端登录被全局锁定 09:01–09:16 UTC，09:16:39 再锁至 09:31:40 UTC | 无法人工清零；已停止尝试。**不要再打登录接口** |
| bbr | 账号 `@xk5520` 新增设备记录 `id=103`（Clash 出口 IP `168.144.131.3`） | 已 `POST /api/auth/devices/103/kick` → `{"code":0,"msg":"设备已踢出，该设备需要重新登录"}`；带原 token 复查 `/api/auth/me` = **401** `{"code":401,"msg":"用户不存在或 token 已失效，请重新登录"}`。设备历史记录仍保留在账号下 |
| bbr 登录限速 | 本窗口（约 09:15–09:30 UTC）已用 14 次/20 次（Remaining=6） | 停止请求 |
| 文件 | `token_bbr_xk5520.txt` 内 token 已失效 | 仅留作证据 |

---

## 7. 下一步（按 Q06 / Q04 优先级）

1. **Q06 写/出网/执行面**（需要再次登录 @xk5520 获取新 token，或用已有证据决定是否继续）：
   - `POST /api/order/upload-remote-image`（重点：出网/SSRF）
   - `POST /api/order/upload-image`、`/api/auth/avatar/upload`、`/api/chat/upload-image`（上传、类型/路径校验）
   - `POST /api/custom-anti-red/add`、`POST /api/user/api-links/purchase/{id}`、`/api/meeting/create`（业务逻辑/越权）
2. **IDOR 深挖（带有效 token）**：`/api/chat/messages?sessionId=<他人 sessionKey>`（需要样本）、`/api/auth/devices/{id}/kick|blacklist`（测他人设备 id）、`/api/user/api-links/{id}` 相关写接口。
3. **弱口令模式扩散**：在限速窗口重置后（20 次/15 分钟）仅试已知/公开账号的"账号=密码"模式；`@kftzc`、`zckft`、`@kf`、`@kefu` 已失败。
4. **tx**：本时间盒内不再尝试登录；后续如需测试只在 09:31:40 UTC 之后、且接受"再失败 1 次即再锁 15 分钟"的代价。
5. **整改建议输出**（给运营方）：BBR-07 弱口令与口令策略、BBR-01 图片鉴权、BBR-02/03/05/06 未授权接口、bbr 登录告警；tx 全局锁定建议改为来源+账号维度以免被人恶意锁死管理员登录。

---

## 8. 文件清单

| 文件 | 说明 |
|---|---|
| `tx_login_probe.py` | tx RCS 登录探测（salt→PBKDF2→submit，读 lock-state，锁定即停） |
| `bbr_login_probe.py` | bbr 登录探测（感知 RateLimit-* 响应头，≤2 即停） |
| `bbr_image_scale.py` | BBR-01 Range 抽样 |
| `auth_probe.py` | 低权 token 只读重放与基线对比 |
| `requests_bbr_auth_get.tsv` | 81 个只读 GET 清单 |
| `bbr_login_attempts*.json` | 4 个批次共 30 条尝试记录 |
| `tx_login_attempts*.json` | 2 个批次共 4 条尝试记录 |
| `auth_probe_bbr.csv` / `.json` | 81 条带 token 复核结果 |
| `findings_phase3.json` | 阶段三结构化发现（BBR-07、BBR-01 更新、观察、负面结果、限制、下一步） |
| `evidence/` | 登录命中脱敏证据、8 份带 token 响应样本、图片边界、JWT 字典测试、tx 锁定证据 |
| `token_bbr_xk5520.txt` | 已吊销的测试 token（仅存证） |

# 阶段十二（bbr 专线）：会议鉴权/限速 + 权限边界复测 + 别名回退泄露（BBR-21 / BBR-22）

> 目标：`https://yjkftzczczc.yjkft.bbroot.com`
> 出口：全部请求经 Clash `127.0.0.1:7897`（出口 IP `168.144.131.3`），未使用本机 IP。
> 基线身份：`@xk5520`（role=user），本轮登录 1 次成功（device 110，已踢、`/api/auth/me` 401，RateLimit 剩 18/20）。
> 测试串：`p12n9htvz`（payment 自建单，已删）、`4931`（自建会议密码，会议 `xc9swbvw7amg` 已结束）。

---

## 1. BBR-21（低）会议接口：密码可在线爆破 + 匿名元数据回显

- **`POST /api/meeting/verify` 无限速**：用 `@xk5520` 自建会议 `xc9swbvw7amg`（密码 `4931`），匿名连续 8 次错误密码（间隔约 0.4s），全部 HTTP 200 `{"code":1,"msg":"会议密码错误"}`，无 429、无验证码、无锁定；第 9 次正确密码立即 `code:0 验证通过`。
- **密码策略弱**：前端 bundle 校验为 `/^\d{1,8}$/`（1–8 位纯数字），配合无限速 → 若 meetingId 可得，密码可在线枚举（常见 4–6 位；上限 1e8）。
- **meetingId 不可枚举但会泄露**：自建返回 12 位随机串（`xc9swbvw7amg`）；匿名 `GET /api/meeting/exists?meetingId=` 返回 `exists/status/hasPassword/title/agentAccount/createdAt`（延续 BBR-18），可作存在性 oracle。
- **匿名 `POST /api/meeting/end` / `POST /api/meeting/create`** → 401「未提供认证 token，请先登录」（需登录）；自建会议 `meeting/end` 带 token 成功结束，复查 `exists=true, status=ended`。
- **建议**：`meeting/verify` 加失败计数/IP+会议维度限速与指数退避；密码强制 ≥6 位并允许字母；`meeting/exists` 取消 `agentAccount/title` 回显。

## 2. BBR-22（信息/低）`/api/chat/verify-agent` 未知账号回退到管理员 kftzc

- 匿名 `GET /api/chat/verify-agent?agentAccount=<任意不存在值>`（实测 `zzz_no_such_9x`、`admin`、`administrator`、`root`、`kftzc2`、`sb250`、`@kftcb`、`Luz`、`xm2` 等 11 个）**全部返回同一管理员记录**：
  `{"exists":true,"account":"kftzc","agentAccount":"kftzc","uid":"95c9bae6-…","role":"admin","canUseChat":true,"isExpired":false,"isOnline":false}`。
- 对照：真实存在的 `@xk5520/tt11/mi/hz/xtbb989/yu/yuu/bbnb886/keke1/nsyw` 正常返回各自 `role=user` 记录；`kftzc` 返回 `role=admin`。
- 影响：未授权即可确认主管理员账号 `kftzc`、uid 哈希与角色（枚举/定位管理员），并暴露“任意不存在的 agentAccount 都落到默认客服（管理员）”的逻辑怪癖；BBR-19 中出现的 `@kftcb/sb250/Luz/xm2` 均为不存在的账号名（订单里的 `agentAccount` 自由字符串），并非独立管理员。
- **建议**：未知账号返回 `exists:false`/404，不要回退到主客服；响应去掉 `role/uid`。

## 3. 本轮阴性（复测/新测）

- **支付接口**：`@xk5520` 自建支付记录 id=12（`orderNumber=p12n9htvz`，0.01）→ 匿名 `GET /api/payment/order/<no>`、`PUT /api/payment/update/<no>`、`DELETE /api/payment/delete/<no>` 全部 **401**；token `DELETE /api/payment/delete/p12n9htvz` 成功，`payment/list` 复查为空。
- **kakou-card**：匿名 `POST /api/kakou-card/submit`（空/伪造字段）→ **401**；`check/latest/<guess>` 匿名 401。
- **`/api/chat/poll`**：匿名带 `sessionId=pz2026_wbxskft_kftzc&lastId=0` 直接回显全部消息（含 msg 32466 XSS payload）→ 属已知“匿名可读会话消息”同一问题，再次确认无需登录。
- **SQL/类型注入**：`/api/order/1'`、`1'''`、`1 OR 1=1`、`-1/0/大数` 均 `订单不存在`；`/api/pangxie/detail/1'`、`/api/panzhi/detail/1'` 均业务“不存在”；`/api/order/1.0` 被 `parseInt` 规整为 id=1 正常返回（类型宽松非注入）；无 SQL 报错/延时回显。`/api/chat/session/<key>'` 401。
- **`/api/settings/public/custom_admin_path`** 匿名 200 `data:null`（未配置隐藏后台路径）。
- **`/api/auth/devices`**：匿名 401；带 token 仅返回本账号 2 台设备（本轮 device 110 `168.144.131.3` + 历史 device 25 `Safari on macOS`/`182.131.61.238`，最后活跃 12-11），未见他人数据。
- **上传/SSRF**：phase4 已实测匿名可传但响应 `image/png + nosniff` 不成 XSS、私网 SSRF 被拦，本轮未重复。

## 4. BBR-16 暴露面定量（匿名只读）

- 重新匿名拉取 4 个活跃放款客服 token（productId 114→id18 nsyw、79→id12 bbnb886、94→id13 keke1、54→id8 yu）：各自 `sessions?token=` 仅 1 条 `officer-<id>-default` 会话，`messages?token=&sessionId=` 当前均返回 **0 条**（未取任何消息正文）。
- 说明 token 泄露与冒充能力仍在（BBR-16），但此刻这些默认会话无客户消息。

## 5. 副作用与清理

- 写入：payment 记录 1 条（id=12，已用 token 删除、复查列表为空）；meeting 1 场（id=3 / `xc9swbvw7amg`，已 end，status=ended）；其余全部只读。
- 登录：1 次成功（device 110，RateLimit 剩 18/20）；已 `POST /api/auth/devices/110/kick`，`/api/auth/me` 401。
- `kftzc` 仍离线；`monitor_collector.py 7200` 运行中（仅状态变化写日志，无新行表示仍 offline、收集会话仍 1 条）。

## 6. 证据文件

- `phase12/evidence/p12_auth_probe.json`（auth/me、devices、payment 全流程、renew/user-info、api-links/purchased、order/list）
- `phase12/evidence/p12_anon2.json`（SQLi 风格探针 + meeting 匿名 401）
- `phase12/evidence/p12_meeting.json`（会议创建/8 次错密/正确验证/结束）
- `phase12/evidence/p12_verify_alias.json`（verify-agent 11 个未知/错名全部回退 kftzc admin）
- `phase12/evidence/p12_lo_exposure.json`（4 个活跃放款客服会话/消息计数）
- `phase12/evidence/p12_kick.json`、`phase12/login_p12.json`、`phase12/token_p12.txt`（已失效）
- 脚本：`phase12/p12_auth_probe.py`、`p12_meeting.py`、`p12_lo_exposure.py`

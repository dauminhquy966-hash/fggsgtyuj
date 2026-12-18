# 阶段二十九（bbr 专线）：未测端点扫描 #1 — public settings 任意键读 / auth 写接口 / renew purchase

- 日期：2026-12-18 18:08–18:11（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）；出口 Clash `http://127.0.0.1:7897`；单线程间隔 1.3s
- 请求：28 次（settings 快照 2 + public 11 + auth 10 + renew/purchase 4 + 清理复核 1）
- 前置：bundle 路径 vs 历史报告对比，24 个从未提及端点（phase29/30 覆盖）

## 结果（全部阴性）

| 探测 | 结果 | 判定 |
|---|---|---|
| `GET /api/settings/public/<key>`（匿名，11 键） | `vapid_public_key` 87 字符、`enable_guest`、`site_name`、`custom_admin_path`（空）返回；`vapid_private_key` / `huobi_secret_key` / `ai_api_key` / `telegram_bot_token` / `storage_type` / `oss_secret_key` / `guest_permissions:@xk5520` → `data:null` | 白名单过滤生效，**无任意键读取、无私钥泄露** |
| `POST /api/auth/set-second-password {}`（匿名/低权） | 匿名 401；低权 200 `二级密码已关闭` `{enabled:false}`（@xk5520 本就未设置，无状态变化） | 正常 |
| `POST /api/auth/change-password {}`（匿名/低权） | 匿名 401；低权 200 `原密码和新密码不能为空` | 正常 |
| `POST /api/auth/set-guest-password {}`（匿名/低权） | 匿名 401；低权 200 `密码不能为空` | 按本人账号处理 |
| `POST /api/auth/guest-permissions {}`（匿名/低权） | 匿名 401；低权 200 `访客权限已保存`；**admin settings 前后对比 0 键变化**（写入的是 `guest_permissions:@xk5520` 本人键，值未变） | 按账号隔离，无全局越权 |
| `POST /api/auth/check-second-password {}`（匿名/低权） | 匿名 401；低权 200 `code:10 未设置二级密码` | 正常 |
| `POST /api/renew/purchase`（低权，balance=0） | `{packageId:"half_month"}` / `+price:0,amount:0,days:9999` / `price:-888` → `余额不足，请先充值`；对象型 packageId → `续费套餐不存在` | 价格取服务端套餐表，无篡改 |

- settings 前后对比：`settings_changed = []`（无写入副作用）。
- 证据：`phase29/evidence/p29_sweep_20261218_180948.json`。

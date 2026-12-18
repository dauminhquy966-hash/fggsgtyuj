# 阶段二十五（bbr 专线）：无源码黑盒续挖 — 方法/参数/归属三维度复核（全阴性，攻击面收敛）

- 日期：2026-12-18 15:02–15:15（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`，全程单线程、间隔 ≥1.2s
- 凭据：`kftzc` 管理员 token；低权 `@xk5520` token
- 前置：`phase24/REPORT_p24.md`（BBR-35、披露后未修复）
- 本轮请求：约 200 次（renew 12、方法枚举 96、角色复核 30、低权读 6、跨账号 12、chat 跨账号 16、杂项 3、SVG 2、穿越 15、devices 8、dashboard 2）

---

## 0. 结论

**本轮没有发现新的可利用漏洞。** 在已知攻击面上做了三个此前未覆盖的维度，结果全部为阴性：

1. **参数篡改（mass assignment / 类型混淆）**：隐藏续费路由 `POST /api/user/renew` 价格与天数只取服务端套餐表，低权余额 0 时一律「余额不足，请先充值」。
2. **HTTP 方法维度**：PUT/DELETE/PATCH × 32 前缀 × id=999999 共 96 条，9 条命中全部是 bundle 已知参数路由，无新增隐藏写路由。
3. **归属/角色校验**：用自建测试对象（admin 名下 payment/anti-red/card/合成会话）让低权 token 去改/删，全部被 403 或按账号过滤拦截；`/api/chat/pinned` 的 `agentAccount` 参数被忽略。

另测：`upload-remote-image` 拒绝 `image/svg+xml`；`/api/files/<name>` 直读无穿越；nginx `/uploads../`、`%2e%2e`、`/.env` 等 15 条穿越全 404/400；低权读 `/api/settings`、`/api/admin/users/my-permissions` 均 403；`/api/auth/devices/:id` 删除按本人。

**对「无源码拿 root」的判断**：现有黑盒面已被前 25 轮基本打穿，剩余能改变结论的只有两类输入 —— ① 一个新的「能带 `Authorization` 或可控 body/Content-Type 的 SSRF 入口」；② 授权方源码/运行态快照。二者当前都不具备，继续在同一表面堆请求的边际收益已接近 0。

---

## 1. 续费隐藏路由参数探测（阴性）

| 请求（低权，balance=0） | 响应 |
|---|---|
| `GET /api/renew/packages` | 3 档：half_month 45/15d、one_month 90/30d、one_year 888/365d |
| `POST /api/user/renew {packageId:"half_month"}` | 余额不足，请先充值 |
| `{packageId:"one_year", price:0, amount:0, total:0, cost:0, payAmount:0}` | 余额不足，请先充值（body 价格被忽略） |
| `{packageId:"one_year", days:9999}` / `price:-888` / `__proto__` | 余额不足，请先充值 |
| `{packageId:{...}}` / `{packageId:["one_year"]}` | 续费套餐不存在 |

证据：`phase25/evidence/p25_renew_probe_20261218_150338.json`、`p25_renew_mass_20261218_150400.json`。

## 2. 方法枚举（PUT/DELETE/PATCH，id=999999）

- `phase25/p25_method_enum.py`：32 前缀 × 3 方法 = 96 条，单线程约 1.5s/条。
- 命中 9 条（全部 bundle 已知）：`PUT|DELETE /api/announcement/:id`、`DELETE /api/cardkey/:id`、`PUT|DELETE /api/chat-room-product/:id`、`PUT|DELETE /api/custom-anti-red/:id`、`DELETE /api/domain/:id`、`DELETE /api/registerkey/:id`。
- 证据：`phase25/evidence/p25_method_enum_20261218_150425.jsonl`、`p25_method_enum.log`。

## 3. 角色/归属校验复核（阴性）

**低权直接调写路由**（`p25_role_check.py`，id=999999 无副作用）：
- 403「仅管理员可操作」：announcement PUT/DELETE、cardkey DELETE、registerkey DELETE、admin/users、admin/domains、admin/api-links、channel/delete、recharge/admin/cancel|confirm、admin/api-links/batch-delete|batch-refund、cardkey/batch-delete、registerkey/batch-delete。
- 200 但按本人过滤（「不存在/无权」）：chat-room-product PUT/DELETE、custom-anti-red PUT/DELETE、domain DELETE、payment delete/update、chat/session DELETE、chat/cards DELETE、kakou-card reset。

**自建测试对象跨账号验证**（`p25_cross_account.py`、`p25_chat_cross*.py`，全部已清理）：
| 对象（admin=kftzc 名下） | 低权动作 | 结果 |
|---|---|---|
| payment id=13 `p25udeebpay` | PUT update / DELETE | `无权更新该支付记录` / `无权删除该支付记录` |
| anti-red id=43 `p25udeeb` | PUT update / DELETE | `无权操作该防红记录` ×2 |
| chat card id=27 | DELETE | `403 无权删除` |
| 合成会话 `pz2026_2ump9uj_kftzc`（id 3127） | block/unblock/session-note/mark-read | `403 无权操作该会话` |
| 同上 | batch-note / batch-delete | `已更新 0 个会话` / `已删除 0 个会话` |
| 同上 | `POST /api/chat/pinned {agentAccount:"kftzc"}` | 置顶成功但落在 token 账号 `@xk5520` 名下（admin 查 kftzc 置顶为空），参数被忽略，无跨账号效果 |

## 4. 其它探测（阴性）

| 探测 | 结果 |
|---|---|
| `POST /api/order/upload-remote-image {url: httpbin.org/image/svg}`、httpbingo 同路径 | `远程地址不是允许的图片类型` → 白名单 png/jpg/gif/webp，无 SVG 存储型 XSS |
| `GET /api/files/<已上传>.json` | 200 原样返回（9B）；`..%2f`、`%2e%2e` 穿越 404/400 |
| nginx `/uploads../package.json`、`/uploads/%2e%2e/…`、`/assets../…`、`/.env`、`/uploads/.env` 等 15 条 | 全部 nginx 404（548B）或 400 |
| 低权 `GET /api/settings`、`/api/admin/users/my-permissions` | 403 |
| `DELETE /api/auth/devices/999999`（低权/管理员） | `设备不存在或无权操作`（按本人） |
| `GET /api/admin/monitoring/dashboard`、`/api/meeting/turn-credentials` | 仅运行态/公共 STUN，无新增泄露 |

## 5. 副作用与清理

| 对象 | 处理 |
|---|---|
| 合成会话 `pz2026_2ump9uj_kftzc` + 消息 id 34371（匿名 chat/send 创建） | 管理员 `POST /api/chat/sessions/batch-delete` → `deletedSessions:1, deletedMessages:1`，复查已不存在 |
| payment 测试记录 id=13 `p25udeebpay` | 管理员 `DELETE /api/payment/delete/p25udeebpay` → 已删除，复查列表无此单 |
| anti-red 测试记录 id=43 `p25udeeb` | 管理员 `DELETE /api/custom-anti-red/delete/43` → 防红已删除 |
| chat card id=27 | 管理员 `DELETE /api/chat/cards/27` → 删除成功 |
| 置顶状态 | 已切回 `isPinned:false` |

## 6. 产物

- `phase25/phase25_probe1.py`（renew 套餐/参数）、`phase25_probe2.py`（mass assignment）
- `phase25/p25_method_enum.py`、`p25_role_check.py`、`p25_lowpriv_read.py`、`p25_cross_account.py`、`p25_chat_cross.py`、`p25_chat_cross2.py`、`p25_misc_probe.py`
- `phase25/evidence/*`、`phase25/findings_p25.json`、`phase25/REPORT_p25.md`

## 7. 下一步建议

1. 停止在现有黑盒面上的重复枚举；把 phase24/25 的阴性结论并入披露包的「已复核项」。
2. 若要继续，只剩两条：等运营方修复后按断言 13–18 复核；或由授权方交付源码/运行态快照做静态执行边界审计。

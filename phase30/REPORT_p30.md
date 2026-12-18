# 阶段三十（bbr 专线）：未测端点扫描 #2 — api-links / anti-red / channel / blocked-sessions 鉴权

- 日期：2026-12-18 18:12–18:14（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）；出口 Clash；单线程间隔 1.3s
- 请求：11 次（低权 10 + 匿名 1；不存在 id 999999；随机 `.invalid` 域）

## 结果（全部阴性）

| 探测 | 结果 | 判定 |
|---|---|---|
| `GET /api/user/api-links/purchased`（低权） | `[]` | 按本人 |
| `GET /api/user/api-links/paid-price`（低权） | `{paidPrice:0, price:0, count:0}` | 只读，无泄露 |
| `GET /api/chat-page-config/public`（匿名） | `data:null` | 无公开配置泄露 |
| `GET /api/chat/blocked-sessions?agentAccount=@xk5520 / kftzc`（低权） | 均 `[]` | `agentAccount` 参数被忽略，按 token 账号 |
| `GET /api/chat-page-config/customer-override/list?pageType=1`（低权） | `[]` | 按本人/为空 |
| `POST /api/custom-anti-red/apply|/cancel/999999`（低权） | `防红记录不存在` | 归属/存在校验 |
| `POST /api/user/api-links/cancel/999999`（低权） | `未找到该 API 链接购买记录` | 归属校验 |
| `POST /api/channel/toggle/999999`（低权） | 403 `仅管理员可操作` | 角色校验 |
| `POST /api/admin/domains/<rand>.invalid/block`（低权） | 403 `仅管理员可操作` | 角色校验 |

- 无写入副作用（未触发清理分支）。
- 证据：`phase30/evidence/p30_authz_20261218_181204.json`。

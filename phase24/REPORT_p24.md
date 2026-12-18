# 阶段二十四（bbr 专线）：披露后状态复核 + BBR-34 低权闭环 + 上传白名单实测 + 28 子树 GET 隐藏路由枚举（BBR-35）

- 日期：2026-12-18 14:33–15:00（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`，全程未用本机出口
- 凭据：`kftzc` 管理员 token（`phase15/admin_token.txt`）；低权 `@xk5520` token（`phase19/token_xk5520_p19.txt`）
- 前置：`phase23/REPORT_p23.md`（BBR-33/34 确认）、工作区披露包 `DISCLOSURE_BBR_20261218.md`
- 本轮请求：基线 5 次只读 GET + BBR-34 验证 22 次（6 可达性 + 10 上传探测 + 4 回读 + 2 复核）+ GET 枚举 1008 次（单线程、间隔约 1.3–1.9s）+ 命中复核 15 次

---

## 0. 结论

1. **披露后未修复**：目标在线、admin/低权 token 仍有效、`GET /` 仍 200/2,999B、`/api/push/vapid-key` enabled、`/api/settings` 仍含 `vapid_private_key`（仅核对键名，未打印值）。BBR-33/BBR-34 仍可利用。
2. **BBR-34 低权闭环**：低权 `@xk5520` 对 4 条隐藏路由全部可达——`user/renew {}` → 「请选择续费套餐」；`files/upload {}` → 「未接收到文件」；`pangxie/create {}` → 创建成功 **id=8 `PX1797575666072`**；`panzhi/create {}` → 创建成功 **id=9 `PZ1797575668119`**（两条记录 username 均为 `@xk5520`，无删除接口，已入清理清单）。
3. **`files/upload` 白名单实测**：`.json/.pdf/.csv/.webp/.txt` 允许；`.svg/.js/.xml/.htm/.shtml/.css/.html/.xhtml` 拒绝。落盘响应均带 `X-Content-Type-Options: nosniff`；`.webp` 只按扩展名，内容不做魔数校验（`image/webp` 返回纯文本探测串）。**无活动文档可托管，不构成 XSS/RCE**。
4. **28 个 depth-2 子树 GET 隐藏路由枚举完成**（补 phase18/23 的 GET 缺口）：1008 条 `GET`（admin token），404 × 924，真实 200 × 12 = 9 条 bundle 已知端点 + **3 条前端未引用的隐藏 GET 路由（BBR-35，信息/低）**：`/api/pangxie/list`、`/api/panzhi/list`、`/api/user/info`。
5. **BBR-35 复核**：3 条路由匿名均 401；低权/管理员 200；数据按本人隔离（`pangxie/list` 低权只见自己 id=8、管理员只见自己 id=7；`panzhi/list` 低权只见自己 id=9；`user/info` 只返回本人，`?id=7`/`?account=kftzc`/`?username=kftzc`/`?uid=…` 均被忽略）。**无越权，仅路由清单卫生问题**。
6. 未发现新的 RCE/root 路径；BBR-33 盲 POST-SSRF 仍未升级（内部 `:3000` 为明文 HTTP，endpoint 的 http→https 升级/TLS 校验挡住内网命中）。

---

## 1. 基线复核（5 次只读 GET，经 Clash）

| 检查 | 结果 |
|---|---|
| `GET /` | 200 / 2,999B（与 phase23 一致） |
| `GET /api/auth/me`（admin） | 200，`kftzc` / `role=admin` / `balance=1314451` |
| `GET /api/auth/me`（低权） | 200，`@xk5520` / `role=user` |
| `GET /api/push/vapid-key` | 200，`enabled=true`，公钥 `BFtUIjRQ…`（未变） |
| `GET /api/settings`（admin） | 200，键集合与 phase23 一致，`vapid_private_key` 仍在 |

证据：`phase24/evidence/p24_baseline_20261218_143352.json`。

## 2. BBR-34 低权闭环与 `files/upload` 白名单

| 探测（低权 `@xk5520`） | 响应 |
|---|---|
| `POST /api/user/renew {}` | 200 `{"code":1,"msg":"请选择续费套餐"}` |
| `POST /api/files/upload {}` | 200 `{"code":1,"msg":"未接收到文件"}` |
| `POST /api/pangxie/create {}` | 200 创建成功，id=8，`PX1797575666072`，username=`@xk5520` |
| `POST /api/panzhi/create {}` | 200 创建成功，id=9，`PZ1797575668119`，username=`@xk5520` |
| `POST /api/push/subscribe` 匿名 / 低权 `{}` | 匿名 401；低权 200「缺少 endpoint」 |

上传白名单（低权，文件字段 `file`）：

| 扩展名 | 结果 | 落盘响应头 |
|---|---|---|
| `.json` | 允许 | `application/json; charset=UTF-8` + `nosniff` |
| `.pdf` | 允许 | `application/pdf` + `nosniff` |
| `.csv` | 允许 | `text/csv; charset=UTF-8` + `nosniff` |
| `.webp` | 允许（内容不校验魔数） | `image/webp` + `nosniff` |
| `.txt` | 允许（phase23 已证） | — |
| `.svg` `.js` `.xml` `.htm` `.shtml` `.css` `.html` `.xhtml` | 拒绝「不支持的文件类型」 | — |

证据：`phase24/evidence/p24_bbr34_20261218_143421.json`。

## 3. 28 子树 GET 隐藏路由枚举（BBR-35）

- 方法：`phase24/p24_get_subtree_enum.py`，28 个 depth-2 前缀 × 36 词（`download export list info detail status config logs backup restore search query stats report check verify health admin internal upload notify callback run exec debug renew refund pay return create update delete add remove send push`），`GET` + admin token，单线程 `--sleep 0.8`（实测约 1.3–1.9s/条），可续跑 JSONL。
- 结果：去重 1008 条 → **404 × 924、200 × 84**。
- 200 分类：
  - **catch-all 误报 72 条**：`/api/landing/<任意词>` 36 条（`{"allowed":true,"domain":"<词>"}`，说明 `/api/landing/:domain` 参数路由吞子路径）；`/api/order/<任意词>` 35 条（`订单不存在`）；`/api/loan-officer/<任意词>` 1 条（`链接无效或已过期`）。
  - **bundle 已知端点 9 条**：`announcement/list`、`cardkey/list`、`channel/list`、`custom-anti-red/list`、`domain/list`、`order/list`、`payment/list`、`recharge/config`、`registerkey/list`。
  - **新增隐藏 GET 路由 3 条（BBR-35）**：`/api/pangxie/list`、`/api/panzhi/list`、`/api/user/info`。
- 另外 `/api/license/*` 36 条仍为 nginx 原生 404（548B），与 BBR-28 一致。

### BBR-35 复核（匿名/低权/管理员）

| 路由 | 匿名 | 低权 | 管理员 | 说明 |
|---|---|---|---|---|
| `GET /api/pangxie/list` | 401 | 200，仅本人 id=8（1 条） | 200，仅本人 id=7（1 条） | 按登录账号过滤 |
| `GET /api/panzhi/list` | 401 | 200，仅本人 id=9（1 条） | 200，本人 id=8/4/3/2（4 条） | 按登录账号过滤 |
| `GET /api/user/info` | 401 | 200，仅本人 `@xk5520` | 200，仅本人 `kftzc` | `?id=7`/`?account=kftzc`/`?username=kftzc`/`?uid=…` 全部被忽略，无 IDOR |

**判定**：3 条为前端已下线/未接线的遗留 GET 接口，鉴权与归属过滤正常，无数据越权。建议与 BBR-34 一并从路由表下线，或纳入统一鉴权/DTO 治理。

## 4. 本轮副作用与清理清单（追加到披露包 §2）

| 类型 | 标识 | 说明 |
|---|---|---|
| 群聊记录（pangxie） | id=8，`PX1797575666072`，username `@xk5520` | 低权空 body 创建，无删除接口 |
| 群聊记录（panzhi） | id=9，`PZ1797575668119`，username `@xk5520` | 低权空 body 创建，无删除接口 |
| 上传文件 | `/uploads/common/1797575678161-81a055af20e847a881feed334d70baa3.json`、`1797575683376-304e61d9568346878decb6b6197856bc.pdf`、`1797575692294-e129abae558e4960b2cab25cf8cd69ef.csv`、`1797575695731-d1c0e463166e4e32a866089adcf2f0dc.webp` | 低权经 `/api/files/upload` 上传，无删除接口 |

无其它写入：未改 settings、未建会议、未触发推送、未发聊天消息。

## 5. 产物

- `phase24/p24_baseline.py` → `phase24/evidence/p24_baseline_20261218_143352.json`
- `phase24/p24_bbr34_verify.py` → `phase24/evidence/p24_bbr34_20261218_143421.json`
- `phase24/p24_get_subtree_enum.py` → `phase24/evidence/p24_get_enum.jsonl`、`p24_get_hits.jsonl`、`p24_get_enum.log`
- `phase24/p24_verify_hits.py` → `phase24/evidence/p24_verify_hits_20261218_145840.json`
- `phase24/findings_p24.json`、`phase24/REPORT_p24.md`（本文件）

## 6. 下一步（待操作者决策）

1. **BBR-35 仅记录**：3 条隐藏 GET 路由无越权，可与 BBR-34 一并写入修复建议，不单独占用优先级。
2. **BBR-33 升级路径已基本封死**：内部 `:3000` 明文 HTTP、`:443` 证书不匹配；如需继续，需要新入口（能带 `Authorization` 或可控 `Content-Type` 的 SSRF）或授权方交付源码/运行态快照。
3. **修复复核**：待运营方按披露包修复后，按 `HARDENING_CHECKLIST_BBR.md` §7 断言 13–18 远程复核（`push/subscribe` 非白名单 endpoint 应 400、4 条隐藏路由 401/403/404、空 body 建单 400、`/api/chat-room-product/abc` 404、`/uploads/*` 带 nosniff+沙箱 CSP）。

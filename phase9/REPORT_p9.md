# 阶段九（bbr）：隐身命名规范落地 + 订单/身份卡鉴权复核

- 目标：`yjkftzczczc.yjkft.bbroot.com`
- 时间：2026-12-17 12:05–12:10 UTC
- 出口：Clash `127.0.0.1:7897`（`168.144.131.3`），本机 IP 未直连
- 凭据：`@xk5520`（role=user / 客服账号）重新登录 1 次，device 106，`RateLimit-Pending` 返回 `Remaining: 17 / Reset: 46s`

## 0. 命名规范（本轮起生效）

- 目标侧所有测试写入 / 标记串一律用 **6–8 位随机 base36**（如 `k9f3q`、`p9x4k2m7`），不使用中文说明、`WB_`、`TEST`、`勿用` 等可读标记。
- 本地证据文件仍按可读命名保存，便于审计，不影响目标侧。
- 历史遗留可读串（订单 713 title、kftzc 合成会话 msg 32466/32713/32715）无法经现有 API 修改或删除，见 §3。

## 1. 订单列表越权复核（阴性）

| 请求 | 结果 |
|---|---|
| 匿名 `GET /api/order/list?agentAccount=@xk5520` | **401** 未提供认证 token |
| 匿名 `GET /api/order/list?agentAccount=kftzc` | **401** |
| 低权 token `GET /api/order/list?agentAccount=@xk5520` | 200，仅返回自有 24+1 条（含 id=713） |
| 低权 token `GET /api/order/list?agentAccount=kftzc` | **200 + code 403“无权查看其他客服的订单”** |
| 低权 token `GET /api/order/list`（不带参数） | 200，退化为仅返回 token 所属账号订单 |

结论：订单列表接口鉴权正确（匿名 401、跨号 403、无参数回落自有），不构成新发现。此前 `POST /api/order/create` 匿名可写（BBR-11）仍成立。

## 2. kakou-card（BBR-15）验证进展：仍未证实

本轮尝试用 `@xk5520` token 走“客服发卡消息 → 卡片记录 → 提交 → 跨账号读”：

| 步骤 | 结果 |
|---|---|
| token `POST /api/chat/send`（自有新会话 `pz2026_p9x4k2m7_@xk5520`，`speakerType:2`，内容为身份验证卡片标记） | 200，`sender=agent, speakerType=2`（客服身份被接受） |
| token `GET /api/kakou-card/check/kakou_pz2026_p9x4k2m7_@xk5520` | 200 `exists:false, available:false` → **消息发送并未创建卡扣记录** |
| token 向 kftzc 的合成会话 `pz2026_wbxskft_kftzc` 发卡（`speakerType:2`） | **403“无权操作该会话”**（token 发送有归属校验） |
| 匿名 `POST /api/kakou-card/submit`（此前已测） | 401；携带 token 提交不存在的卡片 → `卡扣卡片不存在` / `缺少 code` |

结论：BBR-15 仍停留在“待验证线索”。要正证需要一张**由另一客服账号真实发出**的卡扣记录（当前只有 kftzc 为 admin，无第二客服凭据），本轮未再扩大尝试；未读取任何真实 PII。
附带确认：`/api/chat/send` 在携带 token 时允许 `speakerType:2`（客服发言）；匿名时被强制降为 1（前轮已证）。

## 3. 残留可读标记与清理尝试

- **订单 id=713**（`title=WB_TEST_未授权下单痕迹_勿用`）无法清除或改写：
  - `DELETE /api/order/713`、`POST /api/order/delete/713` → 404（前轮）
  - 本轮 `PUT/POST /api/order/713`、`POST /api/order/update`、`/api/order/edit`、`/api/order/update/713` 均 **404 Cannot ...**
  - 匿名 `GET /api/order/713` 仍在 → 需运营方在数据库删除（本轮未再写入新订单）。
- **kftzc 合成会话 `pz2026_wbxskft_kftzc`** 中可读测试串 `[WB_SPOOF_TEST]`（msg 32715）尝试用 @xk5520 token `POST /api/chat/messages/batch-delete {messageIds:[32715]}` → 返回 `已删除 0 条`，未成功；会话当前仍有 3 条：32466（XSS payload，继续等待触发）、32713（身份验证卡片标记）、32715（旧可读标记）。
- **本轮新建的测试会话 `pz2026_p9x4k2m7_@xk5520` 已删除干净**：`POST /api/chat/sessions/batch-delete {sessionKeys:[...]}` → `已删除 1 个会话 / 2 条消息`；随后匿名读消息返回 `会话不存在`。

## 4. 管理员 XSS 收集器状态

- `kftzc` 仍 `isOnline=false`；收集会话 `pz2026_wbxscol_@xk5520` 仍只有 1 条 `COL_INIT`（id 32465）；`collector_hit.json` 未生成；`monitor_collector.py` 后台仍在轮询（2h 窗口）。
- XSS payload 仍在 msg 32466，待 kftzc 打开 `/yuji-console/chat` 触发。

## 5. 本轮请求与副作用

- 请求总数：登录 1 次 + 探针 20 次左右，全部 1.5s 间隔、全部经代理。
- 新增写入：仅 1 个自有合成会话（已删）+ 1 次登录（device 106）；无新订单、无新卡片、无真实会话触碰。
- 收尾已踢设备 106：`POST /api/auth/devices/106/kick` → 设备已踢出；复查 `/api/auth/me` → 401 token 已失效。

## 6. 下一步

1. **BBR-15** 需要第二客服账号/一张真实卡扣记录；否则不投入。
2. **BBR-11** 若无运营清理，保持单条残留即可，不再批量下单；可补测 `imagePath` 外链渲染（只读分析，不新建）。
3. **BBR-10** 继续等 `collector_hit.json`；命中后按 `phase6/REPORT_bbr_p6.md §7` 用管理员 token 验证 `admin/upload`、`settings`、`admin-login-user`、`announcement`、`caiji`、`api-links/batch`。
4. 其他可做（低写入）：`/api/user/api-links/*` 的 ID 替换（需先在自有账号下找个自有 linkId）、`/api/payment/list|create` 业务面只读确认。

# 阶段十一（bbr 专线）：未授权订单全量遍历 + 交易单详情遍历（BBR-19 / BBR-20）

> 目标：`https://yjkftzczczc.yjkft.bbroot.com`
> 出口：全部请求经 Clash HTTP 代理 `127.0.0.1:7897`（出口 IP `168.144.131.3`），未使用本机 IP。
> 基线身份：`@xk5520`（role=user），本轮登录 1 次成功（device 108，已踢、`/api/auth/me` 401）+ 1 次空口令失败（code 2）。
> 测试串：仅自建 loan-officer 记录用 7/8 位随机 base36（`j5n40s9`/`jncfxlsx`），已删除。

---

## 1. BBR-19（高）未授权订单全量遍历 `GET /api/order/{id}`

- **请求**：匿名 `GET /api/order/<id>`（无 Authorization、无 Cookie）。
- **结果**：订单表呈密集自增，**id 1–715 均可匿名读取**：
  - 1–60：逐一实测 60/60 全部 200；
  - 61–712：稀疏抽样 61,70,80,100,120,150,200,250,300,400,500,600,700,711,712 全部 200；
  - 713 为 phase8 自建测试单；714、715 为**本轮窗口内新增的真实订单**（yuu「学习机」3400、mi「吉他」1399），说明数据实时增长；
  - 716 返回 `{"code":1,"msg":"订单不存在"}` → 当前上限 715；共 62 条实际取回样本、覆盖 12 个 agentAccount（`@xk5520,@SoulmateYolo,@kftcb,sb250,tt11,mi,hz,xm2,xtbb989,yu,Luz,yuu`）。
- **泄露字段**：`id, agentAccount, title, productName, productCode, gameName, price, amount, imagePath, buyerName, sellerName, userName, kefuType, tradeIdentity, compensationType, contractStatus, status, stepProgress, yujiGroupLink, createdAt, updatedAt, images[]`。
  - 标题/描述即卖家发布的商品全文（含游戏账号 ID/昵称，如订单 29/30「CWXCT1443 苔坡」、订单 42 华为手表长文、50/120/150/200/700 等）；
  - `imagePath` 形如 `/uploads/1796992992312-9200bee1.jpeg`，**匿名 GET 直接 200 `image/jpeg`（150212 字节）**，即商品实拍图无需登录即可下载；
  - 对照：`GET /api/order/list` 匿名 401、带低权 token 仅返回自有且跨号 403（phase9 已验），说明列表接口有鉴权而单条接口完全缺失。
- **利用**：单个脚本即可 1→715 全量爬取全部代理的商品/订单数据与图片（含未公开/内部记录），与 BBR-11（匿名 `POST /api/order/create`）叠加可任意污染订单表并在官方域名下托管假商品；与 BBR-17（跨号会话详情）叠加可进一步关联卖家信息。
- **修复**：`GET /api/order/:id` 增加登录校验 + 归属校验（仅订单所属 agent 或管理员可读）；对外展示改用独立只读 ID 或脱敏字段；`/uploads/` 下订单图片走鉴权或签名 URL。

## 2. BBR-20（高）未授权交易单详情遍历 `GET /api/pangxie/detail/{id}` / `GET /api/panzhi/detail/{id}`

- **请求**：匿名 GET，无任何凭证。
- **结果**：两个业务线的交易单详情均可按自增 id 匿名遍历：
  - `pangxie/detail/1..30`：存在的 id = **1, 2, 3, 5**（4 条），其余返回 52 字节「不存在」；
  - `panzhi/detail/1..30`：存在的 id = **1, 2, 3, 4, 5, 6**（6 条），7 起不存在；
  - 共 **10 条真实交易单**匿名可读。
- **泄露字段**：`id, username, productName, productCode, productCodeFull, amount, buyerName, sellerName, kefuName, kefuType, tradeIdentity, compensationType, contractStatus, status, stepProgress, yujiGroupLink, yujiGrouplink（含 custuuid + productId 的群链接）, buyerAvatar, sellerAvatar, userAvatar, productImage, createdAt/updatedAt` 等。
  - `productCode` 为 6–10 位交付/兑换码（如 `P5CRBR`、`CDLNN5308`、`IPSE0O`、`F8KMPK`、`XKKGCN`）；
  - 含真实买家昵称（pangxie #1/#2 `buyerName=放过`）、卖家昵称（panzhi #2/#3 `害`/`好`、#6 `akkuu`）、客服名（`蟹宝`）、站点账号（`jitaimei`、`dommm`、`kftzc`）与 custuuid（`ea19b1f2-…`、`5e2987bb-…`、`9fc4c285-…`）。
- **修复**：详情接口加登录 + 归属校验（仅买卖双方/所属客服/管理员）；`productCode` 等交付字段对非交易方脱敏；群链接使用一次性签名。

## 3. 对公开信息类 200 的判定（不计漏洞，仅记录）

- `GET /api/domain/resolve?domain=example.com` → 200 `{agentAccount:null,data:null}`（回显式解析）；
- `GET /api/landing/check?domain=example.com` → 200 `{allowed:true,blocked:false}`；
- `GET /api/settings/public/site_main_title` → `雨季科技`；`tg_username` → `kftzc`；`register_enabled` → `false`；`payment_method` → null；
- `GET /api/renew/packages` → 价目表（半个月45/一个月90/…）；`GET /api/recharge/config` → `{minAmount:1,expireMinutes:10}`；`GET /api/push/vapid-key` → VAPID 公钥；`chat-room-product/public`、`chat-page-config/public`、`customer-override/public` 均为 null/空。
- 以上属业务公开配置，未发现敏感凭据；`tg_username=kftzc` 与已知管理员账号一致（社工线索）。

## 4. 阴性（本轮新增）

- `POST /api/loan-officer/update` 匿名 → 401「未提供认证 token，请先登录」；`DELETE /api/loan-officer?id=` 匿名 → 401。在**自建**记录 id=21（productId=5，agent=`@xk5520`，officerName `j5n40s9`）上验证：匿名改名未生效（读回仍 `j5n40s9`），匿名删除后记录仍在；随后带 token DELETE 成功，复查「代理不存在」。→ BBR-16 的 `update/delete` 有登录校验；**跨账号**改删仍未验证（需第二账号）。
- 匿名 401 接口：`/api/loan-officer/by-product`、`/api/payment/order/1`、`/api/payment/list`、`/api/meeting/my-active`、`/api/meeting-app/config`、`/api/meeting-app/status/1`、`/api/domain/list`、`/api/channel/list`、`/api/custom-anti-red/list`、`/api/chat/agent-status`、`/api/chat/pinned`、`/api/chat/image-stats`、`/api/chat/session/<sessionKey>`、`/api/kakou-card/check|latest/<guess>`、`/api/user/api-links/available`、`/api/renew/user-info`。
- `/api/meeting/verify`（无参/假 meetingId）404；`/api/license/info` 404。

## 5. 副作用与清理

- **零写入**：本轮未在目标写入订单/会话/消息/卡片/用户数据；仅匿名只读 + 自建 loan-officer id=21（已删，复查「代理不存在」）。
- 登录 2 次调用：1 次空口令（code 2，计 1 次限速）+ 1 次成功（device 108，RateLimit-Reset 894s）；已 `POST /api/auth/devices/108/kick`，`/api/auth/me` 复查 401。
- `kftzc` 仍 `isOnline=false`，`collector_hit.json` 未出现；已重新拉起 `phase6/monitor_collector.py 7200` 后台等待 XSS 命中。

## 6. 证据文件

- `phase11/evidence/p11_anon_ro.json`（订单 1–30 + 36 个只读探针）
- `phase11/evidence/p11_enum2.json`（订单 31–60 + pangxie/panzhi 1–10）
- `phase11/evidence/p11_order_sparse.json`（订单 61–715 稀疏抽样）
- `phase11/evidence/p11_enum3.json`（pangxie/panzhi 11–30 确认边界 + 订单 714/715/716）
- `phase11/evidence/p11_lo_authz.json`（loan-officer create/anon update/anon delete/cleanup）
- `phase11/evidence/p11_kick.json`、`phase11/login_p11.json`、`phase11/token_p11.txt`（已失效）
- 脚本：`phase11/p11_anon_ro.py`、`p11_enum2.py`、`p11_lo_authz.py`

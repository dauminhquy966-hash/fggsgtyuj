# 加固检查清单（BBR-33 / BBR-34 及关联面）

- 适用：`yjkftzczczc.yjkft.bbroot.com`（Node/Express + nginx）及其同架构部署
- 配套：`DISCLOSURE_BBR_20261218.md`、`phase23/REMEDIATION_BBR.md`（BBR-01..33、WS-01、回归断言）
- 本清单聚焦本轮确认的两类缺陷及其直接关联面，给出可直接落地的代码级修复与验收断言
- 可执行参考实现：`bbr_lab/server.js` 的 `MODE=fixed`，自测脚本 `bbr_lab/test.js`（27 项断言）

---

## 1. 路由与鉴权：默认拒绝 + 显式白名单

**问题**：`/api/*` 大量路由缺省无鉴权；隐藏 depth-2 路由（`/api/files/upload`、`/api/pangxie/create`、`/api/panzhi/create`、`/api/user/renew`）不在前端 bundle 中但仍装配在服务端；`/api/chat-room-product/:id` 参数路由吞掉任意子路径。

**修复**：

```js
// 1) 下线未使用路由：从路由表删除 files/upload、pangxie/create、panzhi/create、user/renew，
//    或合并进受控入口并加 requireRole('admin') + DTO 校验。

// 2) 默认拒绝中间件：除显式白名单外，/api/* 一律要求有效 token
const PUBLIC_ROUTES = [
  ['POST', /^\/api\/auth\/login$/],
  ['POST', /^\/api\/chat\/send$/],
  ['GET', /^\/api\/push\/vapid-key$/],
  ['GET', /^\/api\/order\/image\/[A-Za-z0-9._-]+$/],
];

function isPublic(req) {
  return PUBLIC_ROUTES.some(([m, re]) => req.method === m && re.test(req.path));
}

app.use('/api', (req, res, next) => {
  if (isPublic(req)) return next();
  const user = verifyToken(req.headers.authorization);
  if (!user) return res.status(401).json({ code: 401, msg: '未提供认证 token，请先登录' });
  req.user = user;
  next();
});

// 3) 参数路由 id 格式校验，避免 catch-all
app.get('/api/chat-room-product/:id', (req, res, next) => {
  if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ code: 404, msg: 'Not Found' });
  next();
}, chatRoomProductHandler);

// 3b) 同类 catch-all（BBR-35 复核确认）：landing/:domain、order/:id、loan-officer/:token
//     均需参数格式校验，未知路径直接 404；并下线遗留隐藏 GET 路由
//     /api/pangxie/list、/api/panzhi/list、/api/user/info（或纳入统一鉴权/DTO 治理）

// 4) 写接口统一参数校验：空 body 不建记录
app.post('/api/meeting/create', requireAuth, (req, res) => {
  const title = typeof req.body.title === 'string' ? req.body.title.trim() : '';
  if (!title) return res.status(400).json({ code: 1, msg: '缺少会议标题' });
  // ...
});
```

**验收**：
- 匿名调用上述 4 条隐藏路由返回 401/404；低权账号返回 403/404。
- 空 body 调用 `meeting/create`、`pangxie/create`、`panzhi/create` 返回 400，不产生记录。
- `/api/chat-room-product/abc` 返回 404，不再返回 200「商品不存在」。

---

## 2. Web Push 订阅 endpoint 校验（BBR-33）

**问题**：`POST /api/push/subscribe` 接受任意 `endpoint`（含 `http://` 与回环/内网地址），服务端在消息触发时向该地址发起 `POST`，携带 VAPID `Authorization` 头与 `aes128gcm` 加密体，构成盲 POST-SSRF。

**修复**：

```js
const dns = require('dns');
const net = require('net');

const PUSH_HOST_ALLOW = [
  /^([a-z0-9-]+\.)*fcm\.googleapis\.com$/,
  /^([a-z0-9-]+\.)*push\.apple\.com$/,
  /^([a-z0-9-]+\.)*mozilla\.org$/,
  /^([a-z0-9-]+\.)*windows\.com$/,
];

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0] === 127 || p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
           (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || p[0] === 0;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
  }
  return true;
}

function validatePushEndpoint(endpoint) {
  let u;
  try { u = new URL(endpoint); } catch (e) { return Promise.resolve({ ok: false, reason: 'bad-url' }); }
  if (u.protocol !== 'https:') return Promise.resolve({ ok: false, reason: 'scheme' });
  if (!PUSH_HOST_ALLOW.some((re) => re.test(u.hostname))) return Promise.resolve({ ok: false, reason: 'host' });
  return new Promise((resolve) => {
    dns.lookup(u.hostname, { all: true }, (err, addrs) => {
      if (err || !addrs || !addrs.length) return resolve({ ok: false, reason: 'dns' });
      if (addrs.some((a) => isPrivateIp(a.address))) return resolve({ ok: false, reason: 'private' });
      resolve({ ok: true });
    });
  });
}

// 订阅时校验
app.post('/api/push/subscribe', requireAuth, async (req, res) => {
  const { endpoint, p256dh, auth } = req.body || {};
  if (!endpoint || !p256dh || !auth) return res.status(400).json({ code: 1, msg: '缺少字段' });
  const v = await validatePushEndpoint(endpoint);
  if (!v.ok) return res.status(400).json({ code: 1, msg: '非法的推送地址', reason: v.reason });
  // 写入订阅，按用户限制订阅数（如 <= 5）并限频
});
```

**发送侧二次校验 + 连接固定 IP（防 DNS 重绑定）**：

```js
const https = require('https');

function sendPush(sub) {
  const u = new URL(sub.endpoint);
  const body = Buffer.from(/* 加密负载 */ '');
  const req = https.request({
    hostname: u.hostname,
    port: 443,
    path: u.pathname + u.search,
    method: 'POST',
    headers: {
      'authorization': buildVapidHeader(u.origin),
      'content-encoding': 'aes128gcm',
      'content-type': 'application/octet-stream',
      'ttl': '2419200',
    },
    timeout: 5000,
    // 校验阶段解析出的 IP 固定给连接，杜绝解析与连接不一致
    lookup: (hostname, options, cb) => {
      dns.lookup(hostname, { all: true }, (err, addrs) => {
        if (err) return cb(err);
        const ok = addrs.find((a) => !isPrivateIp(a.address));
        if (!ok) return cb(new Error('blocked endpoint'));
        cb(null, ok.address, ok.family);
      });
    },
  }, (r) => { r.resume(); });
  req.on('socket', (sock) => {
    sock.on('connect', () => {
      if (isPrivateIp(sock.remoteAddress)) req.destroy(new Error('blocked remote'));
    });
  });
  req.on('error', () => {});
  req.on('timeout', () => req.destroy());
  req.end(body);
}
```

**其他要求**：
- 禁止跟随重定向（`maxRedirects: 0`），或逐跳校验目标域名/IP。
- `subscribe` 按账号+IP 限频（如 10 次/分钟），按账号限制订阅数。
- VAPID `sub` 改为不含个人邮箱的通用地址（如 `mailto:push-admin@example.com` 或域名地址）。
- `vapid_private_key` 移出 `settings` 明文，改环境变量/密钥管理服务，并轮换。
- 服务端出站增加 egress 白名单作为纵深防御。

**验收**：
- `POST /api/push/subscribe` 提交 `http://127.0.0.1:3000/...`、`http://<任意IP>/`、`https://evil.example.com/pp` 均返回 400。
- 触发新消息后，除白名单推送域名外不再向任何地址发起 POST。
- 订阅接口高频调用触发 429。

---

## 3. 上传策略（BBR-34 / BBR-29 / BBR-26）

**问题**：`/api/files/upload` 与 `/api/upload` 同族；扩展名白名单可被绕过为伪装内容；`/uploads` 与主站同源。

**修复**：
1. 下线 `/api/files/upload`，统一到 `/api/upload` 并加登录/归属校验；非必要不给低权账号。
2. 白名单 + 魔数校验 + 重编码：

```js
function sniffImage(buf) {
  if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length >= 6 && buf.slice(0, 6).toString('ascii').startsWith('GIF8')) return 'gif';
  if (buf.length >= 12 && buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') return 'webp';
  return null;
}
```

3. 上传文件强制随机名 + 服务端重写扩展名；图片走 `sharp` 重编码，剥离元数据。
4. `/uploads` 独立静态域（无 Cookie、无同源脚本），响应头：

```js
app.use('/uploads', (req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Content-Disposition', 'attachment');
  next();
});
```

**验收**：`.html/.xhtml/.svg/.php` 及改扩展名伪装的 HTML/脚本被拒；`/uploads/*` 响应带 `nosniff` + 沙箱 CSP/attachment。

---

## 4. 输入校验与错误处理

- 统一 DTO 校验：`sessionKey`、`meetingId`、`password` 等必须是字符串并做格式白名单（如 `^[A-Za-z0-9_@.\-]+$`），拒绝对象/数组。
- 全局错误处理只回通用文案 + 请求 ID，`err.stack` 仅入日志，不返回客户端（BBR-32）。
- 参数路由 `:id` 统一做格式校验，避免 catch-all 吞掉子路径。

**验收**：对象型 `sessionKey` 返回 400；500 响应不含底层 `err.message`。

---

## 5. 限速与审计

- 对 `push/subscribe`、`push/unsubscribe`、`upload`、`pangxie/create`、`panzhi/create`、`user/renew`、`chat/send`、`meeting/create` 全部加限速。
- 审计日志字段：时间、来源 IP、UA、方法、路径、账号、状态码、请求 ID、写操作前后摘要。
- 对高频订阅、高频建单、批量枚举行为建立告警；日志保留 ≥ 90 天。

---

## 6. 密钥与凭据

- 轮换：`vapid_private_key`、JWT 签名密钥、管理员与低权账号凭据。
- `settings` 不再存明文私钥；`.env` 权限 600，不入库不入仓。
- 缩短 JWT 有效期，保留 `tokenVersion` 吊销机制。
- VAPID `sub` 不使用个人邮箱。

---

## 7. 回归验收补充断言（接 `REMEDIATION_BBR.md` §6）

| # | 断言 | 关联 |
|---|---|---|
| 13 | `POST /api/push/subscribe` 提交 `https://webhook.site/<x>` 或 `http://<任意IP>/` 被拒；触发新消息后仅向白名单推送域名发 POST | BBR-33 |
| 14 | `POST /api/push/subscribe` 提交 `http://127.0.0.1:3000/api/license/info` 被拒（400） | BBR-33 |
| 15 | 匿名/低权调用 `/api/files/upload`、`/api/pangxie/create`、`/api/panzhi/create`、`/api/user/renew` 返回 401/403/404 | BBR-34 |
| 16 | 空 body 调用 `meeting/create`、`pangxie/create`、`panzhi/create` 返回 400 且不产生记录 | BBR-34 |
| 17 | `GET /api/chat-room-product/abc` 返回 404 | BBR-34 |
| 18 | `/uploads/*` 响应带 `nosniff` + 沙箱 CSP/attachment；伪装图片的 HTML 被拒 | BBR-26/29 |

---

## 8. 本地验证

```bash
cd bbr_lab
node test.js            # 27 项断言：vuln 复现 + fixed 修复对比
MODE=fixed PORT=3001 node server.js   # 手工对照修复行为
```

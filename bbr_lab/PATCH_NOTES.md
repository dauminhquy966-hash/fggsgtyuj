# 修复点对照（vuln → fixed）

对应 `bbr_lab/server.js`：`MODE=vuln` 复现缺陷，`MODE=fixed` 为修复后的参考实现。下面按缺陷列出改动点、前后行为差异与对应行号。

---

## 1. 隐藏路由下线（BBR-34）— `server.js:386`

**vuln**：4 条隐藏路由无条件注册，匿名 401、登录用户可达。

```js
route('POST', '/api/files/upload', {}, handleUpload);
route('POST', '/api/pangxie/create', {}, (req, res, ctx) => { /* 空 body 即建记录 */ });
route('POST', '/api/panzhi/create', {}, (req, res, ctx) => { /* 空 body 即建记录 */ });
route('POST', '/api/user/renew', {}, (req, res) => { /* 请选择续费套餐 */ });
```

**fixed**：整段包在 `if (!FIXED) { ... }` 内，不注册 → 请求落 404。

**验收**：登录用户调用 4 条路由均 404；`/api/upload`（已知入口）仍可用。

---

## 2. 参数路由格式校验（BBR-34）— `server.js:364`

**vuln**：

```js
route('GET', '/api/chat-room-product/:id', {}, (req, res, ctx) => {
  sendJson(res, 200, { code: 1, msg: '商品不存在' });   // 任意字符串都 200
});
```

**fixed**：

```js
route('GET', '/api/chat-room-product/:id', {}, (req, res, ctx) => {
  const id = ctx.params.id;
  if (FIXED && !/^\d+$/.test(id)) {
    return sendJson(res, 404, { code: 404, msg: 'Cannot GET /api/chat-room-product/' + id });
  }
  sendJson(res, 200, { code: 1, msg: '商品不存在' });
});
```

**验收**：`/api/chat-room-product/abc` → 404，不再被 catch-all 吞掉。

---

## 3. 空 body 建单/建会（BBR-34 / BBR-30）— `server.js:333`

**vuln**：`POST /api/meeting/create {}` 直接创建记录。

**fixed**：

```js
route('POST', '/api/meeting/create', {}, (req, res, ctx) => {
  const b = ctx.body || {};
  if (FIXED && !b.title) {
    return sendJson(res, 400, { code: 1, msg: '缺少会议标题' });
  }
  // ...
});
```

**验收**：空 body 建会返回 400，不产生记录。

---

## 4. 上传魔数校验（BBR-26 / BBR-29）— `server.js:223`、`server.js:231`

**vuln**：`handleUpload` 只检查扩展名白名单，`fake.png`（内容为 HTML）会被接受。

**fixed**：新增 `sniffImage`，对图片扩展名校验文件头；内容不符返回 `code 1`「文件内容与扩展名不符」。

```js
function sniffImage(buf) {
  if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length >= 6 && buf.slice(0, 6).toString('ascii').startsWith('GIF8')) return 'gif';
  if (buf.length >= 12 && buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') return 'webp';
  return null;
}
```

```js
if (FIXED) {
  const expect = { '.png': 'png', '.jpg': 'jpg', '.jpeg': 'jpg', '.gif': 'gif', '.webp': 'webp' }[ext];
  if (expect && sniffImage(f.data) !== expect) {
    return sendJson(res, 200, { code: 1, msg: '文件内容与扩展名不符' });
  }
}
```

**验收**：伪装 `.png` 的 HTML 被拒；合法 PNG 通过；`.html`/`.xhtml` 仍被扩展名白名单拒绝。

---

## 5. Web Push 订阅校验与限速（BBR-33）— `server.js:288`、`server.js:139`

**vuln**：`/api/push/subscribe` 接受任意 endpoint；`sendPush` 直接向 endpoint 发 POST。

**fixed 三处**：

1. 订阅入口限速（`rateLimit`，`server.js:211`，5 次/分钟/账号，超出 429）：

```js
if (FIXED && !rateLimit('subscribe:' + ctx.user.account, 5, 60000)) {
  return sendJson(res, 429, { code: 429, msg: '请求过于频繁，请稍后再试' });
}
```

2. 订阅时 `validateEndpoint`：强制 `https`、host 白名单（`fcm.googleapis.com` / `*.push.apple.com` / `*.mozilla.org` / `*.windows.com`）、`dns.lookup` 后拒绝私网/环回/链路本地 IP，不合法返回 400。

3. 发送时 `sendPush` 再次 `validateEndpoint`，不通过直接放弃。

**验收**：`http://127.0.0.1:<port>/pp`、`https://evil.example.com/pp`、`https://127.0.0.1:<port>/pp` 均 400；触发消息后不再向非法订阅发 POST；高频订阅触发 429。

---

## 6. 默认拒绝鉴权（两种模式共有）

`server.js` 的请求入口对非公开路由统一要求 Bearer token，匿名返回 401；公开路由仅 `auth/login`、`chat/send`、`push/vapid-key`、`order/image/:name`。生产环境应把公开白名单收紧到最小集，并对管理接口二次校验 `role=admin`。

---

## 验证

```bash
cd bbr_lab
node test.js     # 27/27 checks passed
```

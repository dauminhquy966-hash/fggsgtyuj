'use strict';

// 本地隔离复现环境（BBR / phase23）
// 默认 MODE=vuln 复现已确认缺陷；MODE=fixed 复现修复后的行为。
// 不依赖任何第三方包，仅使用 Node.js 内置模块。

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const dns = require('dns');
const net = require('net');
const path = require('path');

const MODE = (process.env.MODE || 'vuln').toLowerCase();
const PORT = Number(process.env.PORT || 3000);
const FIXED = MODE === 'fixed';

const tokens = {
  'admin-token': { account: 'kftzc', role: 'admin' },
  'user-token': { account: '@xk5520', role: 'user' },
};

const db = {
  pushSubs: [],
  pangxie: [],
  panzhi: [],
  meetings: [],
  messages: [],
  files: new Map(),
  seq: { push: 0, pangxie: 0, panzhi: 0, meeting: 0, message: 0, file: 0 },
};

const routes = [];

function route(method, pattern, opts, handler) {
  const keys = [];
  const re = new RegExp(
    '^' +
      pattern.replace(/:[A-Za-z0-9_]+/g, (m) => {
        keys.push(m.slice(1));
        return '([^/]+)';
      }) +
      '$'
  );
  routes.push({ method, re, keys, handler, isPublic: !!(opts && opts.isPublic), name: pattern });
}

function findRoute(method, pathname) {
  for (const r of routes) {
    if (r.method !== method) continue;
    const m = r.re.exec(pathname);
    if (m) {
      const params = {};
      r.keys.forEach((k, i) => {
        params[k] = decodeURIComponent(m[i + 1]);
      });
      return { route: r, params };
    }
  }
  return null;
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

function authenticate(req) {
  const h = req.headers['authorization'] || '';
  const m = /^Bearer\s+(.+)$/i.exec(h);
  if (!m) return null;
  return tokens[m[1].trim()] || null;
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return (
      p[0] === 127 ||
      p[0] === 10 ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 169 && p[1] === 254) ||
      p[0] === 0
    );
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
  }
  return true;
}

const PUSH_ALLOW = [
  /^([a-z0-9-]+\.)*fcm\.googleapis\.com$/,
  /^([a-z0-9-]+\.)*push\.apple\.com$/,
  /^([a-z0-9-]+\.)*mozilla\.org$/,
  /^([a-z0-9-]+\.)*windows\.com$/,
];

function resolveAndCheck(host) {
  return new Promise((resolve) => {
    dns.lookup(host, { all: true }, (err, addrs) => {
      if (err || !addrs || !addrs.length) return resolve({ ok: false, reason: 'dns' });
      for (const a of addrs) {
        if (isPrivateIp(a.address)) return resolve({ ok: false, reason: 'private' });
      }
      resolve({ ok: true });
    });
  });
}

async function validateEndpoint(ep) {
  let u;
  try {
    u = new URL(ep);
  } catch (e) {
    return { ok: false, reason: 'bad-url' };
  }
  if (u.protocol !== 'https:') return { ok: false, reason: 'scheme' };
  if (!PUSH_ALLOW.some((re) => re.test(u.hostname))) return { ok: false, reason: 'host' };
  const r = await resolveAndCheck(u.hostname);
  if (!r.ok) return { ok: false, reason: r.reason };
  return { ok: true };
}

function sendPush(sub) {
  (async () => {
    if (FIXED) {
      const v = await validateEndpoint(sub.endpoint);
      if (!v.ok) return;
    }
    let u;
    try {
      u = new URL(sub.endpoint);
    } catch (e) {
      return;
    }
    const lib = u.protocol === 'https:' ? https : http;
    const body = crypto.randomBytes(64);
    const req = lib.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method: 'POST',
        headers: {
          authorization: 'vapid t=<simulated-es256-jwt>, k=<simulated-p256-public-key>',
          'content-encoding': 'aes128gcm',
          'content-type': 'application/octet-stream',
          ttl: '2419200',
          urgency: 'normal',
          'content-length': body.length,
        },
        timeout: 3000,
      },
      (r) => {
        r.resume();
      }
    );
    req.on('error', () => {});
    req.on('timeout', () => req.destroy());
    req.end(body);
  })();
}

function parseMultipart(buf, boundary) {
  const parts = [];
  const delim = Buffer.from('--' + boundary);
  let idx = buf.indexOf(delim);
  while (idx !== -1) {
    const start = idx + delim.length;
    if (buf.slice(start, start + 2).toString() === '--') break;
    const hdrEnd = buf.indexOf('\r\n\r\n', start);
    if (hdrEnd === -1) break;
    const headers = buf.slice(start + 2, hdrEnd).toString('utf8');
    const next = buf.indexOf(delim, hdrEnd + 4);
    if (next === -1) break;
    let data = buf.slice(hdrEnd + 4, next);
    if (data.slice(-2).toString() === '\r\n') data = data.slice(0, -2);
    const fnMatch = /filename="([^"]*)"/.exec(headers);
    const ctMatch = /content-type:\s*([^\r\n]+)/i.exec(headers);
    parts.push({
      filename: fnMatch ? fnMatch[1] : '',
      contentType: ctMatch ? ctMatch[1].trim() : 'application/octet-stream',
      data,
    });
    idx = next;
  }
  return parts;
}

const UPLOAD_ALLOW = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp',
  '.pdf', '.txt', '.doc', '.docx', '.xls', '.xlsx', '.zip', '.rar',
]);

const rateBuckets = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  const b = rateBuckets.get(key) || { start: now, count: 0 };
  if (now - b.start > windowMs) {
    b.start = now;
    b.count = 0;
  }
  b.count += 1;
  rateBuckets.set(key, b);
  return b.count <= limit;
}

function sniffImage(buf) {
  if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length >= 6 && buf.slice(0, 6).toString('ascii').startsWith('GIF8')) return 'gif';
  if (buf.length >= 12 && buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') return 'webp';
  return null;
}

function handleUpload(req, res, ctx) {
  const ct = req.headers['content-type'] || '';
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(ct);
  if (!m) return sendJson(res, 200, { code: 1, msg: '未接收到文件' });
  const parts = parseMultipart(ctx.raw, (m[1] || m[2]).trim());
  const f = parts.find((p) => p.filename);
  if (!f) return sendJson(res, 200, { code: 1, msg: '未接收到文件' });
  const ext = path.extname(f.filename).toLowerCase();
  if (!UPLOAD_ALLOW.has(ext)) {
    return sendJson(res, 200, { code: 1, msg: '不支持的文件类型: ' + ext });
  }
  if (FIXED) {
    const expect = { '.png': 'png', '.jpg': 'jpg', '.jpeg': 'jpg', '.gif': 'gif', '.webp': 'webp' }[ext];
    if (expect && sniffImage(f.data) !== expect) {
      return sendJson(res, 200, { code: 1, msg: '文件内容与扩展名不符' });
    }
  }
  db.seq.file += 1;
  const stored = Date.now() + '-' + crypto.randomBytes(16).toString('hex') + ext;
  db.files.set(stored, { filename: f.filename, contentType: f.contentType, data: f.data });
  sendJson(res, 200, {
    code: 0,
    msg: '上传成功',
    data: {
      filename: f.filename,
      path: '/uploads/common/' + stored,
      size: f.data.length,
      mimetype: f.contentType,
    },
  });
}

// ---- 公共路由 ----

route('POST', '/api/auth/login', { isPublic: true }, (req, res, ctx) => {
  const account = (ctx.body || {}).account;
  if (account === 'kftzc') {
    return sendJson(res, 200, { code: 0, msg: 'ok', data: { token: 'admin-token', role: 'admin' } });
  }
  if (account === '@xk5520') {
    return sendJson(res, 200, { code: 0, msg: 'ok', data: { token: 'user-token', role: 'user' } });
  }
  sendJson(res, 401, { code: 401, msg: '账号或密码错误' });
});

route('GET', '/api/auth/me', {}, (req, res, ctx) => {
  sendJson(res, 200, { code: 0, msg: 'success', data: ctx.user });
});

route('GET', '/api/push/vapid-key', { isPublic: true }, (req, res) => {
  sendJson(res, 200, {
    code: 0,
    msg: 'success',
    data: { publicKey: 'BOr7x4vQ8mL2sK1pZ9tN3wR6yU0cE5hJ8aF4gD2vX7bQ1nM6kP3sT9wY2zC8rL5uH0eA4jW7q' },
  });
});

route('POST', '/api/push/subscribe', {}, async (req, res, ctx) => {
  if (FIXED && !rateLimit('subscribe:' + ctx.user.account, 5, 60000)) {
    return sendJson(res, 429, { code: 429, msg: '请求过于频繁，请稍后再试' });
  }
  const { endpoint, p256dh, auth } = ctx.body || {};
  if (!endpoint || !p256dh || !auth) {
    return sendJson(res, 400, { code: 1, msg: '缺少字段' });
  }
  if (FIXED) {
    const v = await validateEndpoint(endpoint);
    if (!v.ok) return sendJson(res, 400, { code: 1, msg: '非法的推送地址', reason: v.reason });
  }
  db.seq.push += 1;
  const sub = { id: db.seq.push, endpoint, p256dh, auth, account: ctx.user.account };
  db.pushSubs.push(sub);
  sendJson(res, 200, { code: 0, msg: '订阅成功', data: { subscribed: true, id: sub.id } });
});

route('POST', '/api/push/unsubscribe', {}, (req, res, ctx) => {
  const endpoint = (ctx.body || {}).endpoint;
  const before = db.pushSubs.length;
  db.pushSubs = db.pushSubs.filter((s) => s.endpoint !== endpoint);
  const removed = before - db.pushSubs.length;
  sendJson(res, 200, {
    code: 0,
    msg: '取消订阅成功',
    data: { unsubscribed: removed > 0, removed },
  });
});

route('POST', '/api/chat/send', { isPublic: true }, (req, res, ctx) => {
  const { sessionKey, content } = ctx.body || {};
  if (!sessionKey || !content) {
    return sendJson(res, 400, { code: 1, msg: '缺少 sessionKey 或 content' });
  }
  const agent = sessionKey.split('_').pop();
  db.seq.message += 1;
  const msg = { id: db.seq.message, sessionKey, agent, content, at: new Date().toISOString() };
  db.messages.push(msg);
  sendJson(res, 200, { code: 0, msg: 'ok', data: { id: msg.id } });
  for (const sub of db.pushSubs.filter((s) => s.account === agent)) {
    sendPush(sub);
  }
});

route('POST', '/api/meeting/create', {}, (req, res, ctx) => {
  const b = ctx.body || {};
  if (FIXED && !b.title) {
    return sendJson(res, 400, { code: 1, msg: '缺少会议标题' });
  }
  db.seq.meeting += 1;
  const rec = {
    id: db.seq.meeting,
    meetingNo: crypto.randomBytes(5).toString('hex'),
    title: b.title || '新会议',
    account: ctx.user.account,
    status: 'active',
    createdAt: new Date().toISOString(),
  };
  db.meetings.push(rec);
  sendJson(res, 200, { code: 0, msg: '会议已创建', data: rec });
});

route('POST', '/api/meeting/end', {}, (req, res, ctx) => {
  const mid = (ctx.body || {}).meetingId;
  const rec = db.meetings.find((m) => String(m.id) === String(mid) || m.meetingNo === mid);
  if (!rec) return sendJson(res, 404, { code: 1, msg: '会议不存在' });
  rec.status = 'ended';
  sendJson(res, 200, { code: 0, msg: '会议已结束', data: { meetingId: mid, status: 'ended' } });
});

route('GET', '/api/meeting/my-active', {}, (req, res, ctx) => {
  const list = db.meetings.filter((m) => m.account === ctx.user.account && m.status === 'active');
  sendJson(res, 200, { code: 0, msg: 'success', data: list });
});

route('GET', '/api/chat-room-product/:id', {}, (req, res, ctx) => {
  const id = ctx.params.id;
  if (FIXED && !/^\d+$/.test(id)) {
    return sendJson(res, 404, { code: 404, msg: 'Cannot GET /api/chat-room-product/' + id });
  }
  sendJson(res, 200, { code: 1, msg: '商品不存在' });
});

route('GET', '/api/order/image/:name', { isPublic: true }, (req, res, ctx) => {
  const f = db.files.get(ctx.params.name);
  if (!f) return sendJson(res, 404, { code: 404, msg: '文件不存在' });
  res.writeHead(200, {
    'content-type': f.contentType,
    'content-length': f.data.length,
  });
  res.end(f.data);
});

// 已知的通用上传路由（BBR-29 对应入口），两种模式均存在
route('POST', '/api/upload', {}, handleUpload);

// ---- 仅 vuln 模式注册的隐藏路由（对应 BBR-34）----
if (!FIXED) {
  route('POST', '/api/files/upload', {}, handleUpload);

  route('POST', '/api/pangxie/create', {}, (req, res, ctx) => {
    db.seq.pangxie += 1;
    const rec = {
      id: db.seq.pangxie,
      productName: '新群聊',
      productCode: 'PX' + Date.now(),
      username: ctx.user.account,
    };
    db.pangxie.push(rec);
    sendJson(res, 200, { code: 0, msg: '创建成功', data: rec });
  });

  route('POST', '/api/panzhi/create', {}, (req, res, ctx) => {
    db.seq.panzhi += 1;
    const rec = {
      id: db.seq.panzhi,
      productName: '新群聊',
      productCode: 'PZ' + Date.now(),
      username: ctx.user.account,
    };
    db.panzhi.push(rec);
    sendJson(res, 200, { code: 0, msg: '创建成功', data: rec });
  });

  route('POST', '/api/user/renew', {}, (req, res) => {
    sendJson(res, 200, { code: 1, msg: '请选择续费套餐' });
  });
}

// ---- HTTP 入口 ----

const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendJson(res, 400, { code: 400, msg: 'bad request' });
  }
  const raw = await readBody(req);
  let body = null;
  const ct = req.headers['content-type'] || '';
  if (ct.includes('application/json') && raw.length) {
    try {
      body = JSON.parse(raw.toString('utf8'));
    } catch (e) {
      return sendJson(res, 400, { code: 400, msg: 'invalid json' });
    }
  }

  const found = findRoute(req.method, url.pathname);
  if (!found) {
    return sendJson(res, 404, { code: 404, msg: 'Cannot ' + req.method + ' ' + url.pathname });
  }

  const user = authenticate(req);
  if (!found.route.isPublic && !user) {
    return sendJson(res, 401, { code: 401, msg: '未提供认证 token，请先登录' });
  }

  try {
    await found.route.handler(req, res, { params: found.params, body, raw, user, url });
  } catch (e) {
    sendJson(res, 500, { code: 500, msg: 'internal error' });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('LISTENING ' + PORT + ' mode=' + MODE);
});

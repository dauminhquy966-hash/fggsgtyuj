'use strict';

// 本地隔离复现环境自测：分别启动 MODE=vuln 与 MODE=fixed 的服务，验证缺陷与修复行为。
// 运行：node test.js

const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const results = [];

function check(name, cond, detail) {
  results.push({ name, ok: !!cond, detail: detail || '' });
  console.log((cond ? 'PASS ' : 'FAIL ') + name + (detail ? ' :: ' + detail : ''));
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function request(port, method, p, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const headers = Object.assign({}, opts.headers || {});
    let payload = null;
    if (opts.body !== undefined) {
      if (Buffer.isBuffer(opts.body)) payload = opts.body;
      else if (typeof opts.body === 'string') payload = Buffer.from(opts.body);
      else {
        payload = Buffer.from(JSON.stringify(opts.body));
        if (!headers['content-type']) headers['content-type'] = 'application/json';
      }
    }
    if (opts.token) headers['authorization'] = 'Bearer ' + opts.token;
    if (payload) headers['content-length'] = payload.length;
    const req = http.request({ host: '127.0.0.1', port, path: p, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        let json = null;
        try {
          json = JSON.parse(raw.toString('utf8'));
        } catch (e) {}
        resolve({ status: res.statusCode, raw, json });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}

function startEcho() {
  return new Promise((resolve) => {
    const received = [];
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          bodyLen: Buffer.concat(chunks).length,
        });
        res.writeHead(200);
        res.end('ok');
      });
    });
    srv.listen(0, '127.0.0.1', () => resolve({ srv, port: srv.address().port, received }));
  });
}

function startServer(mode, port) {
  const child = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: Object.assign({}, process.env, { MODE: mode, PORT: String(port) }),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server start timeout (' + mode + ')')), 5000);
    child.stdout.on('data', (d) => {
      if (d.toString().includes('LISTENING')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (d) => process.stderr.write('[srv ' + mode + '] ' + d));
  });
}

function multipart(filename, contentType, data) {
  const boundary = '----lab' + Math.random().toString(16).slice(2);
  const head =
    '--' + boundary + '\r\n' +
    'Content-Disposition: form-data; name="file"; filename="' + filename + '"\r\n' +
    'Content-Type: ' + contentType + '\r\n\r\n';
  const tail = '\r\n--' + boundary + '--\r\n';
  return {
    body: Buffer.concat([Buffer.from(head), data, Buffer.from(tail)]),
    contentType: 'multipart/form-data; boundary=' + boundary,
  };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function runVuln(port, echoPort, echo) {
  console.log('\n== MODE=vuln ==');

  let r = await request(port, 'POST', '/api/pangxie/create', { body: {} });
  check('vuln: 匿名调用隐藏路由返回 401', r.status === 401, 'status=' + r.status);

  r = await request(port, 'POST', '/api/push/subscribe', {
    token: 'user-token',
    body: { endpoint: 'http://127.0.0.1:' + echoPort + '/pp', p256dh: 'x', auth: 'y' },
  });
  check(
    'vuln: 低权用户可订阅任意 http 回环地址',
    r.status === 200 && r.json && r.json.data && r.json.data.subscribed === true,
    'status=' + r.status + ' body=' + (r.json ? JSON.stringify(r.json) : r.raw.toString())
  );

  r = await request(port, 'POST', '/api/push/subscribe', {
    token: 'admin-token',
    body: { endpoint: 'http://127.0.0.1:' + echoPort + '/pp', p256dh: 'x', auth: 'y' },
  });
  check('vuln: 管理员订阅同一回环 endpoint', r.status === 200, 'status=' + r.status);

  r = await request(port, 'POST', '/api/chat/send', {
    body: { sessionKey: 'pz2026_k7f2q9m_kftzc', content: 'lab-trigger' },
  });
  check('vuln: 匿名 chat/send 触发成功', r.status === 200, 'status=' + r.status);
  await sleep(500);
  const hit = echo.received[0];
  check(
    'vuln: 服务端向订阅 endpoint 发出 POST（盲 POST-SSRF）',
    !!hit && hit.method === 'POST' && String(hit.headers.authorization || '').startsWith('vapid'),
    hit ? 'method=' + hit.method + ' auth=' + String(hit.headers.authorization).slice(0, 24) + '... len=' + hit.bodyLen : 'no request received'
  );

  let mp = multipart('note.txt', 'text/plain', Buffer.from('hello lab'));
  r = await request(port, 'POST', '/api/files/upload', {
    token: 'user-token',
    body: mp.body,
    headers: { 'content-type': mp.contentType },
  });
  check('vuln: /api/files/upload 接受 txt', r.status === 200 && r.json && r.json.code === 0, JSON.stringify(r.json));

  mp = multipart('x.html', 'text/html', Buffer.from('<h1>x</h1>'));
  r = await request(port, 'POST', '/api/files/upload', {
    token: 'user-token',
    body: mp.body,
    headers: { 'content-type': mp.contentType },
  });
  check('vuln: /api/files/upload 拒绝 .html', r.status === 200 && r.json && r.json.code === 1, JSON.stringify(r.json));

  mp = multipart('fake.png', 'image/png', Buffer.from('<html><script>alert(1)</script></html>'));
  r = await request(port, 'POST', '/api/files/upload', {
    token: 'user-token',
    body: mp.body,
    headers: { 'content-type': mp.contentType },
  });
  check('vuln: 伪装 .png 的 HTML 被接受（仅扩展名校验）', r.status === 200 && r.json && r.json.code === 0, JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/pangxie/create', { token: 'admin-token', body: {} });
  check('vuln: 空 body 创建 pangxie 记录', r.status === 200 && r.json && r.json.data && r.json.data.id === 1, JSON.stringify(r.json));

  r = await request(port, 'GET', '/api/chat-room-product/anything', { token: 'user-token' });
  check('vuln: 参数路由 catch-all 返回 200 商品不存在', r.status === 200 && r.json && r.json.msg === '商品不存在', JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/meeting/create', { token: 'admin-token', body: {} });
  const mid = r.json && r.json.data && r.json.data.meetingNo;
  check('vuln: 空 body 创建会议', r.status === 200 && !!mid, JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/meeting/end', { token: 'admin-token', body: { meetingId: mid } });
  check('vuln: 结束会议', r.status === 200 && r.json && r.json.data && r.json.data.status === 'ended', JSON.stringify(r.json));

  r = await request(port, 'GET', '/api/meeting/my-active', { token: 'admin-token' });
  check('vuln: my-active 为空', r.status === 200 && r.json && Array.isArray(r.json.data) && r.json.data.length === 0, JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/user/renew', { token: 'user-token', body: {} });
  check('vuln: /api/user/renew 可达', r.status === 200 && r.json && r.json.msg === '请选择续费套餐', JSON.stringify(r.json));
}

async function runFixed(port, echoPort, echo) {
  console.log('\n== MODE=fixed ==');
  const before = echo.received.length;

  let r = await request(port, 'POST', '/api/pangxie/create', { token: 'admin-token', body: {} });
  check('fixed: 隐藏路由已下线（404）', r.status === 404, 'status=' + r.status);

  r = await request(port, 'POST', '/api/files/upload', { token: 'admin-token', body: {} });
  check('fixed: /api/files/upload 已下线（404）', r.status === 404, 'status=' + r.status);

  r = await request(port, 'POST', '/api/user/renew', { token: 'admin-token', body: {} });
  check('fixed: /api/user/renew 已下线（404）', r.status === 404, 'status=' + r.status);

  r = await request(port, 'POST', '/api/push/subscribe', {
    token: 'user-token',
    body: { endpoint: 'http://127.0.0.1:' + echoPort + '/pp', p256dh: 'x', auth: 'y' },
  });
  check('fixed: 拒绝 http 回环 endpoint', r.status === 400 && r.json && r.json.reason === 'scheme', JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/push/subscribe', {
    token: 'user-token',
    body: { endpoint: 'https://evil.example.com/pp', p256dh: 'x', auth: 'y' },
  });
  check('fixed: 拒绝非白名单 https endpoint', r.status === 400 && r.json && r.json.reason === 'host', JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/push/subscribe', {
    token: 'user-token',
    body: { endpoint: 'https://127.0.0.1:' + echoPort + '/pp', p256dh: 'x', auth: 'y' },
  });
  check('fixed: 拒绝内网地址 https endpoint', r.status === 400, JSON.stringify(r.json));

  r = await request(port, 'POST', '/api/chat/send', {
    body: { sessionKey: 'pz2026_k7f2q9m_kftzc', content: 'lab-trigger-fixed' },
  });
  await sleep(400);
  check('fixed: 不再向非法订阅发送推送', echo.received.length === before, 'new=' + (echo.received.length - before));

  r = await request(port, 'GET', '/api/chat-room-product/anything', { token: 'user-token' });
  check('fixed: 非数字 id 返回 404', r.status === 404, 'status=' + r.status);

  r = await request(port, 'POST', '/api/meeting/create', { token: 'admin-token', body: {} });
  check('fixed: 空 body 建会返回 400', r.status === 400, 'status=' + r.status);

  const mp = multipart('note.txt', 'text/plain', Buffer.from('hello lab'));
  r = await request(port, 'POST', '/api/upload', {
    token: 'user-token',
    body: mp.body,
    headers: { 'content-type': mp.contentType },
  });
  check('fixed: 已知上传路由仍可用', r.status === 200 && r.json && r.json.code === 0, JSON.stringify(r.json));

  let mp2 = multipart('fake.png', 'image/png', Buffer.from('<html><script>alert(1)</script></html>'));
  r = await request(port, 'POST', '/api/upload', {
    token: 'user-token',
    body: mp2.body,
    headers: { 'content-type': mp2.contentType },
  });
  check('fixed: 伪装 .png 的 HTML 被拒（魔数校验）', r.status === 200 && r.json && r.json.code === 1, JSON.stringify(r.json));

  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
    'base64'
  );
  mp2 = multipart('real.png', 'image/png', png);
  r = await request(port, 'POST', '/api/upload', {
    token: 'user-token',
    body: mp2.body,
    headers: { 'content-type': mp2.contentType },
  });
  check('fixed: 合法 PNG 通过', r.status === 200 && r.json && r.json.code === 0, JSON.stringify(r.json));

  let saw429 = false;
  for (let i = 0; i < 8 && !saw429; i++) {
    r = await request(port, 'POST', '/api/push/subscribe', {
      token: 'user-token',
      body: { endpoint: 'https://evil.example.com/pp' + i, p256dh: 'x', auth: 'y' },
    });
    if (r.status === 429) saw429 = true;
  }
  check('fixed: subscribe 高频调用触发 429', saw429, 'saw429=' + saw429);
}

async function main() {
  const echo = await startEcho();
  const vulnPort = await freePort();
  const fixedPort = await freePort();
  let vulnChild;
  let fixedChild;
  try {
    vulnChild = await startServer('vuln', vulnPort);
    fixedChild = await startServer('fixed', fixedPort);
    await runVuln(vulnPort, echo.port, echo);
    await runFixed(fixedPort, echo.port, echo);
  } finally {
    if (vulnChild) vulnChild.kill();
    if (fixedChild) fixedChild.kill();
    echo.srv.close();
  }

  const failed = results.filter((r) => !r.ok);
  console.log('\n' + (results.length - failed.length) + '/' + results.length + ' checks passed');
  if (failed.length) {
    console.log('FAILED:');
    for (const f of failed) console.log(' - ' + f.name + ' :: ' + f.detail);
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

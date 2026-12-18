// phase40a isolated lab: minimal "caiji/xianyu"-shaped HTTP service that fetches a URL with
// node-fetch 2.6.7 (same library + same streaming br path as the target) and consumes the body.
// Loopback only. Usage: node nf_victim.js <targetUrl> <resultFile> <cpuFile>
'use strict';
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const fetch = require('./pkg/node_modules/node-fetch');

const [targetUrl, resultFile, cpuFile] = process.argv.slice(2);

if (cpuFile) {
  setInterval(() => {
    try {
      const c = process.cpuUsage();
      fs.writeFileSync(cpuFile, JSON.stringify({ ts: Date.now(), user: c.user, system: c.system }));
    } catch (e) { /* ignore */ }
  }, 250).unref();
}

function sha(b) { return crypto.createHash('sha256').update(b).digest('hex'); }

// Mirrors target behaviour (phase28): fetch -> br stream decompress; success -> 200 code:0, failure -> 500.
function callCaiji(url) {
  const t0 = Date.now();
  return fetch(url, { timeout: 15000 })
    .then((res) => res.arrayBuffer().then((ab) => {
      const buf = Buffer.from(ab);
      return { ok: true, http: res.status, bytes: buf.length, sha256: sha(buf), head: buf.slice(0, 48).toString('utf8'), ms: Date.now() - t0 };
    }))
    .catch((err) => ({ ok: false, error: String((err && err.message) || err), name: (err && err.name) || null, type: (err && err.type) || null, ms: Date.now() - t0 }));
}

function writeResult(o) {
  try { fs.writeFileSync(resultFile, JSON.stringify(o, null, 1)); } catch (e) { /* ignore */ }
}

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    let url = null;
    try { url = JSON.parse(body).url; } catch (e) { /* ignore */ }
    if (req.method !== 'POST' || req.url !== '/api/caiji/xianyu' || !url) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{"code":404}');
      return;
    }
    callCaiji(url).then((r) => {
      const out = Object.assign({ route: '/api/caiji/xianyu', url }, r);
      writeResult(out);
      if (r.ok) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 0, msg: '采集成功', bytes: r.bytes }));
      } else {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 500, msg: '服务器内部错误' }));
      }
    });
  });
});

server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  const payload = JSON.stringify({ url: targetUrl });
  const req = http.request({ host: '127.0.0.1', port, path: '/api/caiji/xianyu', method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } }, (res) => {
    let rb = '';
    res.on('data', (c) => { rb += c; });
    res.on('end', () => {
      try { fs.appendFileSync(resultFile + '.http', JSON.stringify({ status: res.statusCode, body: rb }) + '\n'); } catch (e) { /* ignore */ }
      server.close();
      setTimeout(() => process.exit(0), 50);
    });
  });
  req.on('error', (e) => { try { fs.appendFileSync(resultFile + '.http', JSON.stringify({ error: String(e && e.message) }) + '\n'); } catch (x) { /* ignore */ } process.exit(1); });
  req.end(payload);
});

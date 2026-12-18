#!/usr/bin/env node
'use strict';
/*
 * Phase27 probe: (1) HTTP/2 SETTINGS + TLS fingerprint via CONNECT tunnel; (2) body-parser Content-Encoding: br test.
 * Single-threaded, 2s spacing, no tokens, read-only except one empty login body (no account touched).
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const tls = require('tls');
const http2 = require('http2');
const https = require('https');
const zlib = require('zlib');

const HOST = 'yjkftzczczc.yjkft.bbroot.com';
const PROXY = { host: '127.0.0.1', port: 7897 };
const OUTDIR = path.join(__dirname, 'evidence');
fs.mkdirSync(OUTDIR, { recursive: true });
const TS = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
const OUT = path.join(OUTDIR, 'p27_h2_brotli_' + TS + '.json');
const log = { ts: new Date().toISOString(), host: HOST, proxy: 'http://127.0.0.1:7897', probes: [] };
const save = () => fs.writeFileSync(OUT, JSON.stringify(log, null, 1));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function tunnel() {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: PROXY.host, port: PROXY.port, method: 'CONNECT',
      path: HOST + ':443', headers: { Host: HOST + ':443' }, timeout: 20000,
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode === 200) resolve(socket);
      else reject(new Error('CONNECT ' + res.statusCode));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('connect timeout')));
    req.end();
  });
}

function tlsOver(socket, alpn) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ socket, servername: HOST, ALPNProtocols: alpn, rejectUnauthorized: false });
    s.once('secureConnect', () => resolve(s));
    s.once('error', reject);
  });
}

async function h2Probe() {
  const raw = await tunnel();
  const tlsSock = await tlsOver(raw, ['h2']);
  const info = {
    alpn: tlsSock.alpnProtocol,
    protocol: tlsSock.getProtocol(),
    cipher: tlsSock.getCipher() && tlsSock.getCipher().name,
  };
  const cert = tlsSock.getPeerCertificate();
  if (cert && cert.subject) {
    info.peerCert = {
      subject: cert.subject, issuer: cert.issuer,
      valid_from: cert.valid_from, valid_to: cert.valid_to,
    };
  }
  const client = http2.connect('https://' + HOST + ':443', { createConnection: () => tlsSock });
  const rec = { name: 'h2_settings', tls: info };
  await new Promise((resolve) => {
    let done = false;
    const finish = () => { if (!done) { done = true; resolve(); } };
    client.on('remoteSettings', (s) => { rec.remoteSettings = s; });
    client.on('localSettings', (s) => { rec.localSettings = s; });
    client.on('error', (e) => { rec.error = String((e && e.message) || e); finish(); });
    client.on('connect', () => {
      const req = client.request({ ':method': 'GET', ':path': '/', 'user-agent': UA, accept: '*/*' });
      const chunks = [];
      req.on('response', (h) => { rec.status = h[':status']; rec.headers = h; });
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const buf = Buffer.concat(chunks);
        rec.bodyLen = buf.length;
        rec.bodyHead = buf.slice(0, 200).toString('utf8');
        finish();
      });
      req.on('error', (e) => { rec.reqError = String((e && e.message) || e); finish(); });
      req.end();
      setTimeout(() => { rec.timeout = true; try { req.close(); } catch (e) {} finish(); }, 15000);
    });
  });
  try { client.close(); } catch (e) {}
  try { tlsSock.destroy(); } catch (e) {}
  log.probes.push(rec); save();
  console.log('h2:', JSON.stringify({
    status: rec.status, alpn: info.alpn, cipher: info.cipher,
    remoteSettings: rec.remoteSettings, headers: rec.headers, bodyLen: rec.bodyLen,
  }));
}

async function postProbe(name, encoding, bodyBuf) {
  const raw = await tunnel();
  const tlsSock = await tlsOver(raw, ['http/1.1']);
  const head = [
    'POST /api/auth/login HTTP/1.1',
    'Host: ' + HOST,
    'User-Agent: ' + UA,
    'Content-Type: application/json',
    'Accept: application/json, text/plain, */*',
    'Origin: https://' + HOST,
    'Content-Length: ' + bodyBuf.length,
    'Connection: close',
  ];
  if (encoding) head.push('Content-Encoding: ' + encoding);
  const rec = { name, encoding: encoding || 'identity', bodyLen: bodyBuf.length };
  await new Promise((resolve) => {
    const chunks = [];
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      const b = Buffer.concat(chunks);
      const sep = b.indexOf('\r\n\r\n');
      const rawHead = (sep >= 0 ? b.slice(0, sep) : b).toString('utf8');
      const body = sep >= 0 ? b.slice(sep + 4) : Buffer.alloc(0);
      const m = rawHead.match(/^HTTP\/1\.[01]\s+(\d+)/);
      rec.status = m ? parseInt(m[1], 10) : null;
      rec.respHeaders = rawHead;
      rec.respLen = body.length;
      rec.respHead = body.slice(0, 300).toString('utf8');
      resolve();
    };
    tlsSock.on('data', (c) => chunks.push(c));
    tlsSock.on('end', finish);
    tlsSock.on('close', finish);
    tlsSock.on('error', (e) => { rec.error = String((e && e.message) || e); finish(); });
    setTimeout(() => { rec.timeout = true; try { tlsSock.destroy(); } catch (e) {} finish(); }, 15000);
    tlsSock.write(head.join('\r\n') + '\r\n\r\n');
    tlsSock.write(bodyBuf);
  });
  try { tlsSock.destroy(); } catch (e) {}
  log.probes.push(rec); save();
  console.log(name, '->', rec.status, String(rec.respHead || rec.error || '').replace(/\s+/g, ' ').slice(0, 200));
}

(async () => {
  const postOnly = process.argv.includes('--post-only');
  if (!postOnly) { await h2Probe(); await sleep(2000); }
  const plain = Buffer.from('{}');
  await postProbe('identity', null, plain); await sleep(2000);
  await postProbe('gzip', 'gzip', zlib.gzipSync(plain)); await sleep(2000);
  await postProbe('br', 'br', zlib.brotliCompressSync(plain)); await sleep(2000);
  await postProbe('br_invalid', 'br', Buffer.from([0xff, 0xff, 0xff, 0xff])); await sleep(1000);
  console.log('saved', OUT);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });

// phase37a isolated lab: direct zlib calls (control for the non-streaming path only; NOT the target path).
// Usage: node nf_direct.js <sync|stream> <hex|drain>
'use strict';
const zlib = require('zlib');
const mode = process.argv[2];
let buf;
if ((process.argv[3] || '') === 'drain') {
  const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
  const pre = hex('8b000046a440861f6aaf2f0409414a104902a57a74f8fdaf473dea518f7ad4a31e');
  const unit = hex('f5a8473dea518f7ad4a31e');
  const suf = hex('528fe207');
  const n = 2097151;
  buf = Buffer.alloc(pre.length + unit.length * n + suf.length + 65 + 1);
  let off = 0;
  pre.copy(buf, off); off += pre.length;
  for (let i = 0; i < n; i++) { unit.copy(buf, off); off += unit.length; }
  suf.copy(buf, off); off += suf.length;
  buf.fill(0x20, off, off + 65); off += 65;
  buf[off] = 0x03;
} else {
  buf = Buffer.from((process.argv[3] || '').replace(/\s+/g, ''), 'hex');
}
const t0 = Date.now();
if (mode === 'sync') {
  try {
    const out = zlib.brotliDecompressSync(buf);
    console.log(JSON.stringify({ mode, ok: true, out: out.length, head: out.slice(0, 80).toString('utf8'), ms: Date.now() - t0 }));
  } catch (e) {
    console.log(JSON.stringify({ mode, ok: false, code: e.code, errno: e.errno, msg: e.message, ms: Date.now() - t0 }));
  }
} else {
  const d = zlib.createBrotliDecompress();
  let n = 0;
  d.on('data', (c) => { n += c.length; });
  d.on('error', (e) => { console.log(JSON.stringify({ mode, ok: false, code: e.code, errno: e.errno, msg: e.message, ms: Date.now() - t0 })); process.exit(0); });
  d.on('end', () => { console.log(JSON.stringify({ mode, ok: true, out: n, ms: Date.now() - t0 })); process.exit(0); });
  d.end(buf);
  setTimeout(() => { console.log(JSON.stringify({ mode, ok: null, note: 'no end/error within 5s', ms: Date.now() - t0 })); process.exit(0); }, 5000);
}

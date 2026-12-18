// Phase35a: llhttp malformed-response battery — compare error strings across Node 20.19.5..20.20.2
const http = require('http');
const net = require('net');

const payloads = {
  bad_header_no_colon: 'HTTP/1.1 200 OK\r\nBad Header\r\n\r\n',
  bad_content_length: 'HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n',
  bad_chunk_size: 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n',
  weird_status: 'HTTP/1.1 999 Weird\r\n\r\n',
  ctl_header: 'HTTP/1.1 200 OK\r\nX-A: \x01\x02\r\n\r\n',
  huge_header: 'HTTP/1.1 200 OK\r\nX-Big: ' + 'a'.repeat(20000) + '\r\n\r\n',
  bad_version: 'HTTP/9.9 200 OK\r\n\r\n',
  icy: 'ICY 200 OK\r\n\r\n',
  neg_length: 'HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n',
  space_header: 'HTTP/1.1 200 OK\r\nX-A : b\r\n\r\n',
  double_cl: 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nab',
  te_and_cl: 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n',
  empty: '',
  only_crlf: '\r\n\r\n',
  bad_status_code: 'HTTP/1.1 20x OK\r\n\r\n',
  http2_preface: 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n',
};

function probe(payload) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => { try { sock.end(payload); } catch (e) {} });
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      let done = false;
      const fin = (v) => { if (!done) { done = true; try { srv.close(); } catch (e) {} resolve(v); } };
      const req = http.get({ host: '127.0.0.1', port, path: '/' }, (res) => {
        res.resume();
        res.on('end', () => fin('OK status ' + res.statusCode));
        res.on('error', (e) => fin('RESP-ERR ' + e.message));
      });
      req.on('error', (e) => fin(e.message));
      req.setTimeout(2500, () => { req.destroy(); fin('TIMEOUT'); });
    });
  });
}

(async () => {
  const out = { version: process.version, llhttp: process.versions.llhttp, results: {} };
  for (const k of Object.keys(payloads)) out.results[k] = await probe(payloads[k]);
  console.log(JSON.stringify(out, null, 1));
})();

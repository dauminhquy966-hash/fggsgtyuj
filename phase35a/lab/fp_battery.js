// Phase35a: Node version fingerprint battery (black-box oracle calibration).
// Runs purely local; prints JSON of version-dependent error strings.
const http = require('http');
const net = require('net');
const zlib = require('zlib');

const out = { version: process.version, v8: process.versions.v8, openssl: process.versions.openssl, llhttp_ver: process.versions.llhttp, brotli: process.versions.brotli, modules: process.versions.modules };

const jsonInputs = [
  ['empty_obj_close', '{"a":}'],
  ['open_brace', '{'],
  ['trailing_comma_obj', '{"a":1,}'],
  ['missing_colon', '{"a" 1}'],
  ['missing_comma', '{"a":1 "b":2}'],
  ['trailing_garbage', '{"a":1}x'],
  ['truncated_true', 'tru'],
  ['leading_zero', '01'],
  ['single_quote', "'a'"],
  ['bad_unicode_escape', '"\\u12"'],
  ['bad_escape', '"\\x"'],
  ['num_leading_zero_in_obj', '{"a":01}'],
  ['trailing_comma_arr', '[1,]'],
  ['plus_number', '{"a":+1}'],
  ['raw_newline_in_string', '"a\nb"'],
  ['bad_exponent', '{"a":1e}'],
  ['colon_only', ':'],
  ['bracket_close', ']'],
  ['empty', ''],
  ['spaces', '   '],
  ['nan', 'NaN'],
  ['two_values', '1 2'],
  ['comment', '{"a":1/*x*/}'],
  ['unterminated_string', '"abc'],
  ['unterminated_string_escape', '"abc\\'],
  ['invalid_utf8_escape', '"\\uD800"'],
  ['minus_only', '-'],
  ['decimal_dot', '1.'],
  ['exp_plus', '1e+'],
  ['obj_trailing_comma_str', '{"a":1,"b":}'],
];
out.json = {};
for (const [name, s] of jsonInputs) {
  try { JSON.parse(s); out.json[name] = 'OK'; }
  catch (e) { out.json[name] = e.message; }
}

// Other V8/Node error messages that could be surfaced by an app
const misc = [
  ['url_bad1', () => new URL('http://')],
  ['url_bad2', () => new URL('not a url')],
  ['url_bad3', () => new URL('http://exa mple.com')],
  ['uri_malformed', () => decodeURIComponent('%')],
  ['uri_malformed2', () => decodeURIComponent('%E0%A4%A')],
  ['buffer_bad_enc', () => Buffer.from('x', 'nope-enc')],
  ['textdecoder_bad', () => new TextDecoder('nope-enc')],
  ['zlib_bad_brotli', () => zlib.brotliDecompressSync(Buffer.from([0x21, 0x00, 0x00]))],
  ['zlib_bad_gzip', () => zlib.gunzipSync(Buffer.from('notgzip'))],
  ['zlib_bad_deflate', () => zlib.inflateSync(Buffer.from('notdeflate'))],
  ['brotli_const_block_switch', () => (zlib.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH === undefined ? 'ABSENT' : zlib.constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH)],
];
out.misc = {};
for (const [name, fn] of misc) {
  try { out.misc[name] = String(fn()); }
  catch (e) { out.misc[name] = (e.name || 'Error') + ': ' + e.message + ' | code=' + (e.code || ''); }
}

// llhttp parse error string when an http client gets a non-HTTP banner (like SSH / MySQL greeting)
function llhttpProbe(payload) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => { sock.end(payload); });
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      const req = http.get({ host: '127.0.0.1', port, path: '/' }, (res) => { res.resume(); res.on('end', () => { srv.close(); resolve('OK status ' + res.statusCode); }); });
      req.on('error', (e) => { srv.close(); resolve(e.message); });
      req.setTimeout(3000, () => { req.destroy(); srv.close(); resolve('TIMEOUT'); });
    });
  });
}

(async () => {
  out.llhttp = {
    ssh_banner: await llhttpProbe('SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7\r\n'),
    mysql_bin: await llhttpProbe(Buffer.from([0x4a, 0x00, 0x00, 0x00, 0x0a, 0x38, 0x2e, 0x30, 0x2e, 0x33, 0x00])),
    garbage: await llhttpProbe(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04])),
    partial_http: await llhttpProbe('GET / HTTP/1.1\r\nBad Header\r\n\r\n'),
  };
  console.log(JSON.stringify(out, null, 1));
})();

const ins = ['{bad', '{"a":1', '{"account":"a","password":"b"} extra', '{"a":}'];
const out = { version: process.version, m: {} };
for (const s of ins) { try { JSON.parse(s); out.m[s] = 'OK'; } catch (e) { out.m[s] = e.message; } }
console.log('@@' + JSON.stringify(out));

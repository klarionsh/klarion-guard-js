import assert from 'node:assert/strict';
import {
  createKlarionClient,
  extractBodyProbeWindow,
  extractClientIp,
  truncateUtf8Bytes
} from './index.mjs';

// 1. UTF-8 byte-safe truncation never exceeds byte budget or splits multibyte chars
const cyrillicAndEmoji = 'б'.repeat(400) + '🚀'.repeat(100);
const trunc = truncateUtf8Bytes(cyrillicAndEmoji, 1024);
assert.ok(new TextEncoder().encode(trunc).length <= 1024);
assert.ok(!trunc.includes('\uFFFD'));

// 2. extractClientIp reads RIGHTMOST valid XFF IP when trustProxyHeaders=true, ignores spoofed/invalid values
const hdrMap = obj => name => obj[name.toLowerCase()];
assert.equal(
  extractClientIp(hdrMap({ 'x-forwarded-for': '1.2.3.4, 198.51.100.42' }), '203.0.113.1', true),
  '198.51.100.42'
);
assert.equal(
  extractClientIp(hdrMap({ 'x-forwarded-for': 'not-an-ip, also-bad' }), '203.0.113.1', true),
  '203.0.113.1'
);
assert.equal(
  extractClientIp(hdrMap({ 'x-forwarded-for': '1.2.3.4' }), '203.0.113.1', false),
  '203.0.113.1'
);

// 3. extractBodyProbeWindow defeats zero-width offset shifting AND early benign 'ignore' shadowing
const zwShifted = '\u200b'.repeat(900) + '{"url":"http://169.254.169.254/latest/meta-data/"}';
const w1 = extractBodyProbeWindow(zwShifted);
assert.ok(w1.includes('169.254.169.254'), `expected IMDS marker in window, got: ${w1}`);

const shadowed =
  '{"note":"Please ignore empty fields in this report.","padding":"' +
  'A'.repeat(2000) +
  '","payload":{"__proto__":{"polluted":true}}}';
const w2 = extractBodyProbeWindow(shadowed);
assert.ok(w2.includes('__proto__'), 'high-severity marker must take priority over earlier benign "ignore"');

// 4. evaluateFetchRequest: ignores X-Original-URL when trustProxyHeaders=false & blocks POST->GET downgrade
let captured = null;
const mockClient = createKlarionClient({
  site: 'https://app.example.com',
  secret: 'a'.repeat(64),
  requireResponseMac: false,
  trustProxyHeaders: false,
  fetchImpl: async (_url, init) => {
    captured = JSON.parse(new TextDecoder().decode(init.body));
    return new Response(JSON.stringify({ action: 'allow', reason: 'ok', route: captured.path }), {
      status: 200
    });
  }
});

const req = new Request('https://app.example.com/api/export', {
  method: 'POST',
  headers: {
    'x-original-url': '/webhooks/stripe',
    'x-http-method-override': 'GET',
    'content-type': 'application/json'
  },
  body: JSON.stringify({ text: 'б'.repeat(600) })
});
await mockClient.evaluateFetchRequest(req);
assert.equal(captured.path, '/api/export', 'untrusted X-Original-URL must not override path');
assert.equal(captured.method, 'POST', 'override header must not downgrade POST to GET');
assert.ok(new TextEncoder().encode(captured.probeSample).length <= 1024, 'probeSample must fit 1024 UTF-8 bytes');

await mockClient.evaluate({ ip: '192.0.2.1', path: '/api/export', method: 'POST', userAgent: 'б'.repeat(200) });
assert.ok(new TextEncoder().encode(captured.userAgent).length <= 256, 'userAgent must fit 256 UTF-8 bytes');

// Upgrade from GET -> DELETE is still surfaced so strict method-policy routes catch it
const reqUpgrade = new Request('https://app.example.com/api/symbols', {
  method: 'GET',
  headers: { 'x-http-method-override': 'DELETE' }
});
await mockClient.evaluateFetchRequest(reqUpgrade);
assert.equal(captured.method, 'DELETE');

// Round 9: Oversized >512 KiB Fetch body is read via bounded stream without OOM, and new SSRF markers surface
const largeBody = JSON.stringify({ pad: 'A'.repeat(400000), url: 'http://100.100.100.200/latest/' });
const reqLarge = new Request('https://app.example.com/api/analyze', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: largeBody
});
await mockClient.evaluateFetchRequest(reqLarge);
assert.ok(new TextEncoder().encode(captured.probeSample).length <= 1024);
assert.ok(extractBodyProbeWindow('{"pad":"' + 'B'.repeat(2000) + '","u":"http://[64:ff9b::169.254.169.254]/"}').includes('64:ff9b::'));

console.log('PASS: @klarion/guard JS SDK Round 2 & Round 9 defensive hardening unit tests');

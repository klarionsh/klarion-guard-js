import assert from 'node:assert/strict';
import { createKlarionClient, computeJa4h, decisionToResponse } from './index.mjs';

const endpoint = process.env.KLARION_TEST_ENDPOINT || 'http://127.0.0.1:8080';
const site = process.env.KLARION_TEST_SITE;
const secret = process.env.KLARION_TEST_SECRET;

assert.ok(site && secret, 'Set KLARION_TEST_SITE and KLARION_TEST_SECRET to run live E2E');

// 1. Unit check JA4H determinism
const ja4h = await computeJa4h('GET', [
  ['host', 'api.example.com'],
  ['user-agent', 'Mozilla/5.0 Safari/605.1.15'],
  ['accept-language', 'en-US,en;q=0.9'],
  ['cookie', 'session=1']
]);
assert.match(ja4h, /^ge11cn03enus_[0-9a-f]{12}$/);

const client = createKlarionClient({
  site,
  secret,
  endpoint,
  timeoutMs: 1000,
  requireResponseMac: true,
  failClosed: false
});

// 2. Clean Safari human -> allowed with verified v1 response MAC & Ed25519 receipt
const human = await client.evaluate({
  ip: '192.0.2.71',
  path: '/api/symbols',
  method: 'GET',
  userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) Safari/605.1.15',
  ja4h
});
assert.equal(human.action, 'allow');
assert.equal(decisionToResponse(human), null);
assert.ok(human.receipt?.proof?.signature, 'Ed25519 receipt signature present');

// 3. Autonomous AI agent hits /openapi.json honeypot -> decoy JSON response
const decoy = await client.evaluate({
  ip: '198.51.100.171',
  path: '/openapi.json',
  method: 'GET',
  userAgent: 'OpenHands/0.9',
  missingBrowserHeaders: true
});
assert.equal(decoy.action, 'decoy');
const decoyResp = decisionToResponse(decoy);
assert.equal(decoyResp?.status, 200);

// 4. JWT alg:none tampering -> instant 403 block
const blocked = await client.evaluate({
  ip: '198.51.100.172',
  path: '/api/analyze',
  method: 'POST',
  probeSample: 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJyb2xlIjoiYWRtaW4ifQ.'
});
assert.equal(blocked.action, 'block');
assert.equal(blocked.reason, 'auth-tampering-probe');
const blockResp = decisionToResponse(blocked);
assert.equal(blockResp?.status, 403);

// 5. Fail-open safety when gateway port is unreachable
const offlineClient = createKlarionClient({
  site,
  secret,
  endpoint: 'http://127.0.0.1:1',
  timeoutMs: 80,
  failClosed: false
});
const fallback = await offlineClient.evaluate({ ip: '192.0.2.71', path: '/api/symbols', method: 'GET' });
assert.equal(fallback.action, 'allow');
assert.equal(fallback.failOpen, true);

console.log('PASS: @klarion/guard JS/TS SDK live E2E (JA4H + HMAC + Response MAC + Decoy + Block + Fail-Open)');

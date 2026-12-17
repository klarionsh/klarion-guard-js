/**
 * @klarion/guard — Official Zero-Dependency SDK for Klarion Guard Cloud (https://klarion.sh)
 *
 * Works identically across Node.js 20+, Express, Next.js Edge Middleware, and Cloudflare Workers
 * using standard Web Crypto (`crypto.subtle`) and Fetch API.
 *
 * Features:
 * - Signed HMAC-SHA256 request envelopes + constant-time v1 response MAC verification
 * - Automatic JA4H HTTP header-order fingerprinting + Sec-CH-UA + canary credential extraction
 * - Native handling of decoy honeypots, Shadow Mirage, throttles (429), and blocks (403)
 * - Configurable fail-open timeout (default 150ms) so Klarion never degrades origin availability
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

/**
 * Safely truncate a JS string to at most `maxBytes` UTF-8 bytes without splitting
 * multi-byte UTF-8 sequences or UTF-16 surrogate pairs.
 */
export function truncateUtf8Bytes(str, maxBytes) {
  const s = String(str ?? '');
  if (maxBytes <= 0 || !s) return '';
  const bytes = enc.encode(s);
  if (bytes.length <= maxBytes) return s;
  let end = maxBytes;
  // Walk back past UTF-8 continuation bytes (10xxxxxx)
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) {
    end--;
  }
  return dec.decode(bytes.subarray(0, end));
}

function isValidIp(raw) {
  if (typeof raw !== 'string') return false;
  const s = raw.trim();
  if (!s || s.length > 45 || s.includes('%')) return false;
  // IPv4 strict check
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    return s.split('.').every(p => {
      if (p.length > 1 && p.startsWith('0')) return false;
      const n = Number(p);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  // IPv6 check (including IPv4-mapped ::ffff:a.b.c.d)
  if (s.includes(':') && /^[0-9a-fA-F:.]+$/.test(s)) {
    const doubleColons = s.split('::').length - 1;
    if (doubleColons > 1) return false;
    return true;
  }
  return false;
}

function sanitizeGatewayPath(rawPath) {
  let p = String(rawPath || '/').split('?')[0].split('#')[0];
  p = p.replace(/[\x00-\x1f\x7f]/g, '');
  if (!p.startsWith('/')) p = '/' + p;
  return truncateUtf8Bytes(p, 512) || '/';
}

function toHex(buf) {
  const bytes = new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

async function hmacSha256HexWithKey(keyPromise, messageBytes) {
  const key = await keyPromise;
  const sig = await crypto.subtle.sign('HMAC', key, messageBytes);
  return toHex(sig);
}

async function sha256Hex(str) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return toHex(digest);
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/**
 * Compute a compact JA4H-style HTTP header-order fingerprint for drift & spoof detection.
 * Preserves header order (excluding cookie/referer/host), method prefix, cookie/referer flags, and language.
 */
export async function computeJa4h(method, headerEntries) {
  const m = String(method || 'GET').toLowerCase().slice(0, 2).padEnd(2, 'x');
  let hasCookie = false;
  let hasReferer = false;
  let lang = '0000';
  const orderedNames = [];

  for (const [rawKey, rawVal] of headerEntries) {
    const k = String(rawKey || '').toLowerCase();
    if (!k) continue;
    if (k === 'cookie') {
      hasCookie = true;
      continue;
    }
    if (k === 'referer') {
      hasReferer = true;
      continue;
    }
    if (k === 'accept-language' && typeof rawVal === 'string') {
      const cleaned = rawVal.toLowerCase().replace(/[^a-z]/g, '');
      if (cleaned.length >= 2) lang = cleaned.slice(0, 4).padEnd(4, '0');
    }
    orderedNames.push(k);
  }

  const count = String(Math.min(99, orderedNames.length)).padStart(2, '0');
  const orderHash = (await sha256Hex(orderedNames.join(','))).slice(0, 12);
  return `${m}11${hasCookie ? 'c' : 'n'}${hasReferer ? 'r' : 'n'}${count}${lang}_${orderHash}`;
}

function extractCanaryToken(getHeader) {
  const auth = getHeader('authorization') || '';
  const bearer = auth.match(/^Bearer\s+(kg_canary_[A-Za-z0-9_-]{8,110})$/i);
  if (bearer) return bearer[1];
  for (const h of ['x-api-key', 'x-klarion-canary', 'x-auth-token']) {
    const v = (getHeader(h) || '').trim();
    if (v.startsWith('kg_canary_') && v.length <= 128) return v;
  }
  return undefined;
}

function extractJwtHeaderPrefix(getHeader) {
  const auth = getHeader('authorization') || '';
  const m = auth.match(/Bearer\s+([A-Za-z0-9_-]{8,96})\./i);
  if (!m) return '';
  // Forward only the unauthenticated JWT header segment before the first '.' (never claims or secrets).
  return `Bearer ${m[1]}.`;
}

function isInspectableContentType(ct) {
  const lower = String(ct || '').toLowerCase();
  if (!lower) return true;
  return (
    lower.includes('json') ||
    lower.includes('application/x-www-form-urlencoded') ||
    lower.includes('multipart/form-data') ||
    lower.includes('text/') ||
    lower.includes('graphql') ||
    lower.includes('xml') ||
    lower.includes('csp-report')
  );
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function resolveEffectiveMethod(baseMethod, getHeader, searchParams) {
  const base = String(baseMethod || 'GET').trim().toUpperCase() || 'GET';
  let candidate = '';
  for (const h of ['x-http-method-override', 'x-method-override', 'x-original-method']) {
    const raw = (getHeader(h) || '').trim().toUpperCase();
    if (raw && /^[A-Z]{3,16}$/.test(raw)) {
      candidate = raw;
      break;
    }
  }
  if (!candidate) {
    const qOverride = (searchParams?.get?.('_method') || '').trim().toUpperCase();
    if (qOverride && /^[A-Z]{3,16}$/.test(qOverride)) {
      candidate = qOverride;
    }
  }
  if (!candidate) return base;
  // Never allow an override header/query to downgrade an unsafe method (POST/PUT/PATCH/DELETE)
  // into a safe read method (GET/HEAD/OPTIONS), which would mask write routes from policy checks.
  if (!SAFE_METHODS.has(base) && SAFE_METHODS.has(candidate)) {
    return base;
  }
  return candidate;
}

function resolveEffectivePath(rawPath, getHeader, trustProxyHeaders = false) {
  if (trustProxyHeaders) {
    for (const h of ['x-original-url', 'x-rewrite-url']) {
      const raw = (getHeader(h) || '').trim();
      if (raw.startsWith('/')) {
        return sanitizeGatewayPath(raw);
      }
    }
  }
  return sanitizeGatewayPath(rawPath);
}

function tailUtf8Bytes(str, maxBytes) {
  if (!str || maxBytes <= 0) return '';
  const raw = enc.encode(str);
  if (raw.length <= maxBytes) return str;
  let start = raw.length - maxBytes;
  while (start < raw.length && (raw[start] & 0xc0) === 0x80) start++;
  return dec.decode(raw.subarray(start));
}

// Bounded structural head + tail excerpt forwarded to Klarion Guard for server-side analysis.
export function extractBodyProbeWindow(rawText) {
  if (!rawText) return '';
  const rawBytes = enc.encode(rawText);
  if (rawBytes.length <= 768) return rawText;
  return `${truncateUtf8Bytes(rawText, 384)} ${tailUtf8Bytes(rawText, 384)}`;
}

function combineProbeSamples(parts) {
  const joined = parts.filter(Boolean).join(' ').trim();
  return joined ? truncateUtf8Bytes(joined, 1024) : undefined;
}

export function extractClientIp(getHeader, fallbackIp = '127.0.0.1', trustProxyHeaders = false) {
  if (trustProxyHeaders) {
    for (const h of ['cf-connecting-ip', 'x-real-ip']) {
      const raw = (getHeader(h) || '').trim();
      if (isValidIp(raw)) return raw;
    }
    const xff = getHeader('x-forwarded-for');
    if (xff) {
      // Take the RIGHTMOST valid IP appended by the trusted reverse proxy (cannot be spoofed by client)
      const parts = xff.split(',');
      for (let i = parts.length - 1; i >= 0; i--) {
        const cand = parts[i].trim();
        if (isValidIp(cand)) return cand;
      }
    }
  }
  return isValidIp(fallbackIp) ? fallbackIp.trim() : '127.0.0.1';
}

function missingBrowserHeaders(getHeader) {
  const accept = getHeader('accept') || '';
  const lang = getHeader('accept-language') || '';
  const secFetch = getHeader('sec-fetch-mode') || getHeader('sec-fetch-site') || '';
  return !accept && !lang && !secFetch;
}

/**
 * Create a reusable Klarion Guard Cloud client.
 */
export function createKlarionClient(options) {
  const {
    site,
    secret,
    endpoint = 'https://klarion.sh',
    timeoutMs = 150,
    failClosed = false,
    requireResponseMac = true,
    trustProxyHeaders = false,
    fetchImpl = globalThis.fetch
  } = options || {};

  if (!site || !secret) {
    throw new Error('@klarion/guard requires `site` (origin URL) and `secret` (edge HMAC secret).');
  }
  const decisionUrl = `${endpoint.replace(/\/$/, '')}/v1/decision`;
  // Cache imported Web Crypto HMAC key across requests (avoids 2x importKey overhead per evaluation)
  const hmacKeyPromise = importHmacKey(secret);

  async function evaluate(input) {
    const safeIp = isValidIp(input.ip) ? input.ip.trim() : '127.0.0.1';
    const payload = {
      site,
      ip: safeIp,
      path: sanitizeGatewayPath(input.path || '/'),
      method: (input.method || 'GET').toUpperCase().slice(0, 32)
    };
    if (input.identity) payload.identity = input.identity;
    if (input.session) payload.session = input.session;
    if (typeof input.verifiedAt === 'number') payload.verifiedAt = input.verifiedAt;
    if (input.canaryToken) payload.canaryToken = truncateUtf8Bytes(input.canaryToken, 128);
    if (input.probeSample) payload.probeSample = truncateUtf8Bytes(input.probeSample, 1024);
    if (input.userAgent) payload.userAgent = truncateUtf8Bytes(input.userAgent, 256);
    if (input.missingBrowserHeaders) payload.missingBrowserHeaders = true;
    if (input.ja4h) payload.ja4h = truncateUtf8Bytes(input.ja4h, 64);
    if (input.secChUa) payload.secChUa = truncateUtf8Bytes(input.secChUa, 256);
    if (Array.isArray(input.browserSignals) && input.browserSignals.length > 0) {
      payload.browserSignals = input.browserSignals
        .slice(0, 16)
        .map(s => truncateUtf8Bytes(String(s), 48));
    }

    const bodyBytes = enc.encode(JSON.stringify(payload));
    const ts = String(Date.now());
    const nonce = crypto.randomUUID();
    const sig = await hmacSha256HexWithKey(
      hmacKeyPromise,
      concatBytes(enc.encode(`${ts}\n${nonce}\n`), bodyBytes)
    );

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = {
        'content-type': 'application/json',
        'x-guard-time': ts,
        'x-guard-nonce': nonce,
        'x-guard-signature': sig
      };
      if (requireResponseMac) {
        headers['x-guard-accept-response-mac'] = 'v1';
      }

      const res = await fetchImpl(decisionUrl, {
        method: 'POST',
        headers,
        body: bodyBytes,
        signal: controller.signal
      });
      const respBytes = new Uint8Array(await res.arrayBuffer());
      if (!res.ok) {
        throw new Error(`Klarion gateway HTTP ${res.status}`);
      }
      if (requireResponseMac) {
        const providedMac = res.headers.get('x-guard-response-mac') || '';
        const expectedHex = await hmacSha256HexWithKey(
          hmacKeyPromise,
          concatBytes(
            enc.encode(`klarion.guard/decision-response/v1\n200\n${ts}\n${nonce}\n${sig}\n`),
            respBytes
          )
        );
        if (!timingSafeEqualStr(providedMac, `v1=${expectedHex}`)) {
          throw new Error('Klarion response MAC verification failed');
        }
      }
      return JSON.parse(new TextDecoder().decode(respBytes));
    } catch (err) {
      if (failClosed) {
        return {
          action: 'block',
          reason: 'guard-fail-closed',
          route: payload.path,
          error: err?.message || 'gateway unavailable'
        };
      }
      return {
        action: 'allow',
        reason: 'guard-fail-open',
        route: payload.path,
        failOpen: true,
        error: err?.message || 'gateway unavailable'
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async function evaluateFetchRequest(request, extra = {}) {
    const url = new URL(request.url);
    const getHeader = name => request.headers.get(name);
    const entries = Array.from(request.headers.entries());
    const effectiveMethod = resolveEffectiveMethod(request.method, getHeader, url.searchParams);
    const effectivePath = resolveEffectivePath(url.pathname, getHeader, Boolean(trustProxyHeaders));
    const ja4h = await computeJa4h(effectiveMethod, entries);

    let probeSample = extra.probeSample;
    if (probeSample === undefined) {
      const parts = [];
      if (url.search) parts.push(url.search.slice(0, 512));
      const jwtHeader = extractJwtHeaderPrefix(getHeader);
      if (jwtHeader) parts.push(jwtHeader);
      const rawMethod = (request.method || 'GET').toUpperCase();
      if (
        (rawMethod === 'POST' || rawMethod === 'PUT' || rawMethod === 'PATCH') &&
        isInspectableContentType(getHeader('content-type'))
      ) {
        try {
          // Bounded streaming read (<= 256 KiB) so large uploads never OOM edge runtimes
          const cloned = request.clone();
          let text = '';
          if (cloned.body && typeof cloned.body.getReader === 'function') {
            const reader = cloned.body.getReader();
            const chunks = [];
            let total = 0;
            try {
              while (total < 262144) {
                const { done, value } = await reader.read();
                if (done) break;
                if (value && value.byteLength > 0) {
                  const take = Math.min(value.byteLength, 262144 - total);
                  chunks.push(take === value.byteLength ? value : value.subarray(0, take));
                  total += take;
                }
              }
            } finally {
              reader.cancel().catch(() => {});
            }
            if (total > 0) {
              text = dec.decode(concatBytes(...chunks));
            }
          } else {
            text = (await cloned.text()).slice(0, 262144);
          }
          if (text) parts.push(extractBodyProbeWindow(text));
        } catch {
          // Non-cloneable or already consumed stream: skip body sample safely
        }
      }
      probeSample = combineProbeSamples(parts);
    }

    return evaluate({
      ip: extra.ip || extractClientIp(getHeader, '127.0.0.1', trustProxyHeaders),
      path: effectivePath,
      method: effectiveMethod,
      userAgent: getHeader('user-agent') || undefined,
      secChUa: getHeader('sec-ch-ua') || undefined,
      canaryToken: extractCanaryToken(getHeader),
      missingBrowserHeaders: missingBrowserHeaders(getHeader),
      ja4h,
      probeSample,
      identity: extra.identity,
      session: extra.session,
      verifiedAt: extra.verifiedAt
    });
  }

  return { evaluate, evaluateFetchRequest };
}

/**
 * Convert a non-allow Klarion decision into a standard Web `Response` (Workers / Next.js Edge).
 */
export function decisionToResponse(decision) {
  if (!decision || decision.action === 'allow') return null;

  if (decision.action === 'decoy') {
    const body =
      typeof decision.payload === 'string'
        ? decision.payload
        : JSON.stringify(decision.payload ?? { status: 'ok' });
    const ct =
      typeof decision.payload === 'string'
        ? 'text/plain; charset=utf-8'
        : 'application/json; charset=utf-8';
    return new Response(body, {
      status: 200,
      headers: { 'content-type': ct, 'cache-control': 'no-store' }
    });
  }

  if (decision.action === 'throttle') {
    const headers = { 'content-type': 'application/json', 'cache-control': 'no-store' };
    if (decision.wait) headers['retry-after'] = String(decision.wait);
    return new Response(
      JSON.stringify({ error: 'Rate limit exceeded', reason: decision.reason, retryAfter: decision.wait ?? 10 }),
      { status: 429, headers }
    );
  }

  const status = decision.reason === 'identity-required' || decision.reason === 'step-up-required' ? 401 : 403;
  const headers = { 'content-type': 'application/json', 'cache-control': 'no-store' };
  if (decision.wait) headers['retry-after'] = String(decision.wait);
  return new Response(
    JSON.stringify({ error: 'Request blocked by Klarion Guard', reason: decision.reason }),
    { status, headers }
  );
}

/**
 * Express / Connect middleware for Node.js apps.
 */
export function klarionExpress(options) {
  const client = createKlarionClient(options);
  return async function klarionMiddleware(req, res, next) {
    try {
      const getHeader = name => {
        const val = req.headers?.[name.toLowerCase()];
        return Array.isArray(val) ? val.join(', ') : val;
      };
      const entries = Object.entries(req.headers || {}).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : String(v ?? '')]);
      const rawUrl = req.originalUrl || req.url || '/';
      const qIdx = rawUrl.indexOf('?');
      const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
      const searchParams = qIdx >= 0 ? new URLSearchParams(rawUrl.slice(qIdx + 1)) : undefined;
      const effectiveMethod = resolveEffectiveMethod(req.method, getHeader, searchParams);
      const path = resolveEffectivePath(rawPath, getHeader, Boolean(options.trustProxyHeaders));
      const ja4h = await computeJa4h(effectiveMethod, entries);
      const querySample = qIdx >= 0 ? rawUrl.slice(qIdx, qIdx + 1024) : undefined;
      const fallbackIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';

      const extra = typeof options.resolveContext === 'function' ? await options.resolveContext(req) : {};
      let bodySnippet = '';
      if (req.body !== undefined && req.body !== null) {
        if (typeof req.body === 'string') {
          bodySnippet = extractBodyProbeWindow(req.body);
        } else if (typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
          try {
            bodySnippet = extractBodyProbeWindow(JSON.stringify(req.body));
          } catch {}
        }
      }
      const probeSample =
        extra.probeSample ??
        combineProbeSamples([
          querySample,
          extractForgedAlgNoneSnippet(getHeader),
          bodySnippet
        ]);
      const decision = await client.evaluate({
        ip: extra.ip || extractClientIp(getHeader, fallbackIp, Boolean(options.trustProxyHeaders)),
        path,
        method: effectiveMethod,
        userAgent: getHeader('user-agent'),
        secChUa: getHeader('sec-ch-ua'),
        canaryToken: extractCanaryToken(getHeader),
        missingBrowserHeaders: missingBrowserHeaders(getHeader),
        ja4h,
        probeSample,
        identity: extra.identity,
        session: extra.session,
        verifiedAt: extra.verifiedAt
      });

      req.klarionDecision = decision;
      if (decision.action === 'allow') return next();

      if (decision.action === 'decoy') {
        res.setHeader('cache-control', 'no-store');
        if (typeof decision.payload === 'string') {
          res.status(200).type('text/plain').send(decision.payload);
        } else {
          res.status(200).json(decision.payload ?? { status: 'ok' });
        }
        return;
      }

      if (decision.wait) res.setHeader('retry-after', String(decision.wait));
      if (decision.action === 'throttle') {
        res.status(429).json({ error: 'Rate limit exceeded', reason: decision.reason, retryAfter: decision.wait ?? 10 });
        return;
      }
      const status = decision.reason === 'identity-required' || decision.reason === 'step-up-required' ? 401 : 403;
      res.status(status).json({ error: 'Request blocked by Klarion Guard', reason: decision.reason });
    } catch (err) {
      if (options.failClosed) {
        res.status(503).json({ error: 'Guard unavailable' });
      } else {
        next();
      }
    }
  };
}

/**
 * Next.js Edge Middleware helper (`middleware.ts`). Returns a `Response` when blocked/decoyed, or `null` to continue.
 */
export function klarionNextMiddleware(options) {
  const client = createKlarionClient(options);
  return async function handleNextRequest(request, extra = {}) {
    const decision = await client.evaluateFetchRequest(request, extra);
    return decisionToResponse(decision);
  };
}

/**
 * Cloudflare Worker zero-code reverse proxy wrapper (`export default klarionWorker({ ... })`).
 */
export function klarionWorker(options) {
  const client = createKlarionClient(options);
  return {
    async fetch(request) {
      const decision = await client.evaluateFetchRequest(request);
      const blocked = decisionToResponse(decision);
      if (blocked) return blocked;
      return fetch(request);
    }
  };
}

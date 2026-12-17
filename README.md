# @klarion/guard

JavaScript and TypeScript client for [Klarion Guard](https://klarion.sh). Works with Node.js 20+, Express, Next.js Edge Middleware and Cloudflare Workers with no runtime dependencies.

## Install

```bash
npm install @klarion/guard
```

## Express

```js
import express from 'express';
import { klarionExpress } from '@klarion/guard';

const app = express();

app.use(
  klarionExpress({
    site: process.env.KLARION_SITE,
    secret: process.env.KLARION_SECRET,
    endpoint: process.env.KLARION_ENDPOINT || 'https://klarion.sh',
    timeoutMs: 150,
    requireResponseMac: true,
    failClosed: false,
    trustProxyHeaders: true,
  })
);
```

## Next.js Edge Middleware (`middleware.ts`)

```ts
import { NextResponse } from 'next/server';
import { klarionNextMiddleware } from '@klarion/guard';

const guard = klarionNextMiddleware({
  site: process.env.KLARION_SITE!,
  secret: process.env.KLARION_SECRET!,
  endpoint: process.env.KLARION_ENDPOINT || 'https://klarion.sh',
  trustProxyHeaders: true,
});

export async function middleware(request: Request) {
  const intercepted = await guard(request);
  return intercepted ?? NextResponse.next();
}
```

## Cloudflare Workers

```js
import { klarionWorker } from '@klarion/guard';

export default klarionWorker({
  site: 'https://api.example.com',
  secret: GUARD_EDGE_SECRET,
  endpoint: 'https://klarion.sh',
});
```

## Defaults

Requests are signed with HMAC-SHA256 and responses are checked against `X-Guard-Response-Mac` (`v1`). The client fails open after 150 ms unless `failClosed: true` is set.

## License

MIT

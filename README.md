# `@klarion/guard`

Official zero-dependency Anti-AI-Agent defense SDK for **Klarion Guard Cloud** (`https://klarion.sh`).

Runs on **Node.js 20+**, **Express**, **Next.js Edge Middleware**, and **Cloudflare Workers**.

## Install

```bash
npm install @klarion/guard
```

## Express / Node.js

```js
import express from 'express';
import { klarionExpress } from '@klarion/guard';

const app = express();
app.use(
  klarionExpress({
    site: process.env.GUARD_SITE,
    secret: process.env.GUARD_EDGE_SECRET,
    endpoint: process.env.GUARD_ENDPOINT || 'https://klarion.sh',
    timeoutMs: 150,
    failClosed: false,
  })
);
```

## Next.js Edge Middleware (`middleware.ts`)

```ts
import { NextResponse } from 'next/server';
import { klarionNextMiddleware } from '@klarion/guard';

const guard = klarionNextMiddleware({
  site: process.env.GUARD_SITE!,
  secret: process.env.GUARD_EDGE_SECRET!,
  endpoint: process.env.GUARD_ENDPOINT || 'https://klarion.sh',
});

export async function middleware(request: Request) {
  const blocked = await guard(request);
  return blocked ?? NextResponse.next();
}
```

## Cloudflare Workers (Zero Origin Code Changes)

```js
import { klarionWorker } from '@klarion/guard';

export default klarionWorker({
  site: 'https://api.example.com',
  secret: GUARD_EDGE_SECRET,
  endpoint: 'https://klarion.sh',
});
```

# Infrastructure Hardening, Atomic Rate Limiting & Safe Error Handling

## Common Failure Modes in Default Setups
- **IP Spoofing on Rate Limits:** Reading `req.headers['x-forwarded-for']?.split(',')[0]` lets any attacker spoof a fresh random IP on every request and bypass rate limits. Always configure Express `trust proxy` accurately for your hop count/subnet and read **`req.ip`**.
- **Broken Middleware Ordering:** Applying user-based rate limiting *before* authentication middleware leaves `req.auth?.userId` undefined, silently downgrading user limits to IP limits.
- **Unbounded Timeouts (Slowloris):** Leaving Node's default HTTP timeouts open lets attackers exhaust connections with slow headers/bodies.
- **Header & CORS Traps:** Missing `Vary: Origin` causes CDN cache poisoning; unconditional `HSTS preload` can brick HTTP subdomains; global `COEP: require-corp` breaks third-party OAuth/Stripe/CDN assets unless explicitly configured.
- **Log & Error Leakage:** Logging raw `req.query` or `req.headers` dumps tokens/PII into log aggregators; returning stack traces or ORM errors hands attackers a blueprint of your internals.

---

## Production Reference Implementation (Strict TypeScript)

### 1. Atomic Sliding-Window Rate Limiter (`lib/rate-limiter.ts`)
Uses `@upstash/ratelimit` (atomic Lua scripts, never double-counts 429s, accurate `reset`) with explicit **fail-closed** (auth/password reset) vs **fail-open** (general reads) policies.

```ts
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';
import type { NextFunction, Request, Response } from 'express';

const redis = new Redis({
  url: process.env.UPSTASH_REDIS_REST_URL!,
  token: process.env.UPSTASH_REDIS_REST_TOKEN!,
});

export interface RateLimitTier {
  limiter: Ratelimit;
  keyBy: 'ip' | 'userOrIp';
  failMode: 'closed' | 'open';
}

export const RATE_LIMIT_TIERS = {
  global: {
    limiter: new Ratelimit({
      redis,
      limiter: Ratelimit.slidingWindow(1000, '1 m'),
      prefix: 'rl:global',
    }),
    keyBy: 'ip',
    failMode: 'open',
  },
  auth: {
    limiter: new Ratelimit({
      redis,
      limiter: Ratelimit.slidingWindow(10, '1 m'),
      prefix: 'rl:auth',
    }),
    keyBy: 'ip',
    failMode: 'closed', // Never silently disable brute-force protection
  },
  apiUser: {
    limiter: new Ratelimit({
      redis,
      limiter: Ratelimit.slidingWindow(100, '1 m'),
      prefix: 'rl:api',
    }),
    keyBy: 'userOrIp',
    failMode: 'open',
  },
} satisfies Record<string, RateLimitTier>;

export function rateLimit(tier: RateLimitTier) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // Use Express req.ip (respects app.set('trust proxy', ...)) — NEVER raw X-Forwarded-For[0]
    const clientIp = req.ip ?? 'unknown';
    const key = tier.keyBy === 'userOrIp' && req.auth?.userId ? `u:${req.auth.userId}` : `ip:${clientIp}`;

    try {
      const { success, limit, remaining, reset } = await tier.limiter.limit(key);
      const retryAfterSec = Math.max(1, Math.ceil((reset - Date.now()) / 1000));

      res.setHeader('X-RateLimit-Limit', String(limit));
      res.setHeader('X-RateLimit-Remaining', String(remaining));
      res.setHeader('X-RateLimit-Reset', String(Math.ceil(reset / 1000)));

      if (!success) {
        res.setHeader('Retry-After', String(retryAfterSec));
        res.status(429).json({
          error: {
            code: 'RATE_LIMIT_EXCEEDED',
            message: 'Too many requests. Please try again later.',
            retryAfter: retryAfterSec,
          },
        });
        return;
      }
      next();
    } catch (err) {
      req.log?.error({ err, key }, 'Rate limiter backend error');
      if (tier.failMode === 'closed') {
        res.status(503).json({
          error: { code: 'SERVICE_UNAVAILABLE', message: 'Please try again shortly.' },
        });
        return;
      }
      next();
    }
  };
}
```

### 2. Security Headers & Strict CORS (`middleware/security-headers.ts`)
```ts
import type { NextFunction, Request, Response } from 'express';

const isProd = process.env.NODE_ENV === 'production';

const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean)
);

export function securityHeaders(req: Request, res: Response, next: NextFunction): void {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: https:",
    "font-src 'self'",
    `connect-src 'self' ${process.env.PUBLIC_API_ORIGIN ?? ''}`.trim(),
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    ...(isProd ? ['upgrade-insecure-requests'] : []),
  ].join('; ');

  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
  );
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // Only enable COEP: require-corp if all third-party assets send CORP/CORS headers

  if (isProd) {
    // Stage max-age carefully before adding includeSubDomains; preload
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
  }

  res.removeHeader('X-Powered-By');
  next();
}

export function strictCors(req: Request, res: Response, next: NextFunction): void {
  // Always vary on Origin to prevent CDN/proxy cache poisoning
  res.setHeader('Vary', 'Origin');

  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Request-ID, Idempotency-Key');
    res.setHeader('Access-Control-Expose-Headers', 'X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining');
    res.setHeader('Access-Control-Max-Age', '86400');

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
  } else if (origin && req.method === 'OPTIONS') {
    res.status(403).end();
    return;
  }

  next();
}
```

### 3. Structured Redacting Logger & Global Exception Handler (`middleware/error-handler.ts`)
```ts
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import pino from 'pino';

export const logger = pino({
  level: process.env.LOG_LEVEL ?? 'info',
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'req.headers["x-api-key"]',
      'req.body.password',
      'req.body.token',
      'req.query.token',
      'req.query.code',
      '*.password',
      '*.passwordHash',
      '*.secret',
    ],
    censor: '[REDACTED]',
  },
});

export class AppError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly isOperational = true,
    public readonly fields?: Record<string, string>
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export function globalExceptionHandler(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  const correlationId = crypto.randomUUID();
  const isAppErr = err instanceof AppError;
  const statusCode = isAppErr ? err.statusCode : 500;
  const code = isAppErr ? err.code : 'INTERNAL_ERROR';

  logger[statusCode >= 500 ? 'error' : 'warn'](
    {
      correlationId,
      err: err instanceof Error ? { name: err.name, message: err.message, stack: err.stack } : err,
      method: req.method,
      path: req.path, // Never log raw req.url / req.query unredacted
      ip: req.ip,
      userId: req.auth?.userId,
    },
    'Request error'
  );

  const errorBody: Record<string, unknown> = {
    code,
    message:
      isAppErr && err.isOperational
        ? err.message
        : 'An unexpected error occurred. Please try again later.',
    correlationId,
  };

  if (isAppErr && err.fields) {
    errorBody.fields = err.fields;
  }

  res.status(statusCode).json({ error: errorBody });
}
```

### 4. Hardened Server Entrypoint with Slowloris Timeouts (`server.ts`)
```ts
import express from 'express';
import { RATE_LIMIT_TIERS, rateLimit } from './lib/rate-limiter';
import { globalExceptionHandler, logger } from './middleware/error-handler';
import { securityHeaders, strictCors } from './middleware/security-headers';

const app = express();

// Match exact number of trusted reverse-proxy hops (e.g., 1 behind Cloudflare/ALB)
app.set('trust proxy', Number(process.env.TRUST_PROXY_HOPS ?? 1));
app.disable('x-powered-by');

app.use(securityHeaders);
app.use(strictCors);
app.use(rateLimit(RATE_LIMIT_TIERS.global));

// Mount webhook raw-body routes BEFORE express.json() so HMAC verifies raw bytes
// app.use('/api/webhooks', webhookRoutes);

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

// Auth endpoints: strict IP rate limit
app.use('/api/auth', rateLimit(RATE_LIMIT_TIERS.auth));

// Protected API endpoints: authenticate FIRST, then apply user-scoped rate limit!
// app.use('/api/v1', requireAuth, rateLimit(RATE_LIMIT_TIERS.apiUser), apiRoutes);

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.use((_req, res) => {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Resource not found.' } });
});

app.use(globalExceptionHandler);

const PORT = Number(process.env.PORT ?? 3000);
const server = app.listen(PORT, () => {
  logger.info({ port: PORT }, 'Server listening');
});

// Slowloris & connection exhaustion mitigations
server.headersTimeout = 10_000;   // 10s to receive HTTP headers
server.requestTimeout = 30_000;   // 30s total request timeout
server.keepAliveTimeout = 65_000; // Slightly above typical ALB 60s idle timeout
server.maxRequestsPerSocket = 1000;

function shutdown(signal: string): void {
  logger.info({ signal }, 'Graceful shutdown started');
  server.close(() => {
    logger.info('HTTP server closed');
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 25_000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => {
  logger.fatal({ reason }, 'Unhandled rejection — terminating');
  shutdown('unhandledRejection');
});
process.on('uncaughtException', (err) => {
  logger.fatal({ err }, 'Uncaught exception — terminating');
  process.exit(1);
});
```

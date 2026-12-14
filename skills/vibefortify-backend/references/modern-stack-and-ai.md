# Modern Stack Security: Next.js App Router, Secrets, Supply Chain & AI Backends

## 1. Next.js App Router Security Rules
1. **Never rely solely on `middleware.ts` for authentication:** Middleware is an optimistic routing guard, not your security boundary (history includes middleware header bypasses such as CVE-2025-29927). Re-verify session & permissions in every Route Handler, Server Action, and Data Access Layer (DAL) function.
2. **Treat every Server Action as a public `POST` endpoint:** Validate all inputs with Zod, verify authentication, and check object ownership inside every `'use server'` function. Never trust hidden form fields or IDs passed from Client Components.
3. **Enforce a `server-only` Data Access Layer (DAL):** Import `'server-only'` in database/auth modules and return explicit DTOs (never full ORM models) to prevent accidentally serializing `passwordHash`, tokens, or private notes into React Server Component payloads.
4. **Prevent Open Redirects on auth callbacks:** Validate `redirectTo` / `callbackUrl` strictly as a relative path starting with a single `/` (reject `//evil.com`, `/\evil.com`, and `https://...`).

### Safe Server Action + DAL Example (`lib/dal.ts` & `actions/profile.ts`)
```ts
// lib/dal.ts
import 'server-only';
import { cache } from 'react';
import { cookies } from 'next/headers';
import { ACCESS_COOKIE_NAME } from './cookie-helpers';
import { TokenService } from './token-service';

export const requireSession = cache(async () => {
  const cookieStore = await cookies();
  const token = cookieStore.get(ACCESS_COOKIE_NAME)?.value;
  if (!token) throw new Error('Unauthorized');
  return TokenService.verifyAccessToken(token);
});

export function sanitizeRedirectPath(raw: string | null | undefined, fallback = '/dashboard'): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) {
    return fallback;
  }
  return raw;
}
```

```ts
// actions/profile.ts
'use server';

import { db } from '@/lib/database';
import { requireSession } from '@/lib/dal';
import { updateProfileSchema } from '@/schemas/user';

export async function updateMyProfile(rawInput: unknown) {
  const session = await requireSession(); // 1. Always authenticate inside the action
  const parsed = updateProfileSchema.safeParse(rawInput); // 2. Strict Zod validation
  if (!parsed.success) {
    return { ok: false as const, error: 'Invalid input' };
  }

  // 3. Scope write to session.sub — never accept userId from client input
  const updated = await db.user.update({
    where: { id: session.sub },
    data: parsed.data,
    select: { id: true, name: true, bio: true, avatarUrl: true },
  });

  return { ok: true as const, data: updated };
}
```

---

## 2. Secrets Management & Supply-Chain Hardening
1. **Validate all environment variables at startup (fail fast):** Parse `process.env` with Zod on boot; never fall back to hardcoded default secrets (`process.env.JWT_SECRET || 'dev-secret'` is a critical vulnerability).
2. **Never expose secrets to client bundles:** In Next.js/Vite, only non-secret public values may carry `NEXT_PUBLIC_` / `VITE_` prefixes.
3. **Zero-downtime secret rotation:** Support dual active/previous keys (`kid` for JWTs, version prefix `k1:`/`k2:` for AES-GCM PII keys, dual webhook signing secrets during rollover).
4. **CI/CD & Container Hardening:**
   - Install dependencies deterministically (`npm ci`, never unpinned `npm install` in CI).
   - Run automated secret scanning (`gitleaks`) and dependency CVE checks (`npm audit --audit-level=high` / OSV-Scanner) on every PR.
   - Run production containers as a **non-root user** (`USER node`), drop Linux capabilities, mount read-only root filesystem where possible, and pin base image digests.

### Boot-Time Env Validation (`lib/env.ts`)
```ts
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']),
  DATABASE_URL: z.string().url(),
  JWT_PRIVATE_KEY: z.string().min(100),
  JWT_PUBLIC_KEY: z.string().min(100),
  JWT_ISSUER: z.string().min(1),
  JWT_AUDIENCE: z.string().min(1),
  UPSTASH_REDIS_REST_URL: z.string().url(),
  UPSTASH_REDIS_REST_TOKEN: z.string().min(16),
  ALLOWED_ORIGINS: z.string().min(1),
  PII_ENCRYPTION_KEY_HEX: z.string().regex(/^[0-9a-fA-F]{64}$/),
});

export const env = envSchema.parse(process.env);
```

---

## 3. AI / LLM Backend Security (OWASP LLM Top 10)
When a backend exposes chat endpoints, RAG pipelines, or tool-calling agents:
1. **Treat model output and tool arguments as untrusted user input:** Prompt injection can make an LLM output arbitrary IDs, SQL, URLs, or tool calls. Always validate tool arguments with Zod and enforce the **authenticated user's** BOLA/tenant permissions inside every tool executor—never rely on the system prompt for authorization.
2. **Enforce strict RAG tenant isolation:** Filter vector/hybrid search queries by `organizationId` / `userId` *at the database/index level* before chunks enter the prompt context.
3. **Guard tool egress & budgets:** Apply SSRF protection (`safeFetchText`) to any web-browsing/URL tool, enforce per-user token/request budgets in Redis, and cap max tool-loop steps to prevent wallet-drain DoS.
4. **Sanitize rendered output:** Never render LLM output via `dangerouslySetInnerHTML` without strict sanitization (DOMPurify) and CSP.

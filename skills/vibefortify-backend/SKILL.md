---
name: vibefortify-backend
description: >-
  Production-grade backend security architecture and hardening guide for Node.js,
  Express, Next.js App Router, Prisma, PostgreSQL/Supabase, S3/R2, and Redis.
  Use when designing, building, or hardening authentication, sessions, CSRF,
  authorization (BOLA/IDOR/multi-tenancy), file uploads, database/RLS security,
  rate limiting, security headers, SSRF defenses, webhooks, race conditions,
  secrets management, or AI/LLM backend endpoints.
---

# VibeFortify — Secure Backend Engineering

Never trust the client. Never trust an AI's first draft. Enforce defense in depth across every layer, and verify every security boundary with automated tests.

## Non-Negotiable Golden Rules

1. **Zero tokens in browser JS storage:** Never store access or refresh tokens in `localStorage` or `sessionStorage`. Use host-only `__Host-` `HttpOnly`, `Secure` cookies paired with `SameSite` and `Origin`/`Sec-Fetch-Site` CSRF validation.
2. **Enforce object-level authorization everywhere:** Role checks alone do not stop BOLA/IDOR. Every read, update, and delete must scope by the authenticated `userId` / `organizationId` from the verified session—never trust client-supplied IDs.
3. **Validate, strip, and parameterize all inputs:** Validate every boundary (body, query, params, headers, webhooks, Server Actions) with strict schemas (e.g., Zod `.strict()`), use `Object.hasOwn()` for field allowlists, and never interpolate user input into raw SQL.
4. **Isolate untrusted files:** Never let uploaded files execute on or exhaust your app server. Enforce size/type at the presigned storage policy level, verify full magic bytes, re-encode images to destroy payloads/metadata, scan non-image binaries, and serve user content from a separate sandbox origin.
5. **Lock down infrastructure defaults:** Never trust raw `X-Forwarded-For` for rate limiting or lockout—use `req.ip` with explicit `trust proxy`. Set HTTP timeouts against Slowloris, return generic error responses with correlation IDs, and redact secrets/PII from all logs.
6. **Make concurrency & external calls safe:** Protect state-changing balance/quota/token flows with atomic SQL updates or transactions, guard outbound HTTP calls against SSRF/private CIDRs, and verify webhook signatures with raw bodies + `crypto.timingSafeEqual` + replay windows.
7. **Strict TypeScript only:** No `any`, no `require()` in ESM TypeScript, no mixing Express `Request` with Web Fetch `Request`.

---

## Domain Reference Map (Progressive Disclosure)

Load **only** the reference file(s) relevant to the task at hand:

| Task / Area | Reference File |
| :--- | :--- |
| Auth, cookies (`__Host-`), JWT/EdDSA/RS256 + `kid`, atomic refresh rotation, Argon2id, dual-key login throttling, CSRF | [auth-and-sessions.md](./references/auth-and-sessions.md) |
| BOLA/IDOR, BFLA, multi-tenant isolation, RBAC/ABAC policies, TOCTOU race conditions, idempotency | [authorization-bola.md](./references/authorization-bola.md) |
| File uploads, presigned POST/PUT size bounds, magic bytes (JPEG/PNG/GIF/WebP/PDF), Sharp re-encoding, malware scan, CDN sandbox serving | [file-uploads.md](./references/file-uploads.md) |
| Zod strict schemas, Prisma `$extends()`, non-recursive PostgreSQL/Supabase RLS, column-level role protection, AES-256-GCM PII encryption, append-only audit logs | [database-rls.md](./references/database-rls.md) |
| Atomic Redis rate limiting, `trust proxy` IP resolution, CSP/HSTS/CORS (`Vary: Origin`), Slowloris timeouts, global error handler, Pino log redaction | [infrastructure-hardening.md](./references/infrastructure-hardening.md) |
| Outbound SSRF protection (DNS pinning + CIDR blocklist + redirect checks), webhook HMAC-SHA256 verification & replay defense | [ssrf-and-webhooks.md](./references/ssrf-and-webhooks.md) |
| Next.js App Router (Server Actions, Data Access Layer, `server-only`, avoiding middleware-only auth), Open Redirects, secrets/supply chain, AI/LLM tool-call security | [modern-stack-and-ai.md](./references/modern-stack-and-ai.md) |

---

## Implementation Workflow

1. **Identify the threat surface** of the feature you are building or modifying and read the matching reference file(s) above.
2. **Apply layered controls** (e.g., input validation + authorization + DB parameterization + RLS + safe error handling) rather than relying on a single check.
3. **Adapt cleanly to the project's existing runtime** (Express, Fastify, Hono, Next.js Route Handlers, or Server Actions) without mixing incompatible request/response APIs.
4. **Verify before finishing:**
   - Run typecheck/build (`tsc --noEmit` or project build command) to ensure zero type errors.
   - Add or run targeted security tests proving unauthorized access (`401`/`403`), cross-tenant IDOR, mass assignment, and malformed inputs fail safely.
   - For a full pre-deployment review or formal report, switch to the `vibefortify-audit` skill.

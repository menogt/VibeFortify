---
name: vibefortify-audit
description: >-
  Pre-deployment backend security code review and audit workflow covering OWASP
  Top 10, OWASP API Security Top 10, a 25-point quick health triage, an 85-point
  master security checklist, automated security test verification, and an
  executive + engineering audit report template. Use when auditing a codebase,
  reviewing a PR/endpoint for vulnerabilities, checking deployment readiness, or
  generating a security audit report.
---

# VibeFortify — Pre-Deployment Security Audit

Perform thorough, evidence-based backend security reviews. Never skim files, never guess uninspected code paths, and cite exact `file:line` locations for every finding.

## Audit References (Load as Needed)

| Purpose | Reference File |
| :--- | :--- |
| 25-point quick triage scorecard & full 85-point Master Security Checklist | [checklists.md](./references/checklists.md) |
| Structured executive + engineering Audit Report template | [audit-report-template.md](./references/audit-report-template.md) |
| Automated security verification tests (IDOR, mass assignment, RLS, rate limits, headers) | [security-testing.md](./references/security-testing.md) |

---

## Audit Workflow

### Step 1: Scope & Inventory the Attack Surface
Before flagging issues, map the codebase:
1. Entry points: HTTP routes, Express/Fastify/Hono routers, Next.js Route Handlers & Server Actions, GraphQL resolvers, WebSocket/webhook handlers.
2. Auth & session layer: login, refresh, logout, password reset, OAuth callbacks, middleware, cookie/JWT helpers.
3. Data layer: ORM models (Prisma/Drizzle/TypeORM), raw SQL queries, PostgreSQL/Supabase RLS migrations, seed/migration files.
4. External boundaries: file upload handlers, storage presigners, outbound `fetch`/HTTP clients (SSRF), LLM/tool-calling routes, third-party webhooks.
5. Infrastructure & config: `server.ts`, CORS, security headers, rate limiters, error handlers, `next.config.*`, `Dockerfile`, CI/CD, and `.env.example`.

### Step 2: Inspect Against OWASP Top 10 & API Top 10
Review every handler, query, and config file for:

- **A01 / API1 / API5 — Broken Access Control, BOLA & BFLA:** Missing auth middleware, missing object-ownership/tenant scoping (`WHERE id = $1` without `AND userId = session.userId`), mass assignment (`req.body` passed to ORM), RLS disabled or misconfigured (recursive admin policies, missing column restrictions on `role`), Next.js middleware-only auth.
- **A02 — Cryptographic Failures:** Tokens in `localStorage`, weak/symmetric JWT secrets or missing `algorithms` allowlist, missing `__Host-`/cookie flags, `bcrypt` 72-byte truncation or MD5/SHA-1 password hashing, hardcoded secrets, unencrypted sensitive PII, non-constant-time secret comparison (`===` instead of `crypto.timingSafeEqual`).
- **A03 — Injection:** Raw SQL string interpolation, `$queryRawUnsafe`, NoSQL operator injection (`$ne`, `$gt`), command injection (`exec`/`spawn` with shell), header/CRLF injection in `Content-Disposition` or redirects, XSS via SVG/inline PDF uploads.
- **A04 / API4 / API6 — Insecure Design, Resource Limits & Race Conditions:** Non-atomic refresh rotation, TOCTOU double-spend on balances/quotas/coupons, presigned URLs without `ContentLength`/size policies, unbounded body/file/pixel limits, missing rate limiting or spoofable `X-Forwarded-For` IP extraction, IP-only lockout DoS.
- **A05 — Security Misconfiguration:** Wildcard CORS with credentials or missing `Vary: Origin`, verbose stack traces/DB errors returned to clients, missing CSP/HSTS/`X-Content-Type-Options`/`X-Frame-Options`, `X-Powered-By` exposed, missing HTTP Slowloris timeouts, containers running as `root`.
- **A06 — Vulnerable & Outdated Components:** Known CVEs in dependencies (`npm audit`), unpinned Docker images, deprecated/removed security APIs (e.g., `prisma.$use`).
- **A07 — Identification & Authentication Failures:** User enumeration in login/reset responses, missing MFA/step-up auth for sensitive operations, session fixation, access tokens valid after logout without revocation strategy, weak/timing-leaky credential verification.
- **A08 — Software & Data Integrity Failures:** Unverified webhook signatures, missing replay timestamp checks, prototype pollution (`in` operator instead of `Object.hasOwn`, unsafe deep merges), unsigned/unvalidated deserialization.
- **A09 — Logging & Monitoring Failures:** Unredacted tokens/passwords/query strings in logs, missing append-only audit logs for sensitive mutations, deleting audit logs on user deletion, missing correlation IDs.
- **A10 — Server-Side Request Forgery (SSRF):** Unvalidated user URLs passed to `fetch`/headless browsers/image fetchers without private/cloud-metadata IP blocking (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`) or redirect re-validation.

### Step 3: Score & Report Every Finding
For **every** confirmed vulnerability, output:

```markdown
### [CRITICAL|HIGH|MEDIUM|LOW] <Vulnerability Title> — <OWASP Category>

- **Location:** `<path/to/file.ts>:<start-end>`
- **Attack Vector:** Concrete step-by-step exploit path.
- **Impact:** Realistic data, account, financial, or availability impact.
- **Vulnerable Code:** Exact snippet from the codebase.
- **Remediation:** Complete, drop-in replacement code (strict TypeScript / SQL).
- **Verification Test:** How to prove the vulnerability is fixed.
```

End every review with a summary block:
- **Counts:** Critical / High / Medium / Low
- **25-Point Triage Score** (from [checklists.md](./references/checklists.md))
- **Deployment Verdict:** `SAFE` (0 Critical, 0 High) | `FIX FIRST` (High/Medium findings) | `BLOCK DEPLOYMENT` (any Critical finding)

### Step 4: Verify Fixes
When remediating findings, load [security-testing.md](./references/security-testing.md) and write/run automated negative tests proving each vulnerability can no longer be exploited. If generating a formal deliverable for stakeholders, format it using [audit-report-template.md](./references/audit-report-template.md).

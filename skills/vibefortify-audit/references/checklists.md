# VibeFortify Security Checklists

## Part A: 25-Point Quick System Health Triage

Use for rapid PR/repo triage. Score 1 point per passing check.

### Authentication & Access Control (7 Points)
| # | Check | Severity |
| :- | :--- | :--- |
| 1 | Tokens stored exclusively in `__Host-` / `HttpOnly`, `Secure` cookies (never `localStorage`) | Critical |
| 2 | Access token expiry `<= 15m` with pinned asymmetric algorithm (`EdDSA`/`ES256`/`RS256`) | Critical |
| 3 | Atomic refresh token rotation with reuse detection & family revocation | High |
| 4 | Immediate logout revocation (refresh family + active session denylist) | High |
| 5 | CSRF protection on state-changing routes (`SameSite` + `Origin`/`Sec-Fetch-Site`) | High |
| 6 | Object-level ownership/tenant scoping (BOLA/IDOR) enforced on all resource queries | Critical |
| 7 | Generic auth errors + constant-time password check (`Argon2id`) + dual-key login throttling | High |

### File Upload Security (4 Points)
| # | Check | Severity |
| :- | :--- | :--- |
| 8 | Presigned upload enforces size range (`content-length-range` / `ContentLength`) + `HeadObject` check | Critical |
| 9 | Full magic byte validation (including `RIFF` + `WEBP`) cross-checked with MIME allowlist | Critical |
| 10 | Images re-encoded through Sharp with tight pixel caps; originals discarded | High |
| 11 | SVG/HTML blocked; PDFs malware-scanned & served `attachment` from a separate sandbox origin | High |

### Database & Business Logic Security (5 Points)
| # | Check | Severity |
| :- | :--- | :--- |
| 12 | All inputs validated with strict schemas (Zod `.strict()`); mass assignment prevented | Critical |
| 13 | Parameterized ORM queries only (zero string-interpolated SQL or `$queryRawUnsafe`) | Critical |
| 14 | Non-recursive RLS enabled & forced on all tables, with column-level protection on `role` | Critical |
| 15 | Sensitive fields (`passwordHash`, tokens) excluded via explicit `select`/`omit` | High |
| 16 | Balances/quotas/state transitions protected by atomic conditional updates & idempotency keys | High |

### Infrastructure, SSRF & Webhooks (6 Points)
| # | Check | Severity |
| :- | :--- | :--- |
| 17 | Atomic Redis rate limiting using `req.ip` + accurate `trust proxy` (never raw `X-Forwarded-For[0]`) | Critical |
| 18 | Security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Vary: Origin`) | High |
| 19 | Strict CORS origin allowlist (no wildcard with credentials) | High |
| 20 | Global error handler strips stack traces/DB internals and returns correlation IDs | High |
| 21 | Outbound URL fetches protected against SSRF (private/cloud-metadata IP & redirect blocking) | Critical |
| 22 | Webhooks verify raw-body HMAC-SHA256 with `timingSafeEqual`, replay window, and idempotency | High |

### Modern Stack, Secrets & Logging (3 Points)
| # | Check | Severity |
| :- | :--- | :--- |
| 23 | Server Actions / Route Handlers verify auth independently (never middleware-only auth) | Critical |
| 24 | Boot-time env validation (no hardcoded fallback secrets) + zero secrets in client bundles | Critical |
| 25 | Structured logs redact secrets/PII; append-only audit logs preserved on user deletion | Medium |

### Triage Scoring Guide
- **25/25:** Deployment-ready baseline (maintain with automated tests & quarterly reviews)
- **20–24/25:** Minor hardening gaps (fix High items before production launch)
- **15–19/25:** Moderate risk (targeted remediation required before public exposure)
- **0–14/25:** High/Critical risk (**BLOCK DEPLOYMENT** until critical findings are resolved)

---

## Part B: 85-Point VibeFortify Master Security Checklist

### 1. Authentication & Sessions (15)
- [ ] 1. Access tokens stored in `HttpOnly`, `Secure` cookies only
- [ ] 2. Host-only cookies (`__Host-` prefix, no broad `Domain` attribute)
- [ ] 3. Zero tokens or credentials in `localStorage` / `sessionStorage`
- [ ] 4. Asymmetric JWT signing (`EdDSA`/`ES256`/`RS256`) with `kid` key rotation
- [ ] 5. `algorithms`, `iss`, and `aud` explicitly enforced on `jwt.verify`
- [ ] 6. Access token TTL `<= 15 minutes` with minimal claims
- [ ] 7. Opaque 64-byte CSPRNG refresh tokens stored SHA-256 hashed in DB
- [ ] 8. Atomic transactional refresh rotation (`WHERE is_revoked = false`)
- [ ] 9. Refresh reuse outside concurrency grace window revokes full `familyId`
- [ ] 10. Immediate session revocation on logout & password change (Redis denylist)
- [ ] 11. `Argon2id` password hashing (avoiding `bcrypt` 72-byte truncation)
- [ ] 12. Constant-time missing-user password verification (precomputed dummy hash)
- [ ] 13. Dual-key login throttling (`IP + email` and per-IP; reset on success)
- [ ] 14. Generic auth error messages (no user enumeration)
- [ ] 15. CSRF `Origin` + `Sec-Fetch-Site` checks on all state-changing routes

### 2. Authorization & Business Logic (10)
- [ ] 16. Every resource query/mutation scoped by verified session `userId` / `orgId` (BOLA)
- [ ] 17. Function-level authorization (BFLA) enforced on all admin/internal routes
- [ ] 18. Authorization enforced in service/DAL layer (not only HTTP middleware)
- [ ] 19. Unauthorized resource probes return `404` where existence is sensitive
- [ ] 20. Step-up / re-authentication required for email, password, MFA, or payout changes
- [ ] 21. Atomic conditional SQL updates for wallet balances, quotas, and inventory
- [ ] 22. State-machine preconditions enforced in `WHERE` clauses (`status = 'pending'`)
- [ ] 23. Idempotency keys enforced on financial & side-effecting mutations
- [ ] 24. Safe Open Redirect validation on login/OAuth `redirectTo` params
- [ ] 25. Multi-tenant boundaries tested with cross-tenant negative integration tests

### 3. File Uploads & Content Isolation (13)
- [ ] 26. Direct client-to-quarantine presigned POST/PUT with enforced size ceiling
- [ ] 27. `HeadObject` size check performed before reading object into memory
- [ ] 28. Full magic-byte validation (`JPEG`, `PNG`, `GIF`, `RIFF+WEBP`, `%PDF-`)
- [ ] 29. Magic bytes cross-validated against declared MIME and purpose allowlist
- [ ] 30. Server-generated UUID keys; client never supplies `s3Key` to processing endpoint
- [ ] 31. `originalFilename` stripped of quotes/CRLF/paths before `Content-Disposition`
- [ ] 32. Images re-encoded through Sharp with tight `limitInputPixels` & capped concurrency
- [ ] 33. EXIF/XMP/ICC metadata stripped; original quarantine files always deleted
- [ ] 34. SVG and HTML uploads blocked (or strictly sanitized & sandboxed)
- [ ] 35. PDFs/documents scanned for malware (never blindly passed to image processor)
- [ ] 36. Separate quarantine and clean buckets; public access blocked + SSE enabled
- [ ] 37. Clean files served from a separate sandbox CDN domain (no shared cookies)
- [ ] 38. Non-image downloads served with `Content-Disposition: attachment` & `nosniff`

### 4. Database, Validation & RLS (14)
- [ ] 39. All incoming body/query/params validated with Zod `.strict()`
- [ ] 40. Prototype-safe allowlisting (`Object.hasOwn()`, banning `__proto__`/`constructor`)
- [ ] 41. Zero raw SQL string interpolation or `$queryRawUnsafe`
- [ ] 42. RLS enabled AND forced (`FORCE ROW LEVEL SECURITY`) on all tables
- [ ] 43. Non-recursive admin RLS checks (`SECURITY DEFINER` + `SET search_path = ''` or JWT claim)
- [ ] 44. Column-level `REVOKE`/`GRANT UPDATE` prevents users escalating their own `role`
- [ ] 45. `audit_logs` has RLS enabled, no public `INSERT`, and no `UPDATE`/`DELETE` grants
- [ ] 46. Prisma/ORM connects with a `NOBYPASSRLS` role when relying on PostgreSQL RLS
- [ ] 47. Explicit `select` / `omit` ensures password hashes never leave auth service
- [ ] 48. Sensitive PII encrypted at rest via `AES-256-GCM` with unique IV, AAD, and key versioning
- [ ] 49. Database connections enforce TLS (`sslmode=verify-full`)
- [ ] 50. Multi-step mutations wrapped in DB transactions
- [ ] 51. Append-only audit trail via Prisma `$extends()` with secret redaction
- [ ] 52. Deleting a user preserves audit logs (`ON DELETE SET NULL` / anonymization)

### 5. Infrastructure, Headers & Error Handling (13)
- [ ] 53. Atomic Redis sliding-window rate limiting (Lua / `@upstash/ratelimit`)
- [ ] 54. Accurate `trust proxy` config; rate limiter uses `req.ip` (never `X-Forwarded-For[0]`)
- [ ] 55. User-scoped rate limiting runs *after* authentication middleware
- [ ] 56. Explicit fail-closed (auth) vs fail-open (reads) Redis outage handling
- [ ] 57. `429` responses include accurate `Retry-After` and `X-RateLimit-*` headers
- [ ] 58. Strict `Content-Security-Policy` (`frame-ancestors 'none'`, `base-uri 'self'`)
- [ ] 59. `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
- [ ] 60. Strict CORS origin allowlist + `Vary: Origin` header
- [ ] 61. `X-Powered-By` disabled; no framework/version disclosure headers
- [ ] 62. JSON/URL-encoded body size limits (`<= 1 MB`) enforced
- [ ] 63. Slowloris HTTP timeouts set (`headersTimeout`, `requestTimeout`, `keepAliveTimeout`)
- [ ] 64. Global exception handler returns generic error + UUID correlation ID (no stack traces)
- [ ] 65. Graceful shutdown on `SIGTERM`/`SIGINT` + fatal exit on uncaught/unhandled rejections

### 6. SSRF, Webhooks, Modern Stack & AI (10)
- [ ] 66. Outbound URL fetches validate `https:` and block all private/loopback/metadata CIDRs
- [ ] 67. Outbound fetches disable auto-redirects (or re-validate every redirect hop) & cap body bytes
- [ ] 68. Webhook endpoints parse raw bytes before JSON middleware
- [ ] 69. Webhook HMAC-SHA256 verified via `crypto.timingSafeEqual` + ±5m replay window + dedup
- [ ] 70. Next.js Server Actions independently authenticate, authorize, and Zod-validate
- [ ] 71. `server-only` Data Access Layer prevents RSC secret leakage; never middleware-only auth
- [ ] 72. LLM tool calls enforce authenticated user's BOLA/tenant permissions in code (not prompt)
- [ ] 73. RAG vector queries filter by `orgId`/`userId` at the database level
- [ ] 74. LLM endpoints enforce per-user token/cost limits and max tool-loop iterations
- [ ] 75. Strict TypeScript throughout (no `any`, no mixed Express/Fetch types)

### 7. Secrets, Logging & Operations (10)
- [ ] 76. Startup Zod env validation; zero hardcoded fallback secrets
- [ ] 77. Zero secrets in git history or client-exposed env vars (`NEXT_PUBLIC_*`)
- [ ] 78. Key rotation supported without downtime (JWT `kid`, versioned PII keys)
- [ ] 79. Structured JSON logger (Pino/Winston) with automatic secret/PII redaction
- [ ] 80. Raw `req.query` / `Authorization` / `Cookie` headers never logged unredacted
- [ ] 81. Deterministic dependency installs (`npm ci`) + automated CVE scanning in CI
- [ ] 82. Automated secret scanning (`gitleaks`) in pre-commit / CI
- [ ] 83. Containers run as non-root (`USER node`) on pinned minimal base images
- [ ] 84. Automated security integration tests pass in CI (auth, IDOR, mass assignment, RLS)
- [ ] 85. Automated encrypted DB backups + tested restore & incident response runbook

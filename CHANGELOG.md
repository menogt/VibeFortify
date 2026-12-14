# Changelog

All notable changes to **VibeFortify** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-14

### Added
- Custom geometric SVG brand logos (`assets/logo-light.svg`, `assets/logo-dark.svg`, and `assets/logo-mark.svg`) with GitHub light/dark theme `<picture>` support in `README.md`.

## [1.0.0] - 2026-12-14

### Added
- **`vibefortify-backend` skill** with progressive-disclosure reference blueprints:
  - **Authentication & Sessions:** Host-only `__Host-` `HttpOnly` cookies, `RS256` with `kid` key rotation, atomic transactional refresh token rotation with concurrency grace window and family revocation, `Argon2id` password hashing, dual-key login throttling, and `Origin`/`Sec-Fetch-Site` CSRF protection.
  - **Authorization & Concurrency:** BOLA/IDOR & BFLA scoping patterns, multi-tenant query isolation, atomic conditional SQL updates to eliminate TOCTOU race conditions, and idempotency keys.
  - **File Uploads & Isolation:** Direct-to-quarantine S3 Presigned POST with `content-length-range`, `HeadObject` pre-download size checks, full magic-byte verification (including `RIFF` + `WEBP` and `%PDF-`), Sharp re-encoding with tight pixel caps, malware scanning hooks, and isolated sandbox CDN serving.
  - **Database, RLS & Encryption:** Strict Zod schemas (`.strict()`), prototype-safe `Object.hasOwn()` allowlisting, parameterized Prisma queries, non-recursive PostgreSQL/Supabase RLS (`SECURITY DEFINER` + column-level `role` lock), `NOBYPASSRLS` Prisma transaction helper, `AES-256-GCM` PII encryption, and append-only redacted audit logging via `$extends()`.
  - **Infrastructure Hardening:** Atomic Upstash Redis sliding-window rate limiting (`req.ip` + `trust proxy`, fail-closed auth vs fail-open reads), CSP/HSTS/CORS (`Vary: Origin`), Slowloris HTTP timeouts, Pino automatic log redaction, and correlation-ID error handling.
  - **SSRF & Webhooks:** Outbound URL guard blocking private/loopback/cloud-metadata CIDRs and auto-redirects, plus raw-body HMAC-SHA256 webhook verification with `crypto.timingSafeEqual`, replay window, and deduplication.
  - **Modern Stack & AI Security:** Next.js App Router Server Actions & `server-only` Data Access Layer patterns, Open Redirect validation, startup Zod env validation, container/CI hygiene, and LLM tool-call & RAG tenant isolation.
- **`vibefortify-audit` skill** with OWASP Top 10 + OWASP API Top 10 review workflow:
  - **25-Point Quick System Health Triage** scorecard and **85-Point Master Security Checklist**.
  - **Security Audit Report Template** with severity SLAs, `file:line` evidence format, and deployment verdict.
  - **Automated Security Testing Guide** with Vitest/Supertest negative test cases.
- **Repository & Maintainer Infrastructure:** `plugin.json` manifest, `MIT` license, `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, and GitHub Actions validation workflow.

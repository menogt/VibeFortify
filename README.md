<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/logo-light.svg">
  <img alt="VibeFortify - Backend Security Architecture" src="./assets/logo-light.svg" width="430">
</picture>

**Production-grade backend security skills, hardening blueprints, and OWASP audit workflows for AI coding agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/badge/Release-v1.0.1-111827.svg)](https://github.com/menogt/VibeFortify/releases/tag/v1.0.1)
[![Validate](https://github.com/menogt/VibeFortify/actions/workflows/validate.yml/badge.svg)](https://github.com/menogt/VibeFortify/actions/workflows/validate.yml)
[![Skills: 2](https://img.shields.io/badge/Agent_Skills-2-10b981.svg)](#skills-included)
[![OWASP Aligned](https://img.shields.io/badge/OWASP-Top_10_%2B_API_Top_10-6366f1.svg)](#skills-included)

AI coding tools let you ship backends in hours, and routinely introduce the same high-severity vulnerabilities by default: JWTs in `localStorage`, missing object-level authorization (BOLA/IDOR), recursive or bypassable RLS policies, spoofable `X-Forwarded-For` rate limits, unbounded S3 presigned uploads, and unguarded SSRF fetches.

**VibeFortify** gives your AI agent progressive-disclosure security skills backed by strict TypeScript and PostgreSQL reference implementations, so it builds hardened backends by default and audits existing codebases before you deploy.

---

## Before vs. After (What VibeFortify Fixes)

Without explicit security constraints, AI assistants frequently ship subtle vulnerabilities that pass basic testing but fail in production:

| Default AI Output (Vulnerable) | With VibeFortify Installed (Hardened) |
| :--- | :--- |
| Stores JWTs in `localStorage` (one XSS = full account takeover) | Host-only `__Host-` `HttpOnly` cookies + `Origin`/`Sec-Fetch-Site` CSRF checks |
| Queries `WHERE id = req.params.id` (any user reads/edits anyone's data) | Scopes every query by verified session `userId`/`orgId` (`BOLA/IDOR` defense) |
| Reads `req.headers['x-forwarded-for']` for rate limits (bypassed in 1 header) | Uses `req.ip` + configured `trust proxy` + atomic Redis sliding window |
| Checks `SELECT 1 FROM users` inside a `users` RLS policy (`42P17` crash) | Uses non-recursive `SECURITY DEFINER` helper + column-level `role` locks |
| Signs S3 PUT URLs without size bounds (1 KB check → 5 GB OOM attack) | Presigned POST `content-length-range` + `HeadObject` + magic bytes + Sharp |

---

## Quick Install

### Using `skills` CLI (Antigravity, Claude Code, Cursor, Codex, etc.)

```bash
npx skills add menogt/VibeFortify
```

### Manual Install (Antigravity / `.agents` compatible)

**Project-scoped** (recommended for teams):
```bash
git clone https://github.com/menogt/VibeFortify.git /tmp/VibeFortify
cp -r /tmp/VibeFortify/skills/* .agents/skills/
```

**Global** (applies across all workspaces on your machine):
```bash
git clone https://github.com/menogt/VibeFortify.git /tmp/VibeFortify
cp -r /tmp/VibeFortify/skills/* ~/.gemini/config/skills/
```

**As an Antigravity Plugin** (includes `plugin.json`):
```bash
git clone https://github.com/menogt/VibeFortify.git ~/.gemini/config/plugins/VibeFortify
```

---

## Skills Included

VibeFortify is split into two focused skills using **progressive disclosure**—the agent loads only the reference blueprint relevant to your current task, keeping context lean.

### 1. `vibefortify-backend` — Secure Implementation & Hardening

Activated when designing, building, or hardening backend code (Node.js, Express, Next.js App Router, Prisma, PostgreSQL/Supabase, S3/R2, Redis).

| Reference Module | What It Enforces |
| :--- | :--- |
| [auth-and-sessions.md](./skills/vibefortify-backend/references/auth-and-sessions.md) | Host-only `__Host-` `HttpOnly` cookies (never `localStorage`), `RS256`/`EdDSA` with `kid` rotation, atomic transactional refresh rotation with reuse detection, `Argon2id` + constant-time verification, dual-key login throttling, and `Origin`/`Sec-Fetch-Site` CSRF defense. |
| [authorization-bola.md](./skills/vibefortify-backend/references/authorization-bola.md) | Object-level ownership & multi-tenant scoping (BOLA/IDOR), function-level access control (BFLA), atomic conditional SQL updates to kill TOCTOU double-spend races, and idempotency keys. |
| [file-uploads.md](./skills/vibefortify-backend/references/file-uploads.md) | Direct-to-quarantine S3 Presigned POST with enforced `content-length-range`, `HeadObject` size check, full magic-byte validation (`JPEG`, `PNG`, `GIF`, `RIFF`+`WEBP`, `%PDF-`), Sharp re-encoding with tight decompression-bomb caps, malware scan hook, and isolated sandbox CDN serving. |
| [database-rls.md](./skills/vibefortify-backend/references/database-rls.md) | Strict Zod schemas (`.strict()`), prototype-safe `Object.hasOwn()` allowlisting, parameterized Prisma queries, non-recursive PostgreSQL/Supabase RLS (`SECURITY DEFINER` + column-level `role` protection), `NOBYPASSRLS` Prisma transaction scoping, `AES-256-GCM` PII encryption, and append-only redacted audit logs via `$extends()`. |
| [infrastructure-hardening.md](./skills/vibefortify-backend/references/infrastructure-hardening.md) | Atomic Redis sliding-window rate limiting (`req.ip` + accurate `trust proxy`, auth-before-user-limit, fail-closed auth vs fail-open reads), CSP/HSTS/CORS (`Vary: Origin`), Slowloris HTTP timeouts, structured Pino secret redaction, and correlation-ID error handling. |
| [ssrf-and-webhooks.md](./skills/vibefortify-backend/references/ssrf-and-webhooks.md) | Outbound SSRF guard blocking private/loopback/cloud-metadata CIDRs (`169.254.169.254`, `127.0.0.0/8`, `::ffff:127.0.0.1`), disabled auto-redirects, byte caps, and raw-body HMAC-SHA256 webhook verification with `timingSafeEqual`, ±5 min replay window, and deduplication. |
| [modern-stack-and-ai.md](./skills/vibefortify-backend/references/modern-stack-and-ai.md) | Next.js App Router security (independent auth + Zod in every Server Action, `server-only` Data Access Layer, never middleware-only auth, Open Redirect sanitization), startup env validation, container/CI supply-chain hygiene, and AI/LLM tool-call & RAG tenant isolation. |

### 2. `vibefortify-audit` — Pre-Deployment Security Review & Testing

Activated when auditing a repository, reviewing a PR for vulnerabilities, checking deployment readiness, or writing security verification tests.

| Reference Module | Purpose |
| :--- | :--- |
| [checklists.md](./skills/vibefortify-audit/references/checklists.md) | 25-point quick health triage scorecard + full 85-point VibeFortify Master Security Checklist. |
| [audit-report-template.md](./skills/vibefortify-audit/references/audit-report-template.md) | Structured executive & engineering report template with severity SLAs, `file:line` evidence, drop-in fixes, and deployment verdict. |
| [security-testing.md](./skills/vibefortify-audit/references/security-testing.md) | Concrete negative integration test matrix & Vitest/Supertest examples proving IDOR, mass assignment, CSRF, SSRF, and header protections hold. |

---

## Example Prompts

Once installed, prompt your agent naturally:

- *"Use VibeFortify to build cookie-based authentication with atomic refresh token rotation and CSRF protection for my Express API."*
- *"Harden our S3 file upload flow with size-enforced presigned POSTs, magic-byte validation, and Sharp re-encoding."*
- *"Write non-recursive Supabase RLS policies for `users`, `orders`, and `audit_logs` that prevent users from escalating their own role."*
- *"Run a pre-deployment VibeFortify security audit on `src/api/` and output the 25-point triage score and remediation plan."*
- *"Add SSRF protection to our webhook/URL preview fetcher and write Vitest security tests verifying private IPs are blocked."*

---

## Repository Structure

```text
VibeFortify/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/validate.yml
├── assets/
│   ├── logo-dark.svg
│   ├── logo-light.svg
│   ├── logo-mark.svg
│   └── social-preview.png
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
├── plugin.json
└── skills/
    ├── vibefortify-backend/
    │   ├── SKILL.md
    │   └── references/
    │       ├── auth-and-sessions.md
    │       ├── authorization-bola.md
    │       ├── database-rls.md
    │       ├── file-uploads.md
    │       ├── infrastructure-hardening.md
    │       ├── modern-stack-and-ai.md
    │       └── ssrf-and-webhooks.md
    └── vibefortify-audit/
        ├── SKILL.md
        └── references/
            ├── audit-report-template.md
            ├── checklists.md
            └── security-testing.md
```

---

## Contributing, Security & Releases

- **Changelog:** See [CHANGELOG.md](./CHANGELOG.md) for release notes and version history.
- **Contributing:** PRs for new framework adapters, hardening rules, or security checks are welcome—see [CONTRIBUTING.md](./CONTRIBUTING.md).
- **Security Policy:** Found a flaw in a reference pattern? See [SECURITY.md](./SECURITY.md) for responsible disclosure.

---

## Disclaimer

VibeFortify provides security blueprints, reference implementations, and automated audit workflows designed to eliminate common backend vulnerability classes. It does not replace dedicated penetration testing, threat modeling for domain-specific compliance (PCI-DSS, HIPAA, SOC 2), or ongoing dependency/infrastructure monitoring.

---

## Author

Created by **Menaka Sahan Perera** ([@menogt](https://github.com/menogt)).

Licensed under the [MIT License](./LICENSE).

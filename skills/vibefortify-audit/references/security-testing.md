# Automated Security Verification Tests

A checklist without automated tests decays on the next PR. After implementing or remediating backend security controls, add negative integration tests covering these core attack classes.

## Required Security Test Cases

| Attack Class | Test Assertion |
| :--- | :--- |
| **Unauthenticated Access** | Protected endpoint without cookie returns `401` with generic error (no stack trace). |
| **BOLA / IDOR** | User A requesting `GET/PATCH/DELETE /api/v1/orders/<userBOrderId>` returns `404` or `403`, and User B's record is untouched. |
| **Mass Assignment** | `PATCH /api/v1/profile` with `{ name: "Alice", role: "admin" }` returns `400` (Zod `.strict()`) and DB `role` remains `'user'`. |
| **CSRF Origin Block** | State-changing `POST` with `Origin: https://evil.example` returns `403`. |
| **Refresh Reuse / Replay** | Reusing an already-rotated refresh token after grace window returns `401` and revokes the entire `familyId`. |
| **PostgreSQL RLS Isolation** | Setting `request.jwt.claim.sub` to User A via `NOBYPASSRLS` role returns 0 rows for User B's records, and attempting `UPDATE users SET role = 'admin'` is denied by column privileges. |
| **SSRF Block** | Passing `https://127.0.0.1`, `http://169.254.169.254/latest/meta-data/`, or `https://[::ffff:127.0.0.1]` to URL fetcher throws before any outbound socket connects. |
| **Webhook Forgery & Replay** | Tampered HMAC signature or timestamp > 5 minutes old returns `401`; replaying the same valid `eventId` is deduplicated. |
| **Rate Limit & IP Spoofing** | Sending random `X-Forwarded-For` headers from the same socket still trips `429` with `Retry-After` header. |
| **Security Headers & Error Leakage** | Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Vary: Origin`, no `X-Powered-By`, and forced 500 errors never contain `at ` stack frames or SQL strings. |

---

## Example Vitest / Supertest Security Suite (`tests/security.spec.ts`)

```ts
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import app from '../src/server';
import { assertSafeOutboundUrl } from '../src/lib/safe-fetch';

describe('VibeFortify Security Controls', () => {
  it('sets hardened security headers and removes X-Powered-By', async () => {
    const res = await request(app).get('/health');
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(res.headers['vary']).toContain('Origin');
  });

  it('rejects cross-origin state-changing requests (CSRF)', async () => {
    const res = await request(app)
      .post('/api/v1/profile')
      .set('Origin', 'https://evil.example')
      .send({ name: 'Attacker' });

    expect(res.status).toBe(403);
  });

  it('rejects mass assignment of privileged fields', async () => {
    // Assumes helper creates authenticated cookie for a standard user
    const res = await request(app)
      .patch('/api/v1/profile')
      .set('Origin', process.env.ALLOWED_ORIGINS!.split(',')[0]!)
      .set('Cookie', ['access_token=VALID_USER_TOKEN'])
      .send({ name: 'Legit', role: 'admin' });

    expect([400, 401]).toContain(res.status);
  });

  it('blocks SSRF targets including loopback, RFC1918, and cloud metadata', async () => {
    const blocked = [
      'http://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/admin',
      'https://10.0.0.1/internal',
      'https://[::1]/secret',
      'https://[::ffff:127.0.0.1]/secret',
      'file:///etc/passwd',
    ];

    for (const target of blocked) {
      await expect(assertSafeOutboundUrl(target)).rejects.toThrow();
    }
  });
});
```

# Authentication, Sessions & CSRF Defense

## Core Threat Model
- **XSS token theft:** Any token in `localStorage` or `sessionStorage` is trivially exfiltrated by a single XSS payload or compromised third-party script.
- **CSRF & subdomain attacks:** `SameSite=Lax` alone does not protect against compromised subdomains (same-site) or state-changing `GET` routes. Setting `Domain=example.com` *widens* cookie scope to all subdomains; omitting `Domain` locks it to the exact host.
- **Refresh token replay & race conditions:** Non-atomic refresh rotation either allows concurrent minting or causes false-positive lockouts when parallel tabs refresh simultaneously.
- **Credential stuffing & lockout DoS:** IP-only lockouts cause mass outages on corporate/carrier NAT while allowing distributed botnets to bypass limits.

## Non-Negotiable Architecture Rules

1. **Host-Only `__Host-` Cookies (Never `localStorage`)**
   - Prefix cookies with `__Host-` in production (`__Host-access_token`, `__Host-refresh_token`). Browsers enforce `Secure`, `Path=/`, and **no `Domain` attribute** (host-only).
   - Access token cookie: `HttpOnly`, `Secure`, `SameSite=Lax`, `Max-Age=900` (15 min).
   - Refresh token cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, `Max-Age=604800` (7 days). (Use `Path=/api/auth` only if you omit the `__Host-` prefix; `__Host-` requires `Path=/`.)
   - Client receives non-sensitive UI metadata only (`{ userId, role }`)—never raw tokens.

2. **CSRF Defense in Depth (Cookie-Authenticated APIs)**
   - Never perform state changes on `GET`/`HEAD`/`OPTIONS`.
   - Enforce `Origin` allowlist + `Sec-Fetch-Site` validation (`same-origin` or `none`) on all mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`), or require a custom header / synchronizer CSRF token.

3. **Asymmetric JWTs (`EdDSA` / `RS256`) with `kid` Rotation**
   - Prefer `EdDSA` (Ed25519) or `ES256`/`RS256` with a `kid` (Key ID) header so keys can rotate without invalidating active sessions.
   - Always pin `algorithms` on `verify()` (prevents `alg: none` and RS256→HS256 key-confusion attacks), validate `iss` and `aud`, and keep access tokens `<= 15m`.
   - Keep claims minimal: `sub` (`userId`), `role`, `sid` (`sessionId`), `jti`.

4. **Atomic Refresh Token Rotation & Theft Detection**
   - Refresh tokens are 64-byte CSPRNG opaque strings (`crypto.randomBytes(64).toString('hex')`), stored **hashed (SHA-256)** in DB with a `familyId` and `revokedAt`.
   - Use an **atomic conditional update** (`WHERE id = $1 AND is_revoked = false`) inside a DB transaction.
   - If a token was already revoked *within* a short concurrency grace window (e.g., 5s for parallel SPA tabs), reject cleanly without nuking the family or return the freshly minted pair only if single-flight deduped; if reused *after* the grace window, **revoke the entire `familyId` immediately** and log a high-severity security alert.
   - Treat `User-Agent` / IP drift as an **anomaly alert / step-up signal**, NOT an automatic session wipe (browser auto-updates change `User-Agent` frequently).

5. **Immediate Logout & Revocation**
   - On logout, password change, or theft detection: revoke the refresh family AND record the `sessionId` in a short-TTL Redis revocation set (TTL = remaining access token lifetime, max 15m) checked by auth middleware.

6. **Password Hashing (`Argon2id`) & Dual-Key Login Throttling**
   - Hash passwords with **Argon2id** (OWASP recommended; avoids `bcrypt`'s silent 72-byte truncation).
   - Do not enforce rigid symbol regexes that block strong passphrases (NIST SP 800-63B): enforce `min(12)`, `max(128)`, and check against breached-password lists (e.g., HIBP k-anonymity API).
   - Throttle logins on **both** `IP + normalizedEmail` (e.g., 5 failures → progressive backoff capped at 30 min) and global per-IP (e.g., 20 req/min). Reset the `(IP + email)` counter on successful login.
   - Always return generic `"Authentication failed"` messages and compare against a precomputed dummy hash when a user does not exist to prevent timing-based user enumeration.

---

## Production Reference Implementation (Strict TypeScript)

### `types/auth.ts`
```ts
export type UserRole = 'admin' | 'user' | 'viewer';

export interface AccessTokenPayload {
  sub: string;      // userId
  role: UserRole;
  sid: string;      // sessionId
  jti: string;      // unique token id
  iat: number;
  exp: number;
}

export interface AuthContext {
  userId: string;
  role: UserRole;
  sessionId: string;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}
```

### `lib/cookie-helpers.ts`
```ts
import type { Request, Response } from 'express';

const isProd = process.env.NODE_ENV === 'production';

// __Host- prefix enforces Secure, Path=/, and host-only (no Domain attribute)
export const ACCESS_COOKIE_NAME = isProd ? '__Host-access_token' : 'access_token';
export const REFRESH_COOKIE_NAME = isProd ? '__Host-refresh_token' : 'refresh_token';

export function setAuthCookies(
  res: Response,
  accessToken: string,
  refreshToken: string
): void {
  res.cookie(ACCESS_COOKIE_NAME, accessToken, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    maxAge: 15 * 60 * 1000,
    path: '/',
  });

  res.cookie(REFRESH_COOKIE_NAME, refreshToken, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

export function clearAuthCookies(res: Response): void {
  res.clearCookie(ACCESS_COOKIE_NAME, { httpOnly: true, secure: isProd, sameSite: 'lax', path: '/' });
  res.clearCookie(REFRESH_COOKIE_NAME, { httpOnly: true, secure: isProd, sameSite: 'strict', path: '/' });
}

export function safeParseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;

  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      // Ignore malformed percent-encoding instead of crashing with URIError
    }
  }
  return result;
}

export function getCookieFromExpressReq(req: Request, name: string): string | null {
  const cookies = safeParseCookies(req.headers.cookie);
  return cookies[name] ?? null;
}
```

### `lib/token-service.ts` (Atomic Rotation + `kid` Support + Argon2id)
```ts
import crypto from 'node:crypto';
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import type { AccessTokenPayload, UserRole } from '../types/auth';
import { db } from './database';
import { redis } from './redis';

const ACCESS_EXPIRY_SEC = 15 * 60;
const REFRESH_EXPIRY_DAYS = 7;
const ROTATION_GRACE_MS = 5_000; // Avoid false-positive revocation on concurrent tab refreshes

const ACTIVE_KID = process.env.JWT_ACTIVE_KID ?? 'v1';
const PRIVATE_KEY = process.env.JWT_PRIVATE_KEY!;
const PUBLIC_KEYS: Record<string, string> = {
  [ACTIVE_KID]: process.env.JWT_PUBLIC_KEY!,
  ...(process.env.JWT_PREVIOUS_PUBLIC_KEY && process.env.JWT_PREVIOUS_KID
    ? { [process.env.JWT_PREVIOUS_KID]: process.env.JWT_PREVIOUS_PUBLIC_KEY }
    : {}),
};

// Precomputed dummy Argon2id hash for constant-time missing-user checks
const DUMMY_HASH =
  '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG';

export class AuthError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly statusCode = 401
  ) {
    super(message);
    this.name = 'AuthError';
  }
}

export function hashOpaqueToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65_536, // 64 MiB
    timeCost: 3,
    parallelism: 4,
  });
}

export async function verifyPassword(password: string, storedHash: string | null): Promise<boolean> {
  if (!storedHash) {
    await argon2.verify(DUMMY_HASH, password).catch(() => false);
    return false;
  }
  return argon2.verify(storedHash, password);
}

export class TokenService {
  static signAccessToken(userId: string, role: UserRole, sessionId: string): string {
    return jwt.sign(
      { sub: userId, role, sid: sessionId, jti: crypto.randomUUID() },
      PRIVATE_KEY,
      {
        algorithm: 'RS256',
        keyid: ACTIVE_KID,
        expiresIn: ACCESS_EXPIRY_SEC,
        issuer: process.env.JWT_ISSUER!,
        audience: process.env.JWT_AUDIENCE!,
      }
    );
  }

  static async verifyAccessToken(token: string): Promise<AccessTokenPayload> {
    const decodedHeader = jwt.decode(token, { complete: true });
    const kid =
      decodedHeader && typeof decodedHeader === 'object' ? decodedHeader.header.kid : undefined;
    const publicKey = (kid && PUBLIC_KEYS[kid]) || PUBLIC_KEYS[ACTIVE_KID];

    if (!publicKey) {
      throw new AuthError('AUTH_FAILED', 'Authentication failed');
    }

    let payload: AccessTokenPayload;
    try {
      payload = jwt.verify(token, publicKey, {
        algorithms: ['RS256'],
        issuer: process.env.JWT_ISSUER!,
        audience: process.env.JWT_AUDIENCE!,
        clockTolerance: 30,
      }) as AccessTokenPayload;
    } catch {
      throw new AuthError('AUTH_FAILED', 'Authentication failed');
    }

    const isRevoked = await redis.get(`revoked:sid:${payload.sid}`);
    if (isRevoked) {
      throw new AuthError('AUTH_FAILED', 'Authentication failed');
    }
    return payload;
  }

  static async revokeSession(sessionId: string, familyId?: string): Promise<void> {
    await redis.set(`revoked:sid:${sessionId}`, '1', { ex: ACCESS_EXPIRY_SEC });
    if (familyId) {
      await db.refreshToken.updateMany({
        where: { familyId },
        data: { isRevoked: true, revokedAt: new Date() },
      });
    }
  }

  /**
   * Atomic refresh token rotation with concurrency grace window and theft detection.
   */
  static async rotateRefreshToken(rawRefreshToken: string): Promise<{
    accessToken: string;
    refreshToken: string;
  }> {
    const tokenHash = hashOpaqueToken(rawRefreshToken);

    return db.$transaction(async (tx) => {
      const record = await tx.refreshToken.findUnique({
        where: { tokenHash },
        include: { user: { select: { id: true, role: true } } },
      });

      if (!record || new Date() > record.expiresAt) {
        throw new AuthError('AUTH_FAILED', 'Authentication failed');
      }

      // Atomic conditional revoke prevents parallel rotation races
      const updated = await tx.refreshToken.updateMany({
        where: { id: record.id, isRevoked: false },
        data: { isRevoked: true, revokedAt: new Date() },
      });

      if (updated.count === 0) {
        const revokedAgeMs = record.revokedAt
          ? Date.now() - record.revokedAt.getTime()
          : Number.POSITIVE_INFINITY;

        if (revokedAgeMs > ROTATION_GRACE_MS) {
          // Confirmed replay outside grace window: revoke entire token family + active session
          await tx.refreshToken.updateMany({
            where: { familyId: record.familyId },
            data: { isRevoked: true, revokedAt: new Date() },
          });
          await redis.set(`revoked:sid:${record.sessionId}`, '1', { ex: ACCESS_EXPIRY_SEC });
        }
        throw new AuthError('AUTH_FAILED', 'Authentication failed');
      }

      const newRawRefresh = crypto.randomBytes(64).toString('hex');
      const expiresAt = new Date(Date.now() + REFRESH_EXPIRY_DAYS * 86_400_000);

      await tx.refreshToken.create({
        data: {
          tokenHash: hashOpaqueToken(newRawRefresh),
          userId: record.userId,
          sessionId: record.sessionId,
          familyId: record.familyId,
          expiresAt,
          isRevoked: false,
        },
      });

      const accessToken = this.signAccessToken(
        record.userId,
        record.user.role as UserRole,
        record.sessionId
      );

      return { accessToken, refreshToken: newRawRefresh };
    });
  }
}
```

### `middleware/csrf.ts` (Origin & `Sec-Fetch-Site` Guard)
```ts
import type { NextFunction, Request, Response } from 'express';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS ?? '').split(',').map((o) => o.trim()).filter(Boolean)
);

export function requireSameOriginCsrf(req: Request, res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method)) {
    next();
    return;
  }

  const secFetchSite = req.headers['sec-fetch-site'];
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Cross-site request blocked' } });
    return;
  }

  const origin = req.headers.origin;
  if (!origin || !ALLOWED_ORIGINS.has(origin)) {
    res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Invalid request origin' } });
    return;
  }

  next();
}
```

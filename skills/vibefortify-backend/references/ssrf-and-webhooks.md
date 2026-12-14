# Outbound SSRF Defense & Webhook Verification

## 1. Server-Side Request Forgery (SSRF — OWASP A10)

Any backend that fetches user-supplied URLs (link previews, webhooks, avatar imports, PDF rendering, AI web tools) is a prime target for SSRF against internal services (`127.0.0.1`, Redis, admin panels) and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`).

### Non-Negotiable SSRF Rules
1. **Protocol allowlist:** Only `https:` (or `http:` if strictly required). Reject `file:`, `gopher:`, `data:`, `ftp:`.
2. **Resolve DNS and block private/reserved IPs:** Block loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
3. **Prevent DNS rebinding & redirect bypasses:** Pin the validated IP on connection (custom lookup/dispatcher) and **never auto-follow redirects** (`redirect: 'manual'`); if following redirects, re-validate every `Location` hop.
4. **Cap response size & timeout:** Abort after e.g. 5–10s and cap max bytes read so an attacker cannot stream an infinite response into RAM.

### Production Reference Implementation (`lib/safe-fetch.ts`)
```ts
import dns from 'node:dns/promises';
import net from 'node:net';

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts as [number, number, number, number];

  if (a === 0 || a === 10 || a === 127) return true;                     // 0.0.0.0/8, 10/8, loopback
  if (a === 169 && b === 254) return true;                               // Link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;                      // 172.16.0.0/12
  if (a === 192 && b === 168) return true;                               // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true;                     // CGNAT 100.64.0.0/10
  if (a >= 224) return true;                                             // Multicast & reserved
  return false;
}

function isBlockedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isBlockedIpv4(ip);
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return true; // ULA & link-local
    }
    if (lower.startsWith('::ffff:')) {
      return isBlockedIpv4(lower.slice(7)); // IPv4-mapped IPv6 bypass
    }
    return false;
  }
  return true;
}

export async function assertSafeOutboundUrl(
  rawUrl: string,
  allowedHosts?: ReadonlySet<string>
): Promise<{ url: URL; resolvedIp: string }> {
  const url = new URL(rawUrl);

  if (url.protocol !== 'https:') {
    throw new Error('Only HTTPS outbound URLs are permitted');
  }
  if (url.username || url.password) {
    throw new Error('Embedded credentials in URLs are forbidden');
  }
  if (allowedHosts && !allowedHosts.has(url.hostname)) {
    throw new Error('Hostname is not in allowlist');
  }

  const records = await dns.lookup(url.hostname, { all: true });
  if (records.length === 0) {
    throw new Error('DNS resolution failed');
  }
  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error('Blocked outbound IP range (SSRF protection)');
    }
  }

  return { url, resolvedIp: records[0]!.address };
}

export async function safeFetchText(
  rawUrl: string,
  options: { timeoutMs?: number; maxBytes?: number; allowedHosts?: ReadonlySet<string> } = {}
): Promise<string> {
  const timeoutMs = options.timeoutMs ?? 8_000;
  const maxBytes = options.maxBytes ?? 1_000_000; // 1 MB cap

  const { url } = await assertSafeOutboundUrl(rawUrl, options.allowedHosts);

  // Disable automatic redirects so attacker cannot 302 -> http://169.254.169.254
  const res = await fetch(url, {
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    throw new Error('Redirects are disabled on SSRF-protected fetches');
  }
  if (!res.ok || !res.body) {
    throw new Error(`Upstream returned HTTP ${res.status}`);
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error('Upstream response exceeded max byte limit');
    }
    chunks.push(value);
  }

  return Buffer.concat(chunks).toString('utf8');
}
```

> **Production Note:** For high-security egress, pair this check with a dedicated outbound HTTP proxy (e.g., Smokescreen / Envoy) or `undici` custom `lookup` pinned to `resolvedIp` so DNS cannot change between validation and TCP connect.

---

## 2. Webhook Security (HMAC-SHA256 + Replay + Idempotency)

### Non-Negotiable Webhook Rules
1. **Verify raw request bytes:** Mount `express.raw({ type: 'application/json', limit: '512kb' })` on the webhook route *before* `express.json()`. Never re-serialize `req.body`.
2. **Constant-time signature verification:** Always compare digests with `crypto.timingSafeEqual` after verifying identical buffer lengths.
3. **Timestamp replay window:** Reject events whose signed timestamp is older than ±5 minutes (`300s`).
4. **Idempotency deduplication:** Persist `eventId` with a unique index (or Redis `SET NX EX`) so replayed or retried webhooks never double-provision orders or credits.

### Production Reference Implementation (`middleware/webhook-verify.ts`)
```ts
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { redis } from '../lib/redis';

const MAX_DRIFT_SECONDS = 300; // 5-minute replay window

export function verifyHmacWebhook(secret: string) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const rawBody = req.body;
    if (!Buffer.isBuffer(rawBody)) {
      res.status(400).json({ error: { code: 'INVALID_BODY', message: 'Raw body required' } });
      return;
    }

    const signatureHeader = req.header('x-webhook-signature');
    const timestampHeader = req.header('x-webhook-timestamp');
    const eventId = req.header('x-webhook-id');

    if (!signatureHeader || !timestampHeader || !eventId) {
      res.status(401).json({ error: { code: 'INVALID_SIGNATURE', message: 'Missing webhook headers' } });
      return;
    }

    const ts = Number(timestampHeader);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_DRIFT_SECONDS) {
      res.status(401).json({ error: { code: 'REPLAY_REJECTED', message: 'Webhook timestamp outside allowed window' } });
      return;
    }

    const signedPayload = `${timestampHeader}.${rawBody.toString('utf8')}`;
    const expectedHex = crypto
      .createHmac('sha256', secret)
      .update(signedPayload)
      .digest('hex');

    const providedBuf = Buffer.from(signatureHeader, 'hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');

    if (
      providedBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(providedBuf, expectedBuf)
    ) {
      res.status(401).json({ error: { code: 'INVALID_SIGNATURE', message: 'Invalid signature' } });
      return;
    }

    // Atomic idempotency guard (24h dedup window)
    const isNew = await redis.set(`webhook:seen:${eventId}`, '1', { nx: true, ex: 86_400 });
    if (!isNew) {
      res.status(200).json({ received: true, duplicate: true });
      return;
    }

    next();
  };
}
```

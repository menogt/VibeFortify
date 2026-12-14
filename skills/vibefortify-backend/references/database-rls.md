# Database Security, Input Validation, RLS & Field Encryption

## Five-Layer Defense Model
1. **Strict Schema Validation (Zod `.strict()`):** Reject unknown fields before they reach the ORM. Never spread `req.body` into `create`/`update`. Use `Object.hasOwn()` (never `in`) for manual field whitelisting to avoid prototype-chain traversal.
2. **ORM Parameterization:** Use Prisma/Drizzle query builders exclusively. If raw SQL is unavoidable, use tagged template `Prisma.sql` / `$queryRaw` (never `$queryRawUnsafe` or string interpolation).
3. **Database-Enforced Row Level Security (PostgreSQL / Supabase):**
   - Enable **and force** RLS on every user-facing table (including `audit_logs`).
   - **Avoid infinite recursion:** Never query `users` inside an RLS policy on `users`. Use a `SECURITY DEFINER` helper function (with `SET search_path = ''`) or signed JWT `app_metadata`.
   - **Prevent role escalation:** RLS `FOR UPDATE` does not restrict columns! Revoke table-wide `UPDATE` and grant column-level `UPDATE (name, bio, avatar_url)` or enforce column immutability in a trigger.
   - **Prisma + RLS trap:** A DB owner/superuser role bypasses RLS. Connect Prisma using a dedicated `NOBYPASSRLS` role and call `SET LOCAL app.current_user_id = ...` inside a transaction wrapper.
4. **Explicit Field Projection & PII Encryption:** Always pass explicit `select` (or Prisma `omit`) so `passwordHash` and secrets never leave the auth layer. Encrypt high-sensitivity PII (SSN, tax IDs, tokens) at rest with **AES-256-GCM** (unique 96-bit IV + versioned key ID + AAD).
5. **Append-Only, Redacted Audit Logging:** Use Prisma Client Extensions (`prisma.$extends`, not removed `prisma.$use`), strip secrets/passwords before writing, store native JSON (not double-stringified), and **never delete audit logs when deleting a user** (`ON DELETE SET NULL`).

---

## Production Reference Implementation

### 1. Strict Zod Schemas & Safe Whitelisting (`schemas/user.ts`)
```ts
import { z } from 'zod';

// Supports international Unicode letters without allowing control characters
const safeNameSchema = z
  .string()
  .trim()
  .min(1, 'Name is required')
  .max(100, 'Name must be 100 characters or less')
  .regex(/^[\p{L}\p{M}\s'.-]+$/u, 'Name contains invalid characters');

// Follows NIST SP 800-63B: length-based, allows passphrases & all printable symbols
export const passwordSchema = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  .max(128, 'Password must be 128 characters or less');

export const createUserSchema = z
  .object({
    name: safeNameSchema,
    email: z.string().trim().toLowerCase().email().max(255),
    password: passwordSchema,
  })
  .strict();

// 'role', 'id', 'passwordHash' intentionally excluded; .strict() rejects extra keys
export const updateProfileSchema = z
  .object({
    name: safeNameSchema.optional(),
    bio: z.string().trim().max(500).optional(),
    avatarUrl: z
      .string()
      .url()
      .max(500)
      .refine((u) => u.startsWith('https://'), 'Avatar URL must use HTTPS')
      .optional(),
  })
  .strict()
  .refine((data) => Object.keys(data).length > 0, {
    message: 'At least one field must be provided',
  });

export type CreateUserInput = z.infer<typeof createUserSchema>;
export type UpdateProfileInput = z.infer<typeof updateProfileSchema>;

/**
 * Safe field allowlister using Object.hasOwn (immune to __proto__/constructor pollution).
 */
export function pickAllowedFields<T extends Record<string, unknown>, K extends keyof T>(
  input: T,
  allowedKeys: readonly K[]
): Pick<T, K> {
  const out = {} as Pick<T, K>;
  for (const key of allowedKeys) {
    if (Object.hasOwn(input, key)) {
      out[key] = input[key];
    }
  }
  return out;
}
```

### 2. Non-Recursive, Column-Hardened RLS (`sql/rls-policies.sql`)
```sql
-- Enable AND force RLS on ALL tables (including audit_logs)
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;
ALTER TABLE files ENABLE ROW LEVEL SECURITY;
ALTER TABLE files FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

-- Non-recursive admin helper (SECURITY DEFINER with locked search_path)
CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.users
    WHERE id = auth.uid() AND role = 'admin'
  );
$$;

REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;

-- Column-level restriction: authenticated users may ONLY update safe profile columns
REVOKE UPDATE ON public.users FROM authenticated;
GRANT UPDATE (name, bio, avatar_url) ON public.users TO authenticated;

-- USERS policies
CREATE POLICY "users_select_own_or_admin" ON public.users
  FOR SELECT TO authenticated
  USING (id = auth.uid() OR public.is_admin());

CREATE POLICY "users_update_own" ON public.users
  FOR UPDATE TO authenticated
  USING (id = auth.uid())
  WITH CHECK (id = auth.uid());

-- ORDERS policies
CREATE POLICY "orders_select_own_or_admin" ON public.orders
  FOR SELECT TO authenticated
  USING (user_id = auth.uid() OR public.is_admin());

CREATE POLICY "orders_insert_own" ON public.orders
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "orders_update_own" ON public.orders
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid())
  WITH CHECK (user_id = auth.uid());

-- FILES policies
CREATE POLICY "files_select_own_or_admin" ON public.files
  FOR SELECT TO authenticated
  USING (user_id = auth.uid() OR public.is_admin());

CREATE POLICY "files_insert_own" ON public.files
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "files_delete_own" ON public.files
  FOR DELETE TO authenticated
  USING (user_id = auth.uid());

-- AUDIT LOGS: append-only; only admins can read; NO public INSERT policy
-- (Backend service_role / dedicated writer role inserts logs; no UPDATE/DELETE granted)
REVOKE UPDATE, DELETE ON public.audit_logs FROM authenticated, anon;

CREATE POLICY "audit_logs_admin_select" ON public.audit_logs
  FOR SELECT TO authenticated
  USING (public.is_admin());
```

### 3. Prisma + RLS Session Scoping & Client Extension Audit (`lib/prisma-security.ts`)
```ts
import { Prisma, PrismaClient } from '@prisma/client';

const REDACTED_KEYS = new Set([
  'password',
  'passwordHash',
  'token',
  'tokenHash',
  'secret',
  'ssn',
]);

function redactObject(value: unknown): Prisma.InputJsonValue | undefined {
  if (!value || typeof value !== 'object') return undefined;
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    clean[k] = REDACTED_KEYS.has(k) ? '[REDACTED]' : v;
  }
  return clean as Prisma.InputJsonValue;
}

const AUDITED_MODELS = new Set(['User', 'Order', 'File']);
const MUTATING_OPS = new Set(['create', 'update', 'upsert', 'delete']);

export function createAuditedPrisma(base: PrismaClient) {
  return base.$extends({
    query: {
      $allModels: {
        async $allOperations({ model, operation, args, query }) {
          const result = await query(args);

          if (model && AUDITED_MODELS.has(model) && MUTATING_OPS.has(operation)) {
            const recordId =
              result && typeof result === 'object' && 'id' in result
                ? String((result as { id: unknown }).id)
                : null;

            // Fire-and-forget safe write; never leak passwordHash/secrets
            base.auditLog
              .create({
                data: {
                  action: operation.toUpperCase(),
                  table: model,
                  recordId,
                  newValues: redactObject(result),
                },
              })
              .catch((err) => console.error('[AUDIT_ERROR]', err));
          }

          return result;
        },
      },
    },
  });
}

/**
 * When using Prisma directly against PostgreSQL with RLS enabled,
 * connect as a NOBYPASSRLS role and run user-scoped queries inside this helper.
 */
export async function withRlsContext<T>(
  prisma: PrismaClient,
  userId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>
): Promise<T> {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('request.jwt.claim.sub', ${userId}, true)`;
    return fn(tx);
  });
}
```

### 4. Field-Level PII Encryption (`lib/pii-crypto.ts` — AES-256-GCM)
```ts
import crypto from 'node:crypto';

const KEY_VERSION = process.env.PII_KEY_VERSION ?? 'k1';
const KEYS: Record<string, Buffer> = {
  [KEY_VERSION]: Buffer.from(process.env.PII_ENCRYPTION_KEY_HEX!, 'hex'), // 32 bytes (64 hex chars)
};

export function encryptPii(plaintext: string, aadContext: string): string {
  const key = KEYS[KEY_VERSION];
  if (!key || key.length !== 32) throw new Error('Invalid 256-bit PII encryption key');

  const iv = crypto.randomBytes(12); // 96-bit unique IV per encryption
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aadContext, 'utf8'));

  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return `${KEY_VERSION}:${iv.toString('base64')}:${authTag.toString('base64')}:${ciphertext.toString('base64')}`;
}

export function decryptPii(encoded: string, aadContext: string): string {
  const [version, ivB64, tagB64, dataB64] = encoded.split(':');
  const key = version ? KEYS[version] : undefined;
  if (!key || !ivB64 || !tagB64 || !dataB64) throw new Error('Malformed encrypted payload');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAAD(Buffer.from(aadContext, 'utf8'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));

  return Buffer.concat([
    decipher.update(Buffer.from(dataB64, 'base64')),
    decipher.final(),
  ]).toString('utf8');
}
```

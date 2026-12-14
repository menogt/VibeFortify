# Authorization (BOLA/IDOR, BFLA, Multi-Tenancy) & Race Conditions

## Why Role Checks Are Not Enough
The #1 vulnerability in production APIs (OWASP API1:2023) is **Broken Object Level Authorization (BOLA / IDOR)**: a user is legitimately authenticated as `role: 'user'`, then requests `GET /api/invoices/other-users-uuid` and the server queries `WHERE id = req.params.id` without checking ownership or tenant membership.

## Core Rules

1. **Scope Every Query by Verified Session Identity**
   - Always derive `userId` and `organizationId` from `req.auth` (verified token/session), **never** from `req.body`, `req.query`, or trusting unverified route params.
   - Return `404 Not Found` (not `403`) when a user queries an object ID they don't own if revealing existence leaks sensitive info.
2. **Centralize Policy Checks (Deny-by-Default)**
   - Separate *authentication* (`who are you?`) from *authorization* (`can you perform action X on resource Y?`).
   - Enforce function-level checks (BFLA) on admin/internal endpoints AND object-level checks (BOLA) inside the service/data layer so background jobs, GraphQL, and Server Actions share the same guard.
3. **Eliminate TOCTOU / Double-Spend Race Conditions**
   - Never do `check balance in JS → update balance in DB` across separate queries. Two concurrent requests will both pass the check and double-spend credits, coupons, or quotas.
   - Use **atomic conditional SQL updates** (`UPDATE ... WHERE id = $1 AND balance >= $2`) or `SELECT ... FOR UPDATE` inside a DB transaction, plus **idempotency keys** on financial/mutating operations.

---

## Production Reference Implementation

### 1. Tenant- & Owner-Scoped Data Access (BOLA Prevention)
```ts
import { db } from './database';
import type { AuthContext } from '../types/auth';

export class ForbiddenError extends Error {
  readonly statusCode = 403;
  readonly code = 'FORBIDDEN';
}

export class NotFoundError extends Error {
  readonly statusCode = 404;
  readonly code = 'NOT_FOUND';
}

/**
 * Every read/write takes the verified AuthContext and scopes the DB WHERE clause.
 */
export async function getOrderForActor(actor: AuthContext, orderId: string) {
  const where =
    actor.role === 'admin'
      ? { id: orderId }
      : { id: orderId, userId: actor.userId };

  const order = await db.order.findFirst({
    where,
    select: {
      id: true,
      title: true,
      amount: true,
      status: true,
      createdAt: true,
    },
  });

  if (!order) {
    throw new NotFoundError('Order not found');
  }
  return order;
}

export async function updateOrderStatusForActor(
  actor: AuthContext,
  orderId: string,
  nextStatus: 'cancelled'
) {
  // Single atomic scoped update prevents both IDOR and race conditions
  const updated = await db.order.updateMany({
    where: {
      id: orderId,
      userId: actor.userId,
      status: 'pending', // State-machine guard
    },
    data: { status: nextStatus },
  });

  if (updated.count === 0) {
    throw new NotFoundError('Order not found or cannot be cancelled');
  }
}
```

### 2. Atomic Balance / Quota Deduction (TOCTOU Defense)
```ts
import { Prisma } from '@prisma/client';
import { db } from './database';

export async function debitWalletAtomically(params: {
  userId: string;
  amountCents: number;
  idempotencyKey: string;
}): Promise<{ debited: boolean }> {
  if (!Number.isInteger(params.amountCents) || params.amountCents <= 0) {
    throw new Error('Invalid debit amount');
  }

  return db.$transaction(async (tx) => {
    // 1. Idempotency check (unique index on idempotencyKey prevents replay/double-click)
    try {
      await tx.idempotencyKey.create({
        data: { key: params.idempotencyKey, userId: params.userId },
      });
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
        return { debited: false }; // Already processed
      }
      throw err;
    }

    // 2. Atomic conditional update — impossible to go negative under concurrency
    const updated = await tx.wallet.updateMany({
      where: {
        userId: params.userId,
        balanceCents: { gte: params.amountCents },
      },
      data: {
        balanceCents: { decrement: params.amountCents },
      },
    });

    if (updated.count !== 1) {
      throw new Error('Insufficient balance');
    }

    return { debited: true };
  });
}
```

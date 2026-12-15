import { Prisma, type PrismaClient } from '@prisma/client';

/**
 * 0.206 (§200, sec.script-proposal-queue): which approved versions the
 * automatic proposal sweep may send, decided in the database, and the
 * queue's health as /healthz reports it. `v` is a ScriptVersion and `s` its
 * Script in every query that uses these.
 */

/** The newest approved version of a script that is not deleted, with no allowlist entry. */
export const NEWEST_UNPROPOSED = Prisma.sql`v."status" = 'APPROVED' AND s."deletedAt" IS NULL
  AND v."version" = (SELECT max(n."version") FROM "ScriptVersion" n WHERE n."scriptId" = v."scriptId" AND n."status" = 'APPROVED')
  AND NOT EXISTS (SELECT 1 FROM "ScriptAllowlistEntry" e WHERE e."scriptVersionId" = v."id")`;

/**
 * …that may be proposed (script-library/access.ts proposable: no
 * independent review lacking) and is not given up, nor (given `now`) leased
 * by an instance or waiting out its backoff.
 */
export function ELIGIBLE(now: Date | null) {
  return Prisma.sql`${NEWEST_UNPROPOSED}
  AND (NOT v."reviewRequired" OR (NOT v."autoApproved" AND NOT v."selfReviewed") OR EXISTS (SELECT 1 FROM "ScriptCountersign" k WHERE k."scriptVersionId" = v."id"))
  AND NOT EXISTS (SELECT 1 FROM "ScriptProposalState" p WHERE p."scriptVersionId" = v."id"
    AND (p."status" <> 'PENDING'${now ? Prisma.sql` OR p."nextAttemptAt" > ${now} OR p."leaseUntil" > ${now}` : Prisma.empty}))`;
}

const LIVE = ['AWAITING_APPROVAL', 'ACTIVE'];

/**
 * Counts and one age, no names: versions waiting to be proposed (including
 * any backing off), retrying, given up, approved without the independent
 * review they need (never proposed automatically; someone should review
 * them), and live entries of deleted scripts not yet revoked.
 */
export async function proposalQueueHealth(prisma: Pick<PrismaClient, '$queryRaw' | 'scriptProposalState' | 'scriptAllowlistEntry'>, now = new Date()) {
  const [w] = await prisma.$queryRaw<{ waiting: bigint; oldest: Date | null }[]>`
    SELECT count(*) AS waiting, min(v."decidedAt") AS oldest FROM "ScriptVersion" v JOIN "Script" s ON s."id" = v."scriptId"
     WHERE ${ELIGIBLE(null)}`;
  const [u] = await prisma.$queryRaw<{ n: bigint }[]>`
    SELECT count(*) AS n FROM "ScriptVersion" v JOIN "Script" s ON s."id" = v."scriptId"
     WHERE ${NEWEST_UNPROPOSED} AND v."reviewRequired" AND (v."autoApproved" OR v."selfReviewed")
       AND NOT EXISTS (SELECT 1 FROM "ScriptCountersign" k WHERE k."scriptVersionId" = v."id")`;
  const open = { allowlistEntries: { none: {} }, script: { deletedAt: null } };
  const retrying = await prisma.scriptProposalState.count({ where: { status: 'PENDING', attempts: { gt: 0 }, scriptVersion: open } });
  const failed = await prisma.scriptProposalState.count({ where: { status: 'FAILED', scriptVersion: open } });
  const revocationsPending = await prisma.scriptAllowlistEntry.count({ where: { status: { in: LIVE }, scriptVersion: { script: { deletedAt: { not: null } } } } });
  return {
    waiting: Number(w?.waiting ?? 0), retrying, failed, notIndependentlyReviewed: Number(u?.n ?? 0), revocationsPending,
    oldestWaitingSeconds: w?.oldest ? Math.max(0, Math.round((now.getTime() - new Date(w.oldest).getTime()) / 1000)) : null,
  };
}

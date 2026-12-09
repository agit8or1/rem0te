import { Prisma } from '@prisma/client';
import type { PrismaService } from '../prisma/prisma.service';
import { NO_SIGNALS, signalsOf, type Signals } from './authority-signals';

/** At most this many computers' scans are read in one query. */
const CHUNK = 1000;

/**
 * 0.142 (sec.policy-authority, §134): each computer's management signals,
 * from the stored patch posture's `managers` and `scannedAt` only (never the
 * updates it lists). Read-only: one SELECT per chunk, and nothing written.
 * A computer with no stored scan has none (authority-signals.ts NO_SIGNALS).
 */
export async function readManagementSignals(prisma: PrismaService, endpointIds: readonly string[], now: number): Promise<Map<string, Signals>> {
  const out = new Map<string, Signals>();
  for (let i = 0; i < endpointIds.length; i += CHUNK) {
    const ids = endpointIds.slice(i, i + CHUNK);
    if (!ids.length) continue;
    const rows = await prisma.$queryRaw<{ endpointId: string; managers: unknown; scannedAt: string | null }[]>`
      SELECT "endpointId", "patchPosture"->'managers' AS "managers", "patchPosture"->>'scannedAt' AS "scannedAt"
      FROM "EndpointInventory" WHERE "endpointId" IN (${Prisma.join(ids)}) AND jsonb_typeof("patchPosture") = 'object'`;
    for (const r of rows) out.set(r.endpointId, signalsOf(r.managers, r.scannedAt, now));
  }
  for (const id of endpointIds) if (!out.has(id)) out.set(id, NO_SIGNALS);
  return out;
}

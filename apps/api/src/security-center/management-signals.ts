import { Prisma } from '@prisma/client';
import type { PrismaService } from '../prisma/prisma.service';
import { NO_SIGNALS, signalsOf, type Signals } from './authority-signals';
import { mdmEnrolment } from './controls';

/** At most this many computers' scans are read in one query. */
const CHUNK = 1000;

/**
 * 0.142 (sec.policy-authority, §134): each computer's management signals,
 * from the stored patch posture's `managers` and `scannedAt` only (never the
 * updates it lists). Read-only: one SELECT per chunk, and nothing written.
 * A computer with no stored scan has none (authority-signals.ts NO_SIGNALS).
 *
 * 0.147 (sec.authority-enrolment-read, §139): the same SELECT also reads, from
 * the computer's newest completed security_baseline run, only its
 * `tooLarge` flag and its authority section's `read` and `mdmEnrollment`
 * (one closed word; controls.ts mdmEnrolment decides), with the run's time.
 */
export async function readManagementSignals(prisma: PrismaService, endpointIds: readonly string[], now: number): Promise<Map<string, Signals>> {
  const out = new Map<string, Signals>();
  for (let i = 0; i < endpointIds.length; i += CHUNK) {
    const ids = endpointIds.slice(i, i + CHUNK);
    if (!ids.length) continue;
    const rows = await prisma.$queryRaw<{ endpointId: string; managers: unknown; scannedAt: string | null; enrol: unknown; enrolAt: Date | null }[]>`
      SELECT e."id" AS "endpointId",
        CASE WHEN jsonb_typeof(i."patchPosture") = 'object' THEN i."patchPosture"->'managers' END AS "managers",
        CASE WHEN jsonb_typeof(i."patchPosture") = 'object' THEN i."patchPosture"->>'scannedAt' END AS "scannedAt",
        jsonb_build_object('tooLarge', b."result"->'tooLarge', 'authority', jsonb_build_object('read', b."result"->'authority'->'read', 'mdmEnrollment', b."result"->'authority'->'mdmEnrollment')) AS "enrol",
        b."completedAt" AS "enrolAt"
      FROM "Endpoint" e
      LEFT JOIN "EndpointInventory" i ON i."endpointId" = e."id"
      LEFT JOIN LATERAL (
        SELECT d."result", d."completedAt" FROM "DiagnosticRun" d
        WHERE d."endpointId" = e."id" AND d."key" = 'security_baseline' AND d."status" = 'COMPLETED' AND d."completedAt" IS NOT NULL
        ORDER BY d."completedAt" DESC LIMIT 1
      ) b ON true
      WHERE e."id" IN (${Prisma.join(ids)})`;
    for (const r of rows) {
      const enrolment = r.enrolAt ? { state: mdmEnrolment(r.enrol), at: r.enrolAt } : undefined;
      out.set(r.endpointId, signalsOf(r.managers, r.scannedAt, now, enrolment));
    }
  }
  for (const id of endpointIds) if (!out.has(id)) out.set(id, NO_SIGNALS);
  return out;
}

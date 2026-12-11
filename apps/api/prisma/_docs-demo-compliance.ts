/**
 * Security & Compliance Center demo data (0.160), for the walkthrough and the
 * gallery. Runs ONLY against the throwaway reboot_remote_docs database, after
 * _docs-demo-data.ts, and can be re-run: it deletes what it owns first.
 *
 * It writes, for every assigned Windows computer in the demo:
 *   - one stored finding per Windows control in the catalog (controls.ts),
 *     mostly passing, with a few failures and unreported values chosen by a
 *     hash of the computer and the control, so a re-run gives the same page;
 *     Harbor Logistics' dispatch computers fail a little more, so its roll-up
 *     has something to say. No critical control fails: a failed critical
 *     control caps a score at 49, which is true and is not what this demo is
 *     about;
 *   - fourteen days of daily score rows before today, drifting up, so the
 *     Center's trend has a line. Today's row is not written here: the demo API
 *     runs the score sweep (SCORE_SWEEP on, SCORE_SWEEP_SECONDS) and writes it
 *     from these findings the way it would on a real server.
 *
 * Nothing here was read from a computer. Every evidence line says so.
 *
 *   DATABASE_URL=…/reboot_remote_docs npx tsx prisma/_docs-demo-compliance.ts
 */
import { PrismaClient } from '@prisma/client';
import { createHash } from 'crypto';
import { CONTROLS, fingerprintOf, type ControlStatus } from '../src/security-center/controls';
import { bandOf, SCORES_VERSION } from '../src/security-center/scores';

const prisma = new PrismaClient();
if (!process.env.DATABASE_URL?.includes('reboot_remote_docs')) {
  throw new Error('Refusing to run: DATABASE_URL is not the docs database');
}

const HOUR = 3_600_000, DAY = 24 * HOUR;
const WINDOWS = CONTROLS.filter((c) => c.platform === 'windows');
const roll = (...parts: string[]) => createHash('sha256').update(parts.join('|')).digest().readUInt32BE(0) / 0xffffffff;

function statusFor(name: string, controlId: string, critical: boolean): ControlStatus {
  const r = roll('docs-compliance', name, controlId);
  if (critical) return r < 0.05 ? 'unknown' : 'pass';
  const failRate = name.startsWith('HARB-DISPATCH') ? 0.24 : name.startsWith('NWD-') ? 0.16 : 0.1;
  if (r < failRate) return 'fail';
  if (r < failRate + 0.06) return 'unknown';
  return 'pass';
}
const EVIDENCE: Record<ControlStatus, string> = {
  pass: 'Demo data: reported as expected',
  fail: 'Demo data: reported not as expected',
  unknown: 'Demo data: the computer did not report this value',
  not_applicable: 'Demo data: not applicable',
};

async function main() {
  const eps = await prisma.endpoint.findMany({
    where: { status: 'ACTIVE', tenantId: { not: null }, customerId: { not: null }, platform: { contains: 'Windows', mode: 'insensitive' } },
    select: { id: true, name: true, tenantId: true, customerId: true },
  });
  const ids = eps.map((e) => e.id);
  await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.securityScoreBandChange.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });

  const now = Date.now();
  for (const e of eps) {
    const checked = new Date(now - (2 + roll('age', e.name) * 8) * HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: WINDOWS.map((c) => {
        const status = statusFor(e.name, c.id, c.critical);
        const basis = { demo: true, status };
        return {
          endpointId: e.id, tenantId: e.tenantId!, customerId: e.customerId!, controlId: c.id, category: c.category, severity: c.severity,
          status, evidence: EVIDENCE[status], basis, fingerprint: fingerprintOf(c.id, status, basis), method: c.method,
          checkedAt: checked, statusSince: new Date(checked.getTime() - (1 + Math.floor(roll('since', e.name, c.id) * 20)) * DAY),
        };
      }),
    });
  }

  // History before today. 0114's trigger refuses any day but today, so it is
  // switched off for these inserts only, inside one transaction.
  const today = Math.floor(now / DAY) * DAY;
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" DISABLE TRIGGER endpoint_score_daily_today_only');
    for (const e of eps) {
      const base = e.name.startsWith('HARB-DISPATCH') ? 66 : e.name.startsWith('NWD-') ? 74 : 82;
      for (let d = 14; d >= 1; d--) {
        const posture = Math.min(98, Math.round(base - d * 0.6 + roll('p', e.name, String(d)) * 6));
        const health = Math.min(99, Math.round(80 + roll('h', e.name, String(d)) * 15));
        await tx.endpointScoreDaily.create({
          data: {
            endpointId: e.id, tenantId: e.tenantId!, customerId: e.customerId!, day: new Date(today - d * DAY), scoresVersion: SCORES_VERSION,
            postureScore: posture, postureBand: bandOf(posture), postureCoverage: 0.86, postureConfidence: 'high',
            healthScore: health, healthBand: bandOf(health), healthCoverage: 0.8, healthConfidence: 'high',
            computedAt: new Date(today - d * DAY + 6 * HOUR),
          },
        });
      }
    }
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" ENABLE TRIGGER endpoint_score_daily_today_only');
  });
  console.log(`compliance: ${eps.length} Windows computers, ${eps.length * WINDOWS.length} findings, 14 days of history`);
}

main().finally(() => prisma.$disconnect());

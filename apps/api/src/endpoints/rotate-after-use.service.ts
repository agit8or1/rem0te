import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { hostname } from 'node:os';
import { PrismaService } from '../prisma/prisma.service';
import { ContainmentService } from '../containment/containment.service';
import { RemoteAccessPolicyService } from '../remote-access/remote-access-policy.service';
import { rotationDue } from '../remote-access/rotate-after-use';
import {
  ROTATE_AFTER_USE_BATCH, ROTATE_AFTER_USE_MAX_ATTEMPTS, SWEEP_LEASE_MS, afterFailure, attemptsFor, errorText, jobWaits, runPass, sameRelease,
  type JobFacts, type PassResult, type StageOutcome, type Verdict,
} from '../remote-access/rotation-queue';
import { isWindowsPlatform, readOnlyAgentOs } from '../common/platform';
import { SIGNED_STICKY_MS, runsSignedAgent } from '../common/agent-identity';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { standardAgentMayRunCode } from '../update-trust/standard-agent';
import { EndpointsService } from './endpoints.service';

export { ROTATE_AFTER_USE_BATCH };

/** On unless exactly 'off'; every 5 minutes, at least 60 s outside tests. */
export function rotateAfterUseSweepConfig(env: Record<string, string | undefined>) {
  const enabled = env.ROTATE_AFTER_USE_SWEEP !== 'off';
  const seconds = Math.min(3600, Math.max(env.NODE_ENV === 'test' ? 1 : 60, Number(env.ROTATE_AFTER_USE_SWEEP_SECONDS) || 300));
  // The first retry's wait: five minutes, or as little as a second in a test (0.205, §199).
  const retryBaseMs = env.NODE_ENV === 'test' && Number(env.ROTATE_AFTER_USE_RETRY_BASE_SECONDS) > 0
    ? Math.min(300, Number(env.ROTATE_AFTER_USE_RETRY_BASE_SECONDS)) * 1000 : undefined;
  return { enabled, seconds, retryBaseMs };
}

/** The sweep's one row (0171). */
export const SWEEP_ID = 'rotate_after_use';

/**
 * Linux, or macOS under any of the names readOnlyAgentOs knows, as a
 * Postgres regular expression. It may let through a name readOnlyAgentOs
 * refuses (the guard after the read refuses it), never the reverse.
 */
const READ_ONLY_OS_SQL = '^\\s*(linux|(macos|mac|darwin|osx|os x)([^a-z0-9_]|$))';
const WINDOWS_SQL = '^\\s*win';

interface PageRow {
  id: string;
  passwordDisclosedAt: Date;
  rotationAckAt: Date | null;
  rotationRequestedAt: Date | null;
  pendingPasswordAt: Date | null;
  endpoint: { id: string; customerId: string | null; siteId: string | null; platform: string | null; updateChannel: string | null; signedSeenAt: Date | null };
  job: JobFacts | null;
}

/**
 * The rotate-after-use sweep (0.194, §182; the queue 0.205, §199;
 * docs/connecting.md "Rotate after use"). Every five minutes it finds
 * computers whose permanent RustDesk password was handed out
 * (passwordDisclosedAt) with no rotation staged and no acknowledgement since,
 * reads the remote access policy that governs each
 * (RemoteAccessPolicyService.rotationFor, read only), and, where the hold has
 * passed (rotate-after-use.ts rotationDue), asks
 * EndpointsService.stageRotationAfterUse to stage one. It never writes a
 * password or a RustdeskNode itself: it writes only its own queue rows
 * (RotateAfterUseJob: what it staged, attempts, the last error, when to try
 * again; RotateAfterUseSweep: the cursor, the lease, the last pass's counts).
 *
 * Fair (§199): the database filters what it can decide, before any limit, and
 * the rest is walked in id order from a cursor that wraps, so whatever sorts
 * ahead of a computer can never hold it back for more than a few passes
 * (rotation-queue.ts runPass). One API instance at a time: a lease on the
 * sweep's row, taken by one conditional UPDATE on the database's clock.
 *
 * Never: a computer in Managed Secure Access (any state: its password is the
 * agent's), a Linux or macOS computer (the agent only reports), one without a
 * device secret, an unassigned or archived one, or one whose customer (or the
 * whole server) is under a `remote` containment pause, which holds it until
 * the pause is lifted. ROTATE_AFTER_USE_SWEEP=off stops it; it is a test
 * switch and must not be set in production.
 */
@Injectable()
export class RotateAfterUseService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('RotateAfterUse');
  private readonly cfg = rotateAfterUseSweepConfig(process.env);
  private readonly owner = `${hostname().slice(0, 60)}:${process.pid}:${randomBytes(4).toString('hex')}`;
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly containment: ContainmentService,
    private readonly remoteAccess: RemoteAccessPolicyService,
    private readonly endpoints: EndpointsService,
    private readonly updateTrust: UpdateTrustService,
  ) {}

  onModuleInit() {
    if (!this.cfg.enabled || process.env.ROTATE_AFTER_USE_SWEEP === 'off') return;
    this.timer = setInterval(() => { void this.sweep(); }, this.cfg.seconds * 1000);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── The lease (one instance at a time, on the database's clock) ──────────

  private async takeLease(): Promise<boolean> {
    await this.prisma.rotateAfterUseSweep.createMany({ data: [{ id: SWEEP_ID }], skipDuplicates: true });
    const n = await this.prisma.$executeRaw`
      UPDATE "RotateAfterUseSweep" SET "leaseOwner" = ${this.owner},
        "leaseUntil" = (now() AT TIME ZONE 'UTC') + make_interval(secs => ${SWEEP_LEASE_MS / 1000})
      WHERE "id" = ${SWEEP_ID} AND ("leaseUntil" IS NULL OR "leaseUntil" < (now() AT TIME ZONE 'UTC'))`;
    return n === 1;
  }

  /** Still ours? Extends it. A lease another instance has taken is never renewed. */
  private async renewLease(): Promise<boolean> {
    const n = await this.prisma.$executeRaw`
      UPDATE "RotateAfterUseSweep" SET "leaseUntil" = (now() AT TIME ZONE 'UTC') + make_interval(secs => ${SWEEP_LEASE_MS / 1000})
      WHERE "id" = ${SWEEP_ID} AND "leaseOwner" = ${this.owner}`;
    return n === 1;
  }

  private async dropLease(): Promise<void> {
    await this.prisma.rotateAfterUseSweep.updateMany({ where: { id: SWEEP_ID, leaseOwner: this.owner }, data: { leaseOwner: null, leaseUntil: null } });
  }

  // ── What the database decides, before any limit ───────────────────────────

  private async page(after: string, limit: number, now: number, standardMayChange: boolean): Promise<PageRow[]> {
    const releasedBefore = new Date(now - 3_600_000); // the shortest hold is an hour
    const at = new Date(now);
    const signedSince = new Date(now - SIGNED_STICKY_MS);
    const rows = await this.prisma.$queryRaw<Array<{
      id: string; passwordDisclosedAt: Date; rotationAckAt: Date | null; rotationRequestedAt: Date | null; pendingPasswordAt: Date | null;
      endpointId: string; customerId: string | null; siteId: string | null; platform: string | null; updateChannel: string | null; signedSeenAt: Date | null;
      jobState: string | null; jobDisclosedAt: Date | null; jobAttempts: number | null; jobNextAttemptAt: Date | null;
    }>>`
      SELECT n."id", n."passwordDisclosedAt", n."rotationAckAt", n."rotationRequestedAt", n."pendingPasswordAt",
             e."id" AS "endpointId", e."customerId", e."siteId", e."platform", e."updateChannel", e."signedSeenAt",
             j."state" AS "jobState", j."disclosedAt" AS "jobDisclosedAt", j."attempts" AS "jobAttempts", j."nextAttemptAt" AS "jobNextAttemptAt"
        FROM "RustdeskNode" n
        JOIN "Endpoint" e ON e."id" = n."endpointId"
        LEFT JOIN "RotateAfterUseJob" j ON j."nodeId" = n."id"
       WHERE n."id" > ${after}
         AND n."passwordDisclosedAt" IS NOT NULL AND n."passwordDisclosedAt" <= ${releasedBefore}
         AND n."pendingPassword" IS NULL
         AND n."agentSecretHash" IS NOT NULL
         AND (n."rotationAckAt" IS NULL OR n."rotationAckAt" < n."passwordDisclosedAt")
         AND e."status" <> 'ARCHIVED' AND e."tenantId" IS NOT NULL AND e."customerId" IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM "MsaManagedComputer" m WHERE m."endpointId" = e."id")
         AND coalesce(e."platform", '') !~* ${READ_ONLY_OS_SQL}
         AND (${standardMayChange}::boolean OR coalesce(e."platform", '') !~* ${WINDOWS_SQL}
              OR (e."signedSeenAt" IS NOT NULL AND e."signedSeenAt" > ${signedSince})
              OR (e."signedSeenAt" IS NULL AND e."updateChannel" = 'signed'))
         AND (j."nodeId" IS NULL OR j."disclosedAt" <> n."passwordDisclosedAt" OR j."state" IN ('staged', 'held')
              OR (j."state" = 'retrying' AND j."nextAttemptAt" <= ${at}))
       ORDER BY n."id"
       LIMIT ${limit}`;
    return rows.map((r) => ({
      id: r.id, passwordDisclosedAt: r.passwordDisclosedAt, rotationAckAt: r.rotationAckAt, rotationRequestedAt: r.rotationRequestedAt, pendingPasswordAt: r.pendingPasswordAt,
      endpoint: { id: r.endpointId, customerId: r.customerId, siteId: r.siteId, platform: r.platform, updateChannel: r.updateChannel, signedSeenAt: r.signedSeenAt },
      job: r.jobState === null ? null : {
        state: r.jobState, disclosedAt: r.jobDisclosedAt!.getTime(), attempts: Number(r.jobAttempts ?? 0),
        nextAttemptAt: r.jobNextAttemptAt ? r.jobNextAttemptAt.getTime() : null,
      },
    }));
  }

  // ── What happened to one computer ─────────────────────────────────────────

  /**
   * Stage one rotation through EndpointsService.stageRotationAfterUse (the
   * one conditional write, audited) and record the outcome. A throw is a
   * failure: tried again after a back-off, at most
   * ROTATE_AFTER_USE_MAX_ATTEMPTS times for this release, then given up and
   * reported. A lost conditional write (staged, released again or
   * acknowledged meanwhile) is nobody's failure and records nothing.
   */
  private async stageOne(n: PageRow, d: { hours: number; source: string }, now: number): Promise<StageOutcome> {
    const ep = n.endpoint;
    const disclosedAt = n.passwordDisclosedAt;
    const before = attemptsFor(n.job, disclosedAt.getTime());
    let staged: boolean;
    try {
      staged = await this.endpoints.stageRotationAfterUse(ep.id, { nodeId: n.id, disclosedAt, requestedBefore: n.rotationRequestedAt, holdHours: d.hours, source: d.source });
    } catch (e) {
      const f = afterFailure(before, now, this.cfg.retryBaseMs);
      const row = { disclosedAt, state: f.state, attempts: f.attempts, lastError: errorText(e), lastAttemptAt: new Date(now), nextAttemptAt: f.nextAttemptAt === null ? null : new Date(f.nextAttemptAt), stagedAt: null };
      await this.prisma.rotateAfterUseJob.upsert({ where: { nodeId: n.id }, create: { nodeId: n.id, endpointId: ep.id, ...row }, update: row })
        .catch((w) => this.logger.warn(`rotate after use: the failure could not be recorded: ${errorText(w)}`));
      this.logger.warn(`rotate after use: one computer not staged (attempt ${f.attempts}, ${f.state === 'failed' ? 'given up for this release' : 'tried again later'}): ${errorText(e).slice(0, 160)}`);
      return 'failed';
    }
    if (!staged) return 'lost';
    const row = { disclosedAt, state: 'staged', attempts: Math.min(before + 1, ROTATE_AFTER_USE_MAX_ATTEMPTS), lastError: null, lastAttemptAt: new Date(now), nextAttemptAt: null, stagedAt: new Date(now) };
    await this.prisma.rotateAfterUseJob.upsert({ where: { nodeId: n.id }, create: { nodeId: n.id, endpointId: ep.id, ...row }, update: row })
      .catch((w) => this.logger.warn(`rotate after use: a staging could not be recorded: ${errorText(w)}`));
    return 'staged';
  }

  /** Held by a remote pause: recorded once per release, so the count of held computers is a read. */
  private async recordHeld(n: PageRow): Promise<void> {
    const disclosedAt = n.passwordDisclosedAt;
    if (sameRelease(n.job, disclosedAt.getTime()) && n.job.state === 'held') return;
    const row = { disclosedAt, state: 'held', attempts: attemptsFor(n.job, disclosedAt.getTime()), lastError: null, nextAttemptAt: null, stagedAt: null };
    await this.prisma.rotateAfterUseJob.upsert({ where: { nodeId: n.id }, create: { nodeId: n.id, endpointId: n.endpoint.id, ...row }, update: row })
      .catch((w) => this.logger.warn(`rotate after use: a hold could not be recorded: ${errorText(w)}`));
  }

  // ── One pass ──────────────────────────────────────────────────────────────

  async sweep(now = Date.now()): Promise<(PassResult & { leased: true }) | null> {
    if (this.busy) return null;
    this.busy = true;
    let leased = false;
    try {
      leased = await this.takeLease();
      if (!leased) return null; // another instance is sweeping
      const state = await this.prisma.rotateAfterUseSweep.findUnique({ where: { id: SWEEP_ID }, select: { cursor: true } });
      // 0.202 (§194): a standard Windows agent is read-only until migrated,
      // so it is handed no rotation and none is staged for it, unless the
      // heartbeat gate passes (a test database only).
      const standardMayChange = standardAgentMayRunCode(await this.updateTrust.gateForHeartbeat('legacy'));
      const paused = new Map<string, boolean>();
      const decided = new Map<string, { hours: number; source: string }>();
      const result = await runPass<PageRow>({
        page: async (after, limit) => {
          if (!(await this.renewLease())) throw new Error('the sweep lease was taken by another instance');
          return this.page(after, limit, now, standardMayChange);
        },
        classify: async (nodes) => {
          const out = new Map<string, Verdict>();
          const candidates = nodes.filter((n) => n.endpoint && !readOnlyAgentOs(n.endpoint.platform)
            && (standardMayChange || !isWindowsPlatform(n.endpoint.platform) || runsSignedAgent({ updateChannel: n.endpoint.updateChannel, signedSeenAt: n.endpoint.signedSeenAt }))
            && !jobWaits(n.job, n.passwordDisclosedAt.getTime(), now));
          if (!candidates.length) return out;
          const decisions = await this.remoteAccess.rotationFor(candidates.map((n) => n.endpoint));
          for (const n of candidates) {
            const ep = n.endpoint;
            const d = decisions.get(ep.id);
            if (!d) continue;
            const facts = { disclosedAt: n.passwordDisclosedAt?.getTime() ?? null, ackAt: n.rotationAckAt?.getTime() ?? null, pendingAt: n.pendingPasswordAt?.getTime() ?? null };
            if (!rotationDue(facts, d.hours, now)) { out.set(n.id, 'not_due'); continue; }
            decided.set(n.id, d);
            const key = ep.customerId ?? '';
            if (!paused.has(key)) paused.set(key, !!(await this.containment.blocking('remote', ep.customerId)));
            out.set(n.id, paused.get(key) ? 'held' : 'due');
          }
          return out;
        },
        stage: (n) => this.stageOne(n, decided.get(n.id)!, now),
        held: (n) => this.recordHeld(n),
      }, { cursor: state?.cursor ?? '' });
      // The cursor moves only while the lease is still ours.
      const done = await this.prisma.rotateAfterUseSweep.updateMany({
        where: { id: SWEEP_ID, leaseOwner: this.owner },
        data: {
          cursor: result.cursor, passes: { increment: 1 }, ...(result.wrapped ? { wraps: { increment: 1 }, lastWrapAt: new Date(now) } : {}),
          lastRunAt: new Date(now), lastScanned: result.scanned, lastStaged: result.staged, lastHeld: result.held, lastFailed: result.failed, lastNotDue: result.notDue,
          leaseOwner: null, leaseUntil: null,
        },
      });
      leased = false;
      if (done.count !== 1) { this.logger.warn('rotate after use: the lease was lost during the pass; its cursor was not saved'); return null; }
      if (result.staged || result.held || result.failed) {
        this.logger.log(`rotate after use: ${result.staged} rotation(s) staged, ${result.held} held by a remote pause, ${result.failed} failed (retried with back-off), ${result.scanned} visited`);
      }
      return { ...result, leased: true };
    } catch (e) {
      this.logger.warn(`rotate after use sweep failed: ${errorText(e)}`);
      return null;
    } finally {
      if (leased) await this.dropLease().catch(() => { /* it runs out on its own */ });
      this.busy = false;
    }
  }
}

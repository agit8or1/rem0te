import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { ContainmentService } from '../containment/containment.service';
import { RemoteAccessPolicyService } from '../remote-access/remote-access-policy.service';
import { rotationDue } from '../remote-access/rotate-after-use';
import { isWindowsPlatform, readOnlyAgentOs } from '../common/platform';
import { runsSignedAgent } from '../common/agent-identity';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { standardAgentMayRunCode } from '../update-trust/standard-agent';
import { EndpointsService } from './endpoints.service';

/** On unless exactly 'off'; every 5 minutes, at least 60 s outside tests. */
export function rotateAfterUseSweepConfig(env: Record<string, string | undefined>) {
  const enabled = env.ROTATE_AFTER_USE_SWEEP !== 'off';
  const seconds = Math.min(3600, Math.max(env.NODE_ENV === 'test' ? 1 : 60, Number(env.ROTATE_AFTER_USE_SWEEP_SECONDS) || 300));
  return { enabled, seconds };
}

/** At most this many computers are staged in one pass; the rest wait for the next. */
export const ROTATE_AFTER_USE_BATCH = 200;

/**
 * The rotate-after-use sweep (0.194, §182; docs/connecting.md "Rotate after
 * use"). Every five minutes it finds computers whose permanent RustDesk
 * password was handed out (passwordDisclosedAt) with no rotation staged and no
 * acknowledgement since, reads the remote access policy that governs each
 * (RemoteAccessPolicyService.rotationFor, read only), and, where the hold has
 * passed (rotate-after-use.ts rotationDue), asks
 * EndpointsService.stageRotationAfterUse to stage one. It writes nothing
 * itself.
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

  async sweep(now = Date.now()): Promise<{ staged: number; held: number } | null> {
    if (this.busy) return null;
    this.busy = true;
    try {
      // The shortest hold is an hour: nothing released more recently can be due.
      const nodes = await this.prisma.rustdeskNode.findMany({
        where: {
          passwordDisclosedAt: { not: null, lte: new Date(now - 3_600_000) },
          pendingPassword: null,
          agentSecretHash: { not: null },
          endpoint: { status: { not: 'ARCHIVED' }, tenantId: { not: null }, customerId: { not: null }, msaManaged: null },
        },
        select: {
          id: true, passwordDisclosedAt: true, rotationAckAt: true, rotationRequestedAt: true, pendingPasswordAt: true,
          endpoint: { select: { id: true, customerId: true, siteId: true, platform: true, updateChannel: true, signedSeenAt: true } },
        },
        orderBy: { passwordDisclosedAt: 'asc' },
        take: ROTATE_AFTER_USE_BATCH,
      });
      // 0.202 (§194): a standard Windows agent is read-only until migrated,
      // so it is handed no rotation and none is staged for it, unless the
      // heartbeat gate passes (a test database only).
      const standardMayChange = standardAgentMayRunCode(await this.updateTrust.gateForHeartbeat('legacy'));
      const candidates = nodes.filter((n) => n.endpoint && !readOnlyAgentOs(n.endpoint.platform)
        && (standardMayChange || !isWindowsPlatform(n.endpoint.platform) || runsSignedAgent({ updateChannel: n.endpoint.updateChannel, signedSeenAt: n.endpoint.signedSeenAt })));
      if (!candidates.length) return { staged: 0, held: 0 };
      const decisions = await this.remoteAccess.rotationFor(candidates.map((n) => n.endpoint!));
      const paused = new Map<string, boolean>();
      let staged = 0, held = 0;
      for (const n of candidates) {
        const ep = n.endpoint!;
        const d = decisions.get(ep.id);
        if (!d) continue;
        const facts = { disclosedAt: n.passwordDisclosedAt?.getTime() ?? null, ackAt: n.rotationAckAt?.getTime() ?? null, pendingAt: n.pendingPasswordAt?.getTime() ?? null };
        if (!rotationDue(facts, d.hours, now)) continue;
        const key = ep.customerId ?? '';
        if (!paused.has(key)) paused.set(key, !!(await this.containment.blocking('remote', ep.customerId)));
        if (paused.get(key)) { held++; continue; }
        try {
          if (await this.endpoints.stageRotationAfterUse(ep.id, { nodeId: n.id, disclosedAt: n.passwordDisclosedAt!, requestedBefore: n.rotationRequestedAt, holdHours: d.hours, source: d.source })) staged++;
        } catch (e) {
          this.logger.warn(`rotate after use: one computer not staged: ${(e as Error).message?.slice(0, 160)}`);
        }
      }
      if (staged || held) this.logger.log(`rotate after use: ${staged} rotation(s) staged, ${held} held by a remote pause`);
      return { staged, held };
    } catch (e) {
      this.logger.warn(`rotate after use sweep failed: ${(e as Error).message?.slice(0, 200)}`);
      return null;
    } finally {
      this.busy = false;
    }
  }
}

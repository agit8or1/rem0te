import { Injectable, Logger } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { runsSignedAgent } from '../common/agent-identity';
import type { ServedAgentBuild } from '../common/agent-version-view';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { parsePreflight, PREFLIGHT_KEYS } from './preflight';
import {
  decideReadiness, LAB_TESTED_MAX, LAB_TESTED_MIN, LAB_TESTED_RUSTDESK, MANAGED_NOTE, MIN_REPORTING_AGENT, PRODUCIBLE_STATES,
  READINESS_FLEET_MANAGED_NOTE, READINESS_FLEET_NOTE, READINESS_NOTE, READINESS_SWITCHED_ON_NOTE, READINESS_STATES, STATE_LABEL, type ManagedFacts, type ProducibleState, type Readiness,
} from './readiness';
import { msaGrantsEnabled } from './msa-grants-flag';
import { legacyRefused, rotationHeld, type ManagedState } from './managed';
import { accessFacts } from './access-facts';
import { RemoteAccessPolicyService } from '../remote-access/remote-access-policy.service';
import { connectModeFor } from '../remote-access/session-modes';
import { isWindowsPlatform } from '../common/platform';

/** The fleet view's ceiling: the same as the Full agent page's. */
export const FLEET_MAX = 5000;
const AGENT_VERSION_RE = /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/;

const READ_SELECT = {
  id: true, name: true, hostname: true, platform: true, agentVersion: true, updateChannel: true, signedSeenAt: true, agentSha256: true,
  isOnline: true, lastSeenAt: true, customer: { select: { id: true, name: true } },
  rustdeskPreflight: { select: { checkedAt: true, installed: true, expectedPath: true, version: true, build: true, service: true, cli: true, keysOk: true, keys: true } },
  msaManaged: { select: { state: true, requestedAt: true, verifiedAt: true, readbackOkAt: true, failReason: true, failedKeys: true } },
} satisfies Prisma.EndpointSelect;
type ReadRow = Prisma.EndpointGetPayload<{ select: typeof READ_SELECT }>;

/**
 * Managed Secure Access readiness (0.69): stores the signed agent's
 * read-only RustDesk preflight and answers, per computer and for the fleet,
 * what msa/readiness.ts decides from it. It writes one table,
 * RustdeskPreflight, and only from recordPreflight — which only the
 * heartbeat calls, only for an authenticated signed heartbeat that may act
 * (EnrollmentService, §80). Nothing here changes anything on a computer.
 */
@Injectable()
export class MsaService {
  private readonly logger = new Logger(MsaService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly updateTrust: UpdateTrustService,
    private readonly remoteAccess: RemoteAccessPolicyService,
  ) {}

  /**
   * Record a heartbeat's block. Returns the `checkedAt` to acknowledge (so the
   * agent stops sending it), or null when the block was not believed — which
   * never fails the heartbeat. The caller has already decided the heartbeat
   * is authenticated, signed and may act.
   */
  async recordPreflight(endpointId: string, raw: unknown, agentVersion: string | undefined, now = new Date()): Promise<string | null> {
    const p = parsePreflight(raw, now.getTime());
    if (!p) return null;
    const keys = Object.fromEntries(PREFLIGHT_KEYS.filter((k) => p.keys[k]).map((k) => [k, p.keys[k]]));
    const data = {
      checkedAt: p.checkedAtDate, receivedAt: now, schema: p.schema, installed: p.installed, expectedPath: p.expectedPath,
      version: p.version, build: p.build, service: p.service, cli: p.cli, keys, keysOk: p.keysOk, durationMs: p.durationMs,
      agentVersion: agentVersion && AGENT_VERSION_RE.test(agentVersion) ? agentVersion : null,
    };
    // Newest wins: an older report arriving late (a retry) never replaces a newer one.
    const updated = await this.prisma.rustdeskPreflight.updateMany({ where: { endpointId, checkedAt: { lt: p.checkedAtDate } }, data });
    if (updated.count === 0) {
      const exists = await this.prisma.rustdeskPreflight.findUnique({ where: { endpointId }, select: { checkedAt: true } });
      if (!exists) {
        try {
          await this.prisma.rustdeskPreflight.create({ data: { endpointId, ...data } });
        } catch (e) {
          // A concurrent heartbeat created it first; the next report updates it.
          this.logger.debug(`Preflight create raced for ${endpointId}: ${String(e)}`);
        }
      }
    }
    return p.checkedAt;
  }

  private decide(r: ReadRow, now: number, served: ServedAgentBuild | null, withManaged = true): Readiness {
    return decideReadiness({
      managed: withManaged && r.msaManaged ? { ...r.msaManaged, state: r.msaManaged.state as ManagedFacts['state'] } : null,
      platform: r.platform,
      signedAgent: runsSignedAgent({ updateChannel: r.updateChannel, signedSeenAt: r.signedSeenAt }, new Date(now)),
      // 0.70.1: the version the console shows. A signed agent on the published
      // build is that release whatever label it last recorded, so it is not
      // called "too old to check RustDesk" for a stale label.
      agentVersion: this.updateTrust.agentVersionOf(r, served).label,
      isOnline: r.isOnline,
      lastSeenAt: r.lastSeenAt,
      preflight: r.rustdeskPreflight,
    }, now);
  }

  /** One computer, already scope-checked by the caller (computers:view). */
  async forEndpoint(actor: ActorContext, endpointId: string, now = Date.now()) {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const r = await this.prisma.endpoint.findFirst({ where: { AND: [{ id: endpointId }, this.acl.endpointVisibilityWhere(actor)] }, select: READ_SELECT });
    if (!r) return null;
    const pf = r.rustdeskPreflight;
    const served = this.updateTrust.servedAgent();
    const readiness = this.decide(r, now, served);
    const switchOn = msaGrantsEnabled();
    // 0.162 (§153): the remote access policy, and which way a Connect here goes.
    const fallback = await this.remoteAccess.forEndpoint(r.id);
    // The same rule Legacy Connect is refused by (msa/managed.ts legacyRefused).
    const verified = legacyRefused(r.msaManaged ?? null);
    return {
      endpointId: r.id,
      connect: { fallback, ...connectModeFor({ msaOn: switchOn, verified, fallback: fallback.value }) },
      readiness,
      // 0.91 (P1-5): the directive's twelve items, display only (msa/access-facts.ts).
      facts: accessFacts({
        switchOn, readiness, managed: r.msaManaged ? { state: r.msaManaged.state, verifiedAt: r.msaManaged.verifiedAt } : null,
        agentVersion: this.updateTrust.agentVersionOf(r, served).label, windows: isWindowsPlatform(r.platform ?? ''),
        signedAgent: runsSignedAgent({ updateChannel: r.updateChannel, signedSeenAt: r.signedSeenAt }, new Date(now)),
        fallback: fallback.value,
      }),
      preflight: pf ? {
        checkedAt: pf.checkedAt.toISOString(), installed: pf.installed, expectedPath: pf.expectedPath, version: pf.version,
        build: pf.build, service: pf.service, cli: pf.cli, keysOk: pf.keysOk, keysTotal: PREFLIGHT_KEYS.length,
      } : null,
      // 0.91: with the switch on, an unmanaged computer is not "not available yet": it can be moved in.
      note: r.msaManaged ? MANAGED_NOTE : switchOn ? READINESS_SWITCHED_ON_NOTE : READINESS_NOTE,
      labTested: { versions: [...LAB_TESTED_RUSTDESK], min: LAB_TESTED_MIN, max: LAB_TESTED_MAX },
      minAgent: MIN_REPORTING_AGENT,
      // 0.72: whether the Managed Secure Access routes exist on this server
      // (MSA_GRANTS on). The console asks /msa/managed/:id only when this is
      // true, so with the switch off it makes no request to a gated route.
      managedControls: switchOn,
    };
  }

  /**
   * 0.72: what the preflight alone says about a computer (never a managed
   * state), and the agent version the console shows — the cutover gate.
   * The caller has already scope-checked the computer.
   */
  async preflightReadiness(endpointId: string, now = Date.now()): Promise<{ readiness: Readiness; agentVersion: string | null } | null> {
    const r = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: READ_SELECT });
    if (!r) return null;
    const served = this.updateTrust.servedAgent();
    return { readiness: this.decide(r, now, served, false), agentVersion: this.updateTrust.agentVersionOf(r, served).label };
  }

  /**
   * 0.72 (§82): whether the heartbeat tells this computer's signed agent to
   * run the grant poller. Only with MSA_GRANTS on and the computer in a
   * managed state; the caller has already decided the heartbeat is
   * authenticated, signed and may act. With the switch off, no row is read.
   */
  async pollWanted(endpointId: string): Promise<boolean> {
    if (!msaGrantsEnabled()) return false;
    return !!(await this.prisma.msaManagedComputer.findUnique({ where: { endpointId }, select: { endpointId: true } }));
  }

  /** 0.72 (§82): whether a staged legacy password rotation waits (msa/managed.ts rotationHeld). Read whatever the switch says: a row is a row. */
  async rotationHeld(endpointId: string): Promise<boolean> {
    const row = await this.prisma.msaManagedComputer.findUnique({ where: { endpointId }, select: { state: true } });
    if (!row) return false;
    const inFlight = row.state === 'pending'
      // In flight: handed out and still inside its start window, or applied
      // within the longest session a grant allows (a session the agent never
      // reported ending stops holding the rotation then).
      ? (await this.prisma.msaGrant.count({ where: { endpointId, OR: [
          { state: { in: ['issued', 'delivered'] }, notAfter: { gte: new Date() } },
          { state: 'applied', appliedAt: { gte: new Date(Date.now() - 9 * 3_600_000) } },
        ] } })) > 0
      : true;
    return rotationHeld({ state: row.state as ManagedState }, inFlight);
  }

  /**
   * The fleet: every computer this person can see (endpointVisibilityWhere,
   * optionally one business), with counts per state. Read-only.
   */
  async fleet(actor: ActorContext, businessId: string | null, state: ProducibleState | null, now = Date.now()) {
    const vis = this.acl.endpointVisibilityWhere(actor, businessId);
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [vis, { status: { not: 'ARCHIVED' } }] },
      select: READ_SELECT,
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
      take: FLEET_MAX + 1,
    });
    const truncated = rows.length > FLEET_MAX;
    const counts = Object.fromEntries(PRODUCIBLE_STATES.map((s) => [s, 0])) as Record<ProducibleState, number>;
    const served = this.updateTrust.servedAgent();
    const computers = rows.slice(0, FLEET_MAX).map((r) => {
      const d = this.decide(r, now, served);
      counts[d.state]++;
      return {
        id: r.id, name: r.name, hostname: r.hostname, platform: r.platform, agentVersion: r.agentVersion,
        versionView: this.updateTrust.agentVersionOf(r, served),
        business: r.customer ? { id: r.customer.id, name: r.customer.name } : null,
        state: d.state, label: d.label, reasons: d.reasons, rustdeskVersion: d.rustdeskVersion, checkedAt: d.checkedAt, labTested: d.labTested,
      };
    });
    // 0.72: with MSA_GRANTS off nothing can be moved into Managed, so the
    // console shows the four readiness states only — plus a managed state
    // that some computer is actually in (a row left from a test server),
    // never an empty "Managed" tile that suggests it is available.
    const on = msaGrantsEnabled();
    const shown = PRODUCIBLE_STATES.filter((s) => on || (READINESS_STATES as readonly string[]).includes(s) || counts[s] > 0);
    return {
      note: on ? READINESS_FLEET_MANAGED_NOTE : READINESS_FLEET_NOTE,
      generatedAt: new Date(now).toISOString(),
      states: shown.map((s) => ({ state: s, label: STATE_LABEL[s] })),
      managedControls: on,
      counts,
      total: computers.length,
      truncated,
      computers: state ? computers.filter((c) => c.state === state) : computers,
      labTested: { versions: [...LAB_TESTED_RUSTDESK], min: LAB_TESTED_MIN, max: LAB_TESTED_MAX },
      minAgent: MIN_REPORTING_AGENT,
    };
  }
}

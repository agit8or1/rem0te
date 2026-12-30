import { HttpException, Injectable, Logger, OnModuleInit } from '@nestjs/common';
import type { ActionJob } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { ActionsService } from '../actions/actions.service';
import { catalogEntry, peerProposable, peerProposableIds, BLOCKED_CATEGORIES, LINUX_REBOOT, LINUX_SERVICES_RESTART, type CatalogAction, type PeerGate } from '../actions/catalog';
import type { PlanRequest } from '../actions/actions.service';
import type { ActorContext } from '../rbac/access-control.service';
import { randomBytes } from 'crypto';
import { LinuxRebootService } from '../linux-updates/linux-reboot.service';
import { recoveryAlertFor } from '../monitoring/recovery-verify';
import { actionSchemas, proposalParamsOf, storedMatchesProposal, type ActionSchema } from './action-schemas';
import { ACTIONS_R8_FEATURE, ActionProposalRequest, ActionProposalRequestGated, CONTRACT, type ActionProposal, type DelegationClaims } from './contract';
import { canonicalJson, sha256Hex } from './crypto';
import { DelegationService } from './delegation.service';
import { E, IntegrationError } from './errors';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { ReplayGuardService } from './replay-guard.service';
import { peerCapabilities } from './timeline.client';
import { loadTrust } from './peers';
import { MonitoringService } from '../monitoring/monitoring.service';
import { heldMessage, proposalHold, type Hold } from './proposal-hold';
import { proposalEventsOffered } from './proposal-events';

/** 0.293 (§300): a held proposal's row (IntegrationHeldProposal, raw SQL). */
interface HeldRow {
  id: string; peerId: string; idempotencyKey: string; endpointId: string; customerId: string; externalOrgId: string; externalTechId: string;
  body: unknown; bodySha256: string; holdKind: string; holdId: string; holdUntil: Date; reason: string; state: 'held' | 'released' | 'refused';
  outcomeCode: string | null; outcomeStatus: number | null; outcomeMessage: string | null;
}
/** The claims a proposal is made under: the peer's organization and technician. */
type Actor = Pick<DelegationClaims, 'org' | 'sub'>;
/** Held proposals looked at per sweep pass. */
const HELD_PASS_LIMIT = 100;

/**
 * Action proposals from ClientSt0r (v0.26).
 *
 * A proposal is a request, made as the delegated technician, through exactly
 * the path the portal's own Request button uses (ActionsService.request):
 * the same catalog, the same live access check for that technician on that
 * computer, the same approval signer. It is labelled with where it came from
 * — `ai_suggestion` or `technician`, via `clientst0r` — and the approvers see
 * that label. It never authorizes anything: ClientSt0r gets the approval URL
 * to show, and status to poll.
 */
@Injectable()
export class ActionProposalsService implements OnModuleInit {
  private readonly logger = new Logger('ActionProposals');
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly delegation: DelegationService,
    private readonly replay: ReplayGuardService,
    private readonly actions: ActionsService,
    private readonly linuxReboot: LinuxRebootService,
    private readonly monitoring: MonitoringService,
  ) {}

  /** 0.293 (§300): held proposals are re-asked by a step of the monitoring sweep (MONITOR_SWEEP=off stops it; a peer can re-ask). */
  onModuleInit() { this.monitoring.addSweepStep('integration-proposal-holds', (now) => this.releaseHeld(now)); }

  /** What capabilities advertises: catalog actions, only when a signer is configured. */
  proposable(): string[] {
    // 0.32: the maintenance actions are not offered to ClientSt0r (CatalogAction.integration).
    // 0.280 (§287): nor an action the Request path refuses as not direct (peerProposable).
    return this.actions.catalog().configured ? peerProposableIds() : [];
  }

  /**
   * 0.293 (§300, P25): the proposed features active for this peer, P19's
   * double opt-in. This server's switch is read first: with it off the peer
   * is not asked, and the answer is empty (today's set). Any doubt (no
   * capabilities URL, an unreachable or unsigned document, the feature not
   * listed) is empty too.
   */
  private async peerGates(peer: Peer): Promise<PeerGate[]> {
    if (!proposedFeatureOn(ACTIONS_R8_FEATURE) || !peer.capabilitiesUrl) return [];
    const caps = await peerCapabilities.get(peer);
    return caps.ok && proposedFeatureActive(ACTIONS_R8_FEATURE, caps.doc) ? [ACTIONS_R8_FEATURE] : [];
  }

  /**
   * 0.293 (§300): what this peer's capabilities document offers. `actions`
   * is today's set unless actions_r8_v1 is active for it; `schemas` is
   * P25's action_schemas for exactly those actions, and null (left out of
   * the document) unless the feature is active.
   */
  async offer(peer: Peer): Promise<{ actions: string[]; schemas: ActionSchema[] | null }> {
    const gates = await this.peerGates(peer);
    const actions = this.actions.catalog().configured ? peerProposableIds(gates) : [];
    return { actions, schemas: gates.includes(ACTIONS_R8_FEATURE) ? actionSchemas(actions) : null };
  }

  async propose(peer: Peer, rawBody: unknown, token: string | undefined): Promise<{ replayed: boolean; proposal: ActionProposal }> {
    // 0.293 (§300): the proposed features active for this peer (P19); with the switch off, none, and the peer is not asked.
    const gates = await this.peerGates(peer);
    // Revision 3's request; with actions_r8_v1 active, P25's (list parameters, no alert_id) as well.
    let parsed: { success: true; data: ActionProposalRequestGated } | { success: false; error: { issues: { path: PropertyKey[] }[] } } = ActionProposalRequest.safeParse(rawBody);
    if (!parsed.success && gates.includes(ACTIONS_R8_FEATURE)) parsed = ActionProposalRequestGated.safeParse(rawBody);
    if (!parsed.success) {
      const where = parsed.error.issues.slice(0, 5).map((i) => i.path.join('.') || '(root)').join(', ');
      throw E.invalid(`Request does not match action-proposal-request schema at: ${where}`);
    }
    const body = parsed.data;
    const claims = this.delegation.verifyToken(peer, token, 'actions:propose', sha256Hex(canonicalJson(body)));
    if (claims.org !== body.organization_id || claims.sub !== body.technician_id) {
      await this.reject(peer, claims, 'ACTOR_MISMATCH', body);
      throw E.forbidden('organization_id / technician_id do not match the delegation token');
    }

    // Idempotency: the same key returns the same proposal; a different
    // request under it is a conflict, never a second plan.
    const existing = await this.prisma.actionJob.findUnique({ where: { integrationPeer_integrationKey: { integrationPeer: peer.id, integrationKey: body.idempotency_key } } });
    if (existing) {
      const named = catalogEntry(body.action.id, body.action.version);
      const same = existing.endpointId === body.rem0te_endpoint_id && existing.actionId === body.action.id && existing.actionVersion === body.action.version
        && (named ? storedMatchesProposal(named, existing.params, body.params, canonicalJson) : canonicalJson(existing.params) === canonicalJson(body.params))
        && existing.reason === body.reason && existing.origin === body.origin;
      if (!same) throw E.idempotencyConflict();
      return { replayed: true, proposal: toProposal(existing, body.idempotency_key) };
    }
    // 0.293 (§300): the same key, held earlier. Still held: the same answer, and nothing is planned. Refused when it was
    // re-asked: that answer. The window over: asked again now, through the ordinary path below.
    const bodySha = sha256Hex(canonicalJson(body));
    const held = await this.heldRow(peer.id, body.idempotency_key);
    if (held) {
      if (held.bodySha256 !== bodySha) throw E.idempotencyConflict();
      if (held.state === 'refused') throw new IntegrationError(held.outcomeStatus ?? 409, held.outcomeCode ?? 'REFUSED', held.outcomeMessage ?? 'Refused');
      const still = await this.holdOn(held.endpointId, held.customerId);
      if (still) throw new IntegrationError(409, 'PROPOSAL_HELD', heldMessage(still));
    }
    if (!(await this.replay.consume(this.delegation.jtiKey(peer, claims), this.delegation.jtiExpiry(claims)))) throw E.replay('Delegation token already used');
    return this.admitHeld(peer, claims, body, gates, held && held.state === 'held' ? held : null);
  }

  /**
   * 0.293 (§300): admit, and record what became of a held proposal re-asked
   * now: released with its plan, or refused with the ordinary path's answer
   * (a refusal the same request would get from anyone; the hold itself
   * never refuses). A server-side failure leaves it held, to ask again.
   */
  private async admitHeld(peer: Peer, claims: Actor, body: ActionProposalRequestGated, gates: PeerGate[], held: HeldRow | null): Promise<{ replayed: boolean; proposal: ActionProposal }> {
    try {
      const out = await this.admit(peer, claims, body, gates, held);
      if (held) {
        await this.prisma.$executeRaw`UPDATE "IntegrationHeldProposal" SET "state" = 'released', "jobId" = ${out.proposal.job_id}, "decidedAt" = now(), "lastError" = NULL WHERE "id" = ${held.id} AND "state" = 'held'`;
      }
      return out;
    } catch (e) {
      if (held && e instanceof IntegrationError && e.code !== 'PROPOSAL_HELD') {
        if (e.getStatus() < 500) {
          await this.prisma.$executeRaw`UPDATE "IntegrationHeldProposal" SET "state" = 'refused', "outcomeCode" = ${e.code}, "outcomeStatus" = ${e.getStatus()}, "outcomeMessage" = ${e.message.slice(0, 300)}, "decidedAt" = now() WHERE "id" = ${held.id} AND "state" = 'held'`;
        } else {
          await this.prisma.$executeRaw`UPDATE "IntegrationHeldProposal" SET "lastError" = ${`${e.code}: ${e.message}`.slice(0, 300)} WHERE "id" = ${held.id} AND "state" = 'held'`;
        }
      }
      throw e;
    }
  }

  /**
   * Everything after the request is authenticated: the catalog, the
   * technician, the computer, the parameters, (0.293) the maintenance hold,
   * then the plan through the path a person's request takes.
   */
  private async admit(peer: Peer, claims: Actor, body: ActionProposalRequestGated, gates: PeerGate[], held: HeldRow | null): Promise<{ replayed: boolean; proposal: ActionProposal }> {

    // Refused by name before anything else is looked up: the catalog is the
    // whole vocabulary, and the categories below are never in it.
    // 0.280 (§287): the same rule as proposable(), so what is advertised is what is accepted.
    // 0.293 (§300): with the gates active for this peer, the same rule as offer(); with the switch off, today's.
    const entry = catalogEntry(body.action.id, body.action.version);
    if (!peerProposable(entry, gates)) {
      await this.reject(peer, claims, 'ACTION_NOT_IN_CATALOG', body);
      throw new IntegrationError(400, 'ACTION_NOT_IN_CATALOG', `Only these catalog actions can be proposed: ${peerProposableIds(gates).join(', ')}. Never: ${BLOCKED_CATEGORIES.join(', ').replace(/_/g, ' ')}.`);
    }

    // requireActor reads only org and sub (checkActor); a re-asked held proposal has no token, only those two (0.293).
    const who = await this.delegation.requireActor(peer.id, claims as DelegationClaims).catch(async (e) => {
      await this.reject(peer, claims, 'NO_ACCESS', body);
      throw e;
    });
    await this.delegation.assertEndpoint(who.actor, body.rem0te_endpoint_id);
    // 0.293 (§300): a gated action routed to its own workflow is proposed with P25's parameters, checked here first.
    if (!entry.direct && !proposalParamsOf(entry).safeParse(body.params).success) {
      await this.reject(peer, claims, 'PARAMS_NOT_ALLOWED', body);
      throw new IntegrationError(400, 'PARAMS_NOT_ALLOWED', 'Those parameters are not allowed for this action.');
    }
    // 0.293 (§300, the owner's decision of 2026-12-24): a maintenance window or blackout on this computer holds the
    // proposal. No plan is made, so nothing is approved or dispatched; it is asked again when the window ends. Never a
    // rejection, never an approval skipped, and never a containment pause (§17).
    const hold = await this.holdOn(body.rem0te_endpoint_id, who.customerId);
    if (hold) {
      if (held) {
        await this.prisma.$executeRaw`UPDATE "IntegrationHeldProposal" SET "holdKind" = ${hold.kind}, "holdId" = ${hold.id}, "holdUntil" = ${hold.until}, "reason" = ${hold.reason} WHERE "id" = ${held.id} AND "state" = 'held'`;
      } else {
        const id = randomBytes(12).toString('hex');
        const n = await this.prisma.$executeRaw`INSERT INTO "IntegrationHeldProposal" ("id", "peerId", "idempotencyKey", "tenantId", "customerId", "endpointId", "externalOrgId", "externalTechId", "body", "bodySha256", "holdKind", "holdId", "holdUntil", "reason")
          VALUES (${id}, ${peer.id}, ${body.idempotency_key}, ${who.tenantId}, ${who.customerId}, ${body.rem0te_endpoint_id}, ${claims.org}, ${claims.sub}, ${JSON.stringify(body)}::jsonb, ${sha256Hex(canonicalJson(body))}, ${hold.kind}, ${hold.id}, ${hold.until}, ${hold.reason})
          ON CONFLICT ("peerId", "idempotencyKey") DO NOTHING`;
        if (n === 1) await this.reject(peer, claims, 'PROPOSAL_HELD', body, { hold: hold.kind, holdId: hold.id, until: hold.until.toISOString() });
      }
      throw new IntegrationError(409, 'PROPOSAL_HELD', heldMessage(hold));
    }
    // 0.280 (§287): the open alert on this computer linked to the ticket named, if any; local only (recovery verification).
    const alertId = await recoveryAlertFor(this.prisma, peer.id, body.rem0te_endpoint_id, [body.ticket_ref]);

    try {
      let jobId: string;
      if (entry.direct) {
        const view = await this.actions.request(
          who.actor, body.rem0te_endpoint_id,
          { actionId: body.action.id, version: body.action.version, params: body.params, reason: body.reason, startsInMinutes: body.starts_in_minutes, windowHours: body.window_hours },
          { kind: body.origin, ticketRef: body.ticket_ref, via: 'clientst0r' },
          { peer: peer.id, key: body.idempotency_key, alertId },
        );
        jobId = view.id;
      } else {
        // 0.293 (§300): a gated action that is not direct goes to its own workflow, which checks what a person's request is checked for.
        jobId = await this.ownWorkflow(who.actor, entry, body, { origin: { kind: body.origin, ticketRef: body.ticket_ref, via: 'clientst0r' }, integration: { peer: peer.id, key: body.idempotency_key, alertId } });
      }
      const row = await this.prisma.actionJob.findUniqueOrThrow({ where: { id: jobId } });
      return { replayed: false, proposal: toProposal(row, body.idempotency_key) };
    } catch (e) {
      // The portal's refusals carry stable codes and human messages; pass
      // them through as contract errors rather than a bare "refused".
      if (e instanceof HttpException && !(e instanceof IntegrationError)) {
        const r = e.getResponse() as { code?: string; message?: string };
        const code = typeof r === 'object' && r?.code && /^[A-Z_]{3,64}$/.test(r.code) ? r.code : 'REFUSED';
        await this.reject(peer, claims, code, body);
        throw new IntegrationError(e.getStatus() === 404 ? 400 : e.getStatus(), code, typeof r?.message === 'string' ? r.message.slice(0, 300) : 'Refused');
      }
      throw e;
    }
  }

  /**
   * 0.293 (§300): the two gated Linux actions, proposed through the same
   * workflow the device's Linux updates panel uses (LinuxRebootService), as
   * the delegated technician: units only from the latest signed scan, the
   * reboot under the customer's Linux reboot policy (a person's trigger, no
   * overrides: never over logged-in users, never past the limits), one in
   * flight per computer. The proposal's parameters are parsed against
   * P25's proposal schema first. Anything else is never routed here.
   */
  private async ownWorkflow(actor: ActorContext, a: CatalogAction, body: ActionProposalRequestGated, from: { origin: NonNullable<PlanRequest['origin']>; integration: NonNullable<PlanRequest['integration']> }): Promise<string> {
    const parsed = proposalParamsOf(a).safeParse(body.params);
    if (!parsed.success) throw new IntegrationError(400, 'PARAMS_NOT_ALLOWED', 'Those parameters are not allowed for this action.');
    const p = parsed.data as Record<string, unknown>;
    if (a.id === LINUX_SERVICES_RESTART.id && a.version === LINUX_SERVICES_RESTART.version) {
      return (await this.linuxReboot.requestRestart(actor, body.rem0te_endpoint_id, { units: p.units, reason: body.reason }, null, from)).job.id;
    }
    if (a.id === LINUX_REBOOT.id && a.version === LINUX_REBOOT.version) {
      return (await this.linuxReboot.requestReboot(actor, body.rem0te_endpoint_id, { basis: p.basis, reason: body.reason, overrideLimits: false, ignoreSessions: false }, null, new Date(), null, from)).job.id;
    }
    throw new IntegrationError(400, 'ACTION_NOT_IN_CATALOG', 'This action is not proposable.');
  }

  async get(peer: Peer, jobId: string, token: string | undefined): Promise<ActionProposal> {
    const claims = this.delegation.verifyToken(peer, token, 'actions:read');
    await this.delegation.consumeReadToken(peer, claims);
    const who = await this.delegation.requireActor(peer.id, claims);
    if (!/^[a-f0-9]{32}$/.test(jobId)) throw E.notFound();
    let row = await this.prisma.actionJob.findUnique({ where: { id: jobId } });
    // Another peer's, another business's and a nonexistent proposal look the same.
    if (!row || row.integrationPeer !== peer.id || row.customerId !== who.customerId || !row.integrationKey) throw E.notFound();
    await this.actions.get(who.actor, jobId).catch(() => undefined); // pulls the signer's state in
    row = (await this.prisma.actionJob.findUnique({ where: { id: jobId } }))!;
    return toProposal(row, row.integrationKey!);
  }

  /**
   * 0.295 (§302, PROPOSED P28): a proposal's signed status events after a
   * sequence. The same delegated read as get() (actions:read, the technician's
   * live access, the peer's own proposal in that business); a 404 while the
   * feature is not offered to this peer, as for a route that does not exist.
   */
  async events(peer: Peer, jobId: string, after: number, token: string | undefined) {
    if (!(await proposalEventsOffered(peer))) throw E.notFound();
    const claims = this.delegation.verifyToken(peer, token, 'actions:read');
    await this.delegation.consumeReadToken(peer, claims);
    const who = await this.delegation.requireActor(peer.id, claims);
    if (!/^[a-f0-9]{32}$/.test(jobId)) throw E.notFound();
    const row = await this.prisma.actionJob.findUnique({ where: { id: jobId }, include: { proposalStream: true } });
    if (!row || row.integrationPeer !== peer.id || row.customerId !== who.customerId || !row.integrationKey) throw E.notFound();
    const events = await this.prisma.integrationProposalEvent.findMany({ where: { jobId, peerId: peer.id, sequence: { gt: Math.max(0, after) } }, orderBy: { sequence: 'asc' }, take: 100 });
    return {
      job_id: jobId,
      last_event_sequence: row.proposalStream?.lastSequence ?? 0,
      events: events.map((r) => ({ proposal_event: r.body, signature: { alg: 'Ed25519', kid: r.keyId, sig: r.signature } })),
    };
  }

  /** 0.293 (§300): the maintenance window or blackout holding this computer now, if any. Reads only. */
  private async holdOn(endpointId: string, customerId: string, now = new Date()): Promise<Hold | null> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { siteId: true } });
    const [windows, blackouts] = await Promise.all([
      this.prisma.monitorSuppression.findMany({ where: { revokedAt: null, startsAt: { lte: now }, endsAt: { gt: now } }, select: { id: true, scopeKey: true, reason: true, startsAt: true, endsAt: true, revokedAt: true } }),
      this.prisma.patchBlackout.findMany({ where: { endedAt: null, startsAt: { lte: now }, endsAt: { gt: now }, OR: [{ customerId: null }, { customerId }] }, select: { id: true, customerId: true, name: true, startsAt: true, endsAt: true, endedAt: true } }),
    ]);
    return proposalHold({ customerId, siteId: ep?.siteId ?? null, endpointId }, windows, blackouts, now);
  }

  private async heldRow(peerId: string, key: string): Promise<HeldRow | null> {
    const rows = await this.prisma.$queryRaw<HeldRow[]>`SELECT "id", "peerId", "idempotencyKey", "endpointId", "customerId", "externalOrgId", "externalTechId", "body", "bodySha256", "holdKind", "holdId", "holdUntil", "reason", "state", "outcomeCode", "outcomeStatus", "outcomeMessage"
      FROM "IntegrationHeldProposal" WHERE "peerId" = ${peerId} AND "idempotencyKey" = ${key}`;
    return rows[0] ?? null;
  }

  /**
   * 0.293 (§300): one sweep pass. A held proposal whose window has ended is
   * asked again, as the delegated technician, through the ordinary path
   * (admit): the catalog and P25's gate as they are now, the technician's
   * access, the computer, the parameters, the approval signer. One still
   * held keeps waiting. Never throws; each on its own.
   */
  async releaseHeld(now = new Date()): Promise<{ looked: number; released: number }> {
    const rows = await this.prisma.$queryRaw<HeldRow[]>`SELECT "id", "peerId", "idempotencyKey", "endpointId", "customerId", "externalOrgId", "externalTechId", "body", "bodySha256", "holdKind", "holdId", "holdUntil", "reason", "state", "outcomeCode", "outcomeStatus", "outcomeMessage"
      FROM "IntegrationHeldProposal" WHERE "state" = 'held' ORDER BY "createdAt" ASC LIMIT ${HELD_PASS_LIMIT}`;
    let released = 0;
    for (const row of rows) {
      try {
        if (await this.holdOn(row.endpointId, row.customerId, now)) continue;
        const peer = loadTrust()?.peers.get(row.peerId);
        const body = ActionProposalRequestGated.safeParse(row.body);
        if (!peer || !body.success) {
          await this.prisma.$executeRaw`UPDATE "IntegrationHeldProposal" SET "lastError" = ${!peer ? 'the peer is no longer configured' : 'the stored request no longer parses'} WHERE "id" = ${row.id} AND "state" = 'held'`;
          continue;
        }
        const gates = await this.peerGates(peer);
        await this.admitHeld(peer, { org: row.externalOrgId, sub: row.externalTechId }, body.data, gates, row);
        released++;
      } catch (e) {
        this.logger.warn(`held proposal ${row.id}: ${e instanceof IntegrationError ? e.code : (e as Error).name}`);
      }
    }
    return { looked: rows.length, released };
  }

  private async reject(peer: Peer, claims: Actor, reason: string, body: ActionProposalRequestGated, extra: Record<string, unknown> = {}) {
    const org = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: peer.id, externalOrgId: claims.org } } }).catch(() => null);
    await this.audit.log({
      customerId: org?.customerId, action: 'ACTION_DISPATCH_BLOCKED', resource: 'integration_action_proposal', resourceId: body.idempotency_key.slice(0, 128),
      meta: { stage: 'proposal', peer: peer.id, technician: claims.sub, reason, action: `${body.action.id}@${body.action.version}`, endpointId: body.rem0te_endpoint_id, origin: body.origin, ...extra },
    }).catch(() => undefined);
  }
}

export function toProposal(j: ActionJob, key: string): ActionProposal {
  const result = (j.result ?? null) as { observed?: Record<string, string> } | null;
  return {
    contract: CONTRACT,
    idempotency_key: key,
    job_id: j.id,
    status: j.status.toLowerCase() as ActionProposal['status'],
    status_reason: j.statusReason,
    rem0te_endpoint_id: j.endpointId,
    action: { id: j.actionId, version: j.actionVersion },
    origin: j.origin === 'ai_suggestion' ? 'ai_suggestion' : 'technician',
    ticket_ref: j.ticketRef,
    risk: j.risk === 'high' ? 'high' : 'low',
    approvals_required: j.approvalsRequired,
    customer_signoff: j.customerSignoff,
    approval_url: j.approvalUrl,
    plan_digest: j.digest,
    window: { not_before: j.notBefore.toISOString(), not_after: j.notAfter.toISOString() },
    outcome: (j.outcome as ActionProposal['outcome']) ?? null,
    observed: result?.observed ?? null,
    created_at: j.createdAt.toISOString(),
    updated_at: j.updatedAt.toISOString(),
  };
}

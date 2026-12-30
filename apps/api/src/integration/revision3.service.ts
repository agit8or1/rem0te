import { HttpException, Injectable } from '@nestjs/common';
import { Prisma, type IntegrationRequest } from '@prisma/client';
import { randomUUID } from 'crypto';
import type { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { ActionsService } from '../actions/actions.service';
import { catalogEntry as actionEntry, peerProposable } from '../actions/catalog';
import { recoveryAlertFor } from '../monitoring/recovery-verify';
import { catalogEntry as diagnosticEntry } from '../diagnostics-catalog/catalog';
import { DiagnosticsCatalogService } from '../diagnostics-catalog/diagnostics-catalog.service';
import { NotesService } from '../notes/notes.service';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { PublicUrlService } from '../platform/public-url.service';
import { activePause, pauseMessage } from '../containment/pause';
import { runsSignedAgent } from '../common/agent-identity';
import { patchSummaryFor } from '../patching/summary-db';
import { redactedPatchSummary } from '../patching/summary';
import { deviceIdentityFor, deviceIdentityOffered } from './device-identity';
import { DeviceFeedsService } from '../device-feeds/device-feeds.service';
import { summaryFeatureActive } from './period-summary-peer-gate';
import { backupGroup, hardwareGroup, protectionGroup, warrantyGroup } from './period-summary-peer';
import {
  DiagnosticRequest, FixRequest, HandoffRequest, RemoteLaunchRequest,
  SUMMARY_ASSETS_FEATURE,
  type ComputerSummary, type ComputerSummaryProposed, type DeviceIdentity, type DelegationClaims, type DiagnosticEvent, type FixEvent,
} from './contract';
import { canonicalJson, sha256Hex } from './crypto';
import { DelegationService, type DelegatedActor } from './delegation.service';
import { E, IntegrationError } from './errors';
import type { Peer } from './peers';
import { ReplayGuardService } from './replay-guard.service';
import {
  computerSummary, idempotencyHeaderProblem, requestEvent, isPeerDiagnostic, launchExpiry, noteFor, toDiagnosticView, toFixView, toHandoff, toRemoteLaunch,
  type PlanFacts,
} from './revision3';
import { signEvent } from './signer';

type Kind = 'diagnostic' | 'fix' | 'launch' | 'handoff';
type Body = { request_id: string; idempotency_key: string; organization_id: string; technician_id: string; rem0te_endpoint_id: string; ticket: { id: string; ref: string; revision?: number } };
interface Intake<T> { body: T; claims: DelegationClaims; who: DelegatedActor; payloadSha256: string; existing: IntegrationRequest | null }

const SCOPE: Record<Kind, string> = { diagnostic: 'diagnostics:read', fix: 'actions:propose', launch: 'remote:launch', handoff: 'handoffs:create' };

/**
 * Contract ticket-rmm-v1 revision 3 (0.158, cs.revision3), rem0te's side:
 * diagnostic requests (P2), fix referrals (P4), remote launch links (P6),
 * handoffs (P7) and the computer summary (P10). The events (P3, P5) are
 * appended here and by the progress sweep, and delivered by the worker.
 *
 * Every request is the delegated technician's own, through the path the
 * console uses for the same thing, with that person's live access:
 *   - a diagnostic is DiagnosticsCatalogService.request as that technician;
 *   - a fix that names a catalog action is ActionsService.request as that
 *     technician (the approval signer's quorum, containment and the catalog
 *     decide; nothing runs here); anything else is a note;
 *   - a launch link opens rem0te's own device page for that technician, whose
 *     session, the launch policy and step-up decide;
 *   - a handoff is NotesService.create as that technician.
 *
 * Intake order, for every POST: schema → Idempotency-Key header (P9) →
 * delegation bound to the body hash → actor binding → idempotency → spent
 * jti → live access → `integration` pause → the computer → the work. Audit
 * rows carry ids and closed values, never ticket, note or result text.
 */
@Injectable()
export class IntegrationRevision3Service {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly delegation: DelegationService,
    private readonly replay: ReplayGuardService,
    private readonly actions: ActionsService,
    private readonly diagnostics: DiagnosticsCatalogService,
    private readonly notes: NotesService,
    private readonly monitoring: MonitoringAdminService,
    private readonly urls: PublicUrlService,
    private readonly feeds: DeviceFeedsService,
  ) {}

  // ── Intake, shared ────────────────────────────────────────────────────────

  private async intake<S extends z.ZodTypeAny>(peer: Peer, kind: Kind, schema: S, raw: unknown, token: string | undefined, idemHeader: string | string[] | undefined): Promise<Intake<z.infer<S> & Body>> {
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      const where = parsed.error.issues.slice(0, 5).map((i: z.ZodIssue) => i.path.join('.') || '(root)').join(', ');
      throw E.invalid(`Request does not match the ${kind} request schema at: ${where}`);
    }
    const body = parsed.data as z.infer<S> & Body;
    const headerProblem = idempotencyHeaderProblem(idemHeader, body.idempotency_key);
    if (headerProblem) throw new IntegrationError(400, 'IDEMPOTENCY_KEY_MISMATCH', headerProblem);
    const payloadSha256 = sha256Hex(canonicalJson(body));
    const claims = this.delegation.verifyToken(peer, token, SCOPE[kind], payloadSha256);
    if (claims.org !== body.organization_id || claims.sub !== body.technician_id) {
      await this.refused(peer, claims, kind, 'ACTOR_MISMATCH', body);
      throw E.forbidden('organization_id / technician_id do not match the delegation token');
    }
    const existing = await this.prisma.integrationRequest.findUnique({ where: { peerId_kind_idempotencyKey: { peerId: peer.id, kind, idempotencyKey: body.idempotency_key } } });
    if (existing) {
      if (existing.payloadSha256 !== payloadSha256) throw E.idempotencyConflict();
      // Identical payload ⇒ identical org and technician; only someone with access NOW sees it again.
      const who = await this.delegation.requireActor(peer.id, claims);
      return { body, claims, who, payloadSha256, existing };
    }
    const otherKey = await this.prisma.integrationRequest.findUnique({ where: { peerId_requestId: { peerId: peer.id, requestId: body.request_id } }, select: { id: true } });
    if (otherKey) throw new IntegrationError(409, 'REQUEST_ID_CONFLICT', 'request_id was already used with another idempotency key');
    if (await this.replay.lookup(this.delegation.jtiKey(peer, claims))) throw E.replay('Delegation token already used');
    const who = await this.delegation.requireActor(peer.id, claims).catch(async (e) => { await this.refused(peer, claims, kind, 'NO_ACCESS', body); throw e; });
    // v0.28 rule for everything a peer asks: refused under a global pause or
    // a suspension of this business, before anything is recorded or asked.
    const paused = await activePause(this.prisma, 'integration', who.customerId);
    if (paused) {
      await this.refused(peer, claims, kind, 'CONTAINED', body);
      throw new IntegrationError(423, 'CONTAINED', pauseMessage(paused, 'integration'));
    }
    await this.delegation.assertEndpoint(who.actor, body.rem0te_endpoint_id).catch(async (e) => { await this.refused(peer, claims, kind, 'ENDPOINT_NOT_AVAILABLE', body); throw e; });
    if (!(await this.replay.consume(this.delegation.jtiKey(peer, claims), this.delegation.jtiExpiry(claims)))) throw E.replay('Delegation token already used');
    return { body, claims, who, payloadSha256, existing: null };
  }

  /** The row every kind starts from. */
  private base(peer: Peer, kind: Kind, i: Intake<Body>) {
    return {
      peerId: peer.id, kind, requestId: i.body.request_id, idempotencyKey: i.body.idempotency_key, payloadSha256: i.payloadSha256,
      tenantId: i.who.tenantId, customerId: i.who.customerId, actorUserId: i.who.actor.userId,
      externalOrgId: i.body.organization_id, externalTechnicianId: i.body.technician_id, endpointId: i.body.rem0te_endpoint_id,
      ticketId: i.body.ticket.id, ticketRef: i.body.ticket.ref, ticketRevision: i.body.ticket.revision ?? null,
    };
  }

  /** Two concurrent submits with the same key or request id: the loser reads the winner. */
  private async createRow(peer: Peer, kind: Kind, data: Prisma.IntegrationRequestUncheckedCreateInput, payloadSha256: string, after?: (tx: Prisma.TransactionClient, row: IntegrationRequest) => Promise<void>): Promise<{ row: IntegrationRequest; created: boolean }> {
    try {
      const row = await this.prisma.$transaction(async (tx) => {
        const r = await tx.integrationRequest.create({ data });
        if (after) await after(tx, r);
        return tx.integrationRequest.findUniqueOrThrow({ where: { id: r.id } });
      });
      return { row, created: true };
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        const winner = await this.prisma.integrationRequest.findUnique({ where: { peerId_kind_idempotencyKey: { peerId: peer.id, kind, idempotencyKey: data.idempotencyKey } } });
        if (winner && winner.payloadSha256 === payloadSha256) return { row: winner, created: false };
        if (winner) throw E.idempotencyConflict();
        throw new IntegrationError(409, 'REQUEST_ID_CONFLICT', 'request_id was already used with another idempotency key');
      }
      throw e;
    }
  }

  // ── Events (P3, P5) ───────────────────────────────────────────────────────

  /**
   * Append the next signed event for a request, inside the caller's
   * transaction. The sequence is an atomic increment on the request row, so
   * two writers never hand out the same number; the event carries the view
   * as of that write. Signed `rem0te-event-v1`, as job events are.
   */
  static async appendEvent(tx: Prisma.TransactionClient, rowId: string, type: DiagnosticEvent['type'] | FixEvent['type'], plan: PlanFacts | null) {
    const row = await tx.integrationRequest.update({ where: { id: rowId }, data: { lastEventSequence: { increment: 1 } } });
    const event = requestEvent(row, type, plan, { eventId: randomUUID(), occurredAt: new Date() });
    const signature = signEvent(event);
    await tx.integrationRequestEvent.create({
      data: {
        id: event.event_id, requestRowId: row.id, peerId: row.peerId, customerId: row.customerId, sequence: event.sequence, type,
        body: event as unknown as Prisma.InputJsonValue, signature: signature.sig, keyId: signature.kid,
      },
    });
    return event;
  }

  // ── P2: diagnostic requests ───────────────────────────────────────────────

  async requestDiagnostic(peer: Peer, raw: unknown, token: string | undefined, idem: string | string[] | undefined) {
    const i = await this.intake(peer, 'diagnostic', DiagnosticRequest, raw, token, idem);
    if (i.existing) return { replayed: true, view: toDiagnosticView(i.existing) };
    const { body, who } = i;
    // Only the catalog a peer was offered (P1): read-only, no parameters.
    if (!isPeerDiagnostic(body.diagnostic)) {
      await this.refused(peer, i.claims, 'diagnostic', 'UNKNOWN_DIAGNOSTIC', body);
      throw new IntegrationError(400, 'UNKNOWN_DIAGNOSTIC', 'Not a diagnostic offered in /capabilities.diagnostics');
    }
    let runId: string | null = null; let refusal: { code: string; message: string } | null = null;
    try {
      const r = await this.diagnostics.request(who.actor, body.rem0te_endpoint_id, body.diagnostic);
      runId = r.run.id;
    } catch (e) {
      refusal = refusalOf(e);
      if (!refusal) throw e;
    }
    const data: Prisma.IntegrationRequestUncheckedCreateInput = {
      ...this.base(peer, 'diagnostic', i), state: refusal ? 'rejected' : 'accepted', diagnosticKey: body.diagnostic, diagnosticRunId: runId, maxResultBytes: body.max_result_bytes,
      ...(refusal ? { errorCode: refusal.code, errorMessage: refusal.message, completedAt: new Date() } : {}),
    };
    const { row, created } = await this.createRow(peer, 'diagnostic', data, i.payloadSha256, (tx, r) => IntegrationRevision3Service.appendEvent(tx, r.id, refusal ? 'diagnostic.rejected' : 'diagnostic.accepted', null).then(() => undefined));
    if (created) {
      await this.audit.log({
        action: refusal ? 'INTEGRATION_REQUEST_REFUSED' : 'INTEGRATION_DIAGNOSTIC_REQUESTED', tenantId: who.tenantId, customerId: who.customerId, actorId: who.actor.userId,
        resource: 'integration_request', resourceId: row.id,
        meta: { peer: peer.id, kind: 'diagnostic', requestId: body.request_id, ticketId: body.ticket.id, endpointId: body.rem0te_endpoint_id, key: body.diagnostic, runId, ...(refusal ? { reason: refusal.code } : {}) },
      });
    }
    return { replayed: !created, view: toDiagnosticView(row) };
  }

  async getDiagnostic(peer: Peer, requestId: string, token: string | undefined) {
    const { row, who } = await this.scopedRead(peer, 'diagnostic', requestId, token, 'diagnostics:read');
    const view = toDiagnosticView(row);
    // A result is readable only with the capability that ran it, now.
    const cap = diagnosticEntry(row.diagnosticKey ?? '')?.capability as Capability | undefined;
    // 0.186 (§176, R01): the capability on THIS computer, from the grant that reaches it.
    if (view.result && (!cap || !row.endpointId || !this.acl.canOnEndpoint(who.actor, row.endpointId, [cap]))) return { ...view, result: null, result_bytes: null };
    return view;
  }

  // ── P4: fix referrals ─────────────────────────────────────────────────────

  async requestFix(peer: Peer, raw: unknown, token: string | undefined, idem: string | string[] | undefined) {
    const i = await this.intake(peer, 'fix', FixRequest, raw, token, idem);
    if (i.existing) return { replayed: true, view: toFixView(i.existing, await this.planOf(i.existing)) };
    const { body, who } = i;
    const entry = body.fix.action ? actionEntry(body.fix.action.id, body.fix.action.version) : null;
    const base = { ...this.base(peer, 'fix', i), statedRisk: body.fix.risk, actionId: body.fix.action?.id ?? null, actionVersion: body.fix.action?.version ?? null };

    // No catalog action fits (or the peer named none, or one ClientSt0r may
    // not propose, or there is no approval signer to approve one): a note for
    // a technician. Free text never becomes a command.
    // 0.280 (§287): peerProposable, the rule capabilities advertises: a non-direct action is a referral, never a plan the Request path refuses.
    if (!peerProposable(entry) || !this.actions.catalog().configured) {
      const note = await this.notes.create(who.actor, { endpointId: body.rem0te_endpoint_id, content: noteFor('referral', body.ticket.ref, [body.fix.summary, `Reason given: ${body.reason}`]), visibility: 'INTERNAL' } as never);
      const { row, created } = await this.createRow(peer, 'fix', { ...base, state: 'received', fixKind: 'referral', noteId: note.id }, i.payloadSha256,
        (tx, r) => IntegrationRevision3Service.appendEvent(tx, r.id, 'fix.received', null).then(() => undefined));
      if (!created) await this.prisma.note.delete({ where: { id: note.id } }).catch(() => undefined);
      else await this.auditFix(peer, who, row, body, 'referral', null);
      return { replayed: !created, view: toFixView(row, null) };
    }

    // A catalog action: the portal's own Request path, as this technician,
    // labelled `via: clientst0r`. It becomes a plan awaiting approval on the
    // approval signer; containment, direct mode and the catalog all decide
    // there. Nothing runs because a peer asked.
    let plan: PlanFacts | null = null; let refusal: { code: string; message: string } | null = null;
    try {
      const view = await this.actions.request(
        who.actor, body.rem0te_endpoint_id,
        { actionId: entry.id, version: entry.version, params: body.fix.params, reason: body.reason, startsInMinutes: 0, windowHours: 4 },
        { kind: body.origin, ticketRef: body.ticket.ref, via: 'clientst0r' },
        { peer: peer.id, key: `fix:${body.idempotency_key}`.slice(0, 160), alertId: await recoveryAlertFor(this.prisma, peer.id, body.rem0te_endpoint_id, [body.ticket.id, body.ticket.ref]) },
      );
      plan = await this.prisma.actionJob.findUnique({ where: { id: view.id }, select: { id: true, risk: true, approvalUrl: true, digest: true, approvalsRequired: true } });
    } catch (e) {
      refusal = refusalOf(e);
      if (!refusal) throw e;
    }
    const data: Prisma.IntegrationRequestUncheckedCreateInput = refusal
      ? { ...base, state: 'rejected', fixKind: 'proposal', errorCode: refusal.code, errorMessage: refusal.message, completedAt: new Date() }
      : { ...base, state: 'received', fixKind: 'proposal', actionJobId: plan!.id };
    const { row, created } = await this.createRow(peer, 'fix', data, i.payloadSha256, async (tx, r) => {
      await IntegrationRevision3Service.appendEvent(tx, r.id, 'fix.received', plan);
      if (refusal) await IntegrationRevision3Service.appendEvent(tx, r.id, 'fix.rejected', plan);
    });
    if (created) await this.auditFix(peer, who, row, body, 'proposal', refusal?.code ?? null);
    return { replayed: !created, view: toFixView(row, plan) };
  }

  async getFix(peer: Peer, requestId: string, token: string | undefined) {
    const { row } = await this.scopedRead(peer, 'fix', requestId, token, 'actions:read');
    return toFixView(row, await this.planOf(row));
  }

  private planOf(row: IntegrationRequest): Promise<PlanFacts | null> {
    return row.actionJobId ? this.prisma.actionJob.findUnique({ where: { id: row.actionJobId }, select: { id: true, risk: true, approvalUrl: true, digest: true, approvalsRequired: true } }) : Promise.resolve(null);
  }

  private async auditFix(peer: Peer, who: DelegatedActor, row: IntegrationRequest, body: FixRequest, kind: 'proposal' | 'referral', refused: string | null) {
    await this.audit.log({
      action: refused ? 'INTEGRATION_REQUEST_REFUSED' : 'INTEGRATION_FIX_RECEIVED', tenantId: who.tenantId, customerId: who.customerId, actorId: who.actor.userId,
      resource: 'integration_request', resourceId: row.id,
      meta: {
        peer: peer.id, kind: 'fix', fixKind: kind, requestId: body.request_id, ticketId: body.ticket.id, endpointId: body.rem0te_endpoint_id,
        action: body.fix.action ? `${body.fix.action.id}@${body.fix.action.version}` : null, statedRisk: body.fix.risk, origin: body.origin,
        jobId: row.actionJobId, noteId: row.noteId, ...(refused ? { reason: refused } : {}),
      },
    });
  }

  // ── P6: remote launch links ───────────────────────────────────────────────

  async requestLaunch(peer: Peer, raw: unknown, token: string | undefined, idem: string | string[] | undefined) {
    const i = await this.intake(peer, 'launch', RemoteLaunchRequest, raw, token, idem);
    const web = this.urls.webConfigured();
    if (i.existing) {
      if (!web) throw new IntegrationError(409, 'PUBLIC_URL_NOT_SET', 'This rem0te has no public address configured, so it cannot issue a launch link.');
      return { replayed: true, view: toRemoteLaunch(i.existing, i.existing.id, web) };
    }
    const { body, who } = i;
    // View-only is not enforced on the Legacy Connect path a link opens (P1,
    // INTEGRATION_COORDINATION.md §7), so it is refused, never pretended.
    if (body.mode !== 'control') {
      await this.refused(peer, i.claims, 'launch', 'VIEW_ONLY_NOT_ENFORCEABLE', body);
      throw new IntegrationError(400, 'VIEW_ONLY_NOT_ENFORCEABLE', 'View-only is not enforced on this computer, so a view-only link is not issued.');
    }
    const remote = await activePause(this.prisma, 'remote', who.customerId);
    if (remote) {
      await this.refused(peer, i.claims, 'launch', 'CONTAINED', body);
      throw new IntegrationError(423, 'CONTAINED', pauseMessage(remote, 'remote'));
    }
    if (!web) {
      await this.refused(peer, i.claims, 'launch', 'PUBLIC_URL_NOT_SET', body);
      throw new IntegrationError(409, 'PUBLIC_URL_NOT_SET', 'This rem0te has no public address configured, so it cannot issue a launch link.');
    }
    const { row, created } = await this.createRow(peer, 'launch', { ...this.base(peer, 'launch', i), state: 'issued', launchMode: 'control', expiresAt: launchExpiry(Date.now()) }, i.payloadSha256);
    if (created) {
      await this.audit.log({
        action: 'INTEGRATION_LAUNCH_ISSUED', tenantId: who.tenantId, customerId: who.customerId, actorId: who.actor.userId,
        resource: 'integration_request', resourceId: row.id,
        meta: { peer: peer.id, kind: 'launch', requestId: body.request_id, ticketId: body.ticket.id, endpointId: body.rem0te_endpoint_id, mode: 'control', expiresAt: row.expiresAt?.toISOString() ?? null },
      });
    }
    return { replayed: !created, view: toRemoteLaunch(row, row.id, web) };
  }

  // ── P7: handoffs ──────────────────────────────────────────────────────────

  async recordHandoff(peer: Peer, raw: unknown, token: string | undefined, idem: string | string[] | undefined) {
    const i = await this.intake(peer, 'handoff', HandoffRequest, raw, token, idem);
    if (i.existing) return { replayed: true, view: toHandoff(i.existing) };
    const { body, who } = i;
    // A staff note on the computer, in its History, with the ticket ref —
    // and nothing else (ClientSt0r's answer to P7, 2026-11-11).
    const note = await this.notes.create(who.actor, { endpointId: body.rem0te_endpoint_id, content: noteFor('handoff', body.ticket.ref, [body.context.summary, body.context.details]), visibility: 'INTERNAL' } as never);
    const { row, created } = await this.createRow(peer, 'handoff', { ...this.base(peer, 'handoff', i), state: 'recorded', noteId: note.id }, i.payloadSha256);
    if (!created) { await this.prisma.note.delete({ where: { id: note.id } }).catch(() => undefined); return { replayed: true, view: toHandoff(row) }; }
    await this.audit.log({
      action: 'INTEGRATION_HANDOFF_RECORDED', tenantId: who.tenantId, customerId: who.customerId, actorId: who.actor.userId,
      resource: 'integration_request', resourceId: row.id,
      meta: { peer: peer.id, kind: 'handoff', requestId: body.request_id, ticketId: body.ticket.id, endpointId: body.rem0te_endpoint_id, noteId: note.id },
    });
    return { replayed: false, view: toHandoff(row) };
  }

  // ── P10: a computer's health summary ──────────────────────────────────────

  async summary(peer: Peer, endpointId: string, organizationId: string | undefined, token: string | undefined): Promise<ComputerSummary & { identity?: DeviceIdentity } & Partial<Pick<ComputerSummaryProposed, 'hardware' | 'warranty' | 'backup' | 'protection'>>> {
    const claims = this.delegation.verifyToken(peer, token, 'computers:read');
    await this.delegation.consumeReadToken(peer, claims);
    const who = await this.delegation.requireActor(peer.id, claims);
    if (!organizationId || organizationId !== claims.org) throw E.forbidden('organization_id does not match the delegation token');
    if (!/^[a-z0-9]{1,64}$/.test(endpointId)) throw notFound();
    await this.delegation.assertEndpoint(who.actor, endpointId).catch(() => { throw notFound(); });
    const [ep, node, inv] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true, isOnline: true, lastSeenAt: true, agentVersion: true, updateChannel: true, signedSeenAt: true } }),
      this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { agentSecretHash: true } }),
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { lastBootAt: true, collectedAt: true } }),
    ]);
    if (!ep) throw notFound();
    let alerts: { critical: number; warning: number; info: number } | null = null;
    // 0.186 (§176, R01): monitoring:alerts on THIS computer, from the grant that reaches it.
    if (this.acl.canOnEndpoint(who.actor, endpointId, [CAP.ALERTS_VIEW])) {
      const rows = await this.prisma.monitorAlert.groupBy({
        by: ['severity'], _count: { _all: true },
        where: { AND: [this.monitoring.alertWhere(who.actor), { endpointId }, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] },
      });
      const n = (s: string) => rows.find((r) => r.severity === s)?._count._all ?? 0;
      alerts = { critical: n('CRITICAL'), warning: n('WARNING'), info: n('INFO') };
    }
    const windows = /windows/i.test(ep.platform ?? '');
    const out: ComputerSummary & { identity?: DeviceIdentity } & Partial<Pick<ComputerSummaryProposed, 'hardware' | 'warranty' | 'backup' | 'protection'>> = computerSummary({
      organizationId, endpointId, platform: ep.platform, isOnline: ep.isOnline, lastSeenAt: ep.lastSeenAt, agentVersion: ep.agentVersion,
      signed: runsSignedAgent({ updateChannel: ep.updateChannel, signedSeenAt: ep.signedSeenAt }), agentBound: !!node?.agentSecretHash,
      inventory: inv, alerts,
      patchSummary: windows ? redactedPatchSummary(await patchSummaryFor(this.prisma, endpointId)) : null,
      now: new Date(),
    });
    // 0.282 (P29, PROPOSED, §289): the device-read identifiers, only behind P19's double opt-in; never otherwise.
    if (await deviceIdentityOffered(peer)) {
      const [e, i] = await Promise.all([
        this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { serialNumber: true } }),
        this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { serialNumber: true, manufacturer: true, model: true, entraDeviceId: true, entraJoinType: true, mdmEnrollmentState: true, mdmEnrollmentId: true, identityReadAt: true } }),
      ]);
      out.identity = deviceIdentityFor({
        serial: i?.serialNumber ?? e?.serialNumber ?? null, manufacturer: i?.manufacturer ?? null, model: i?.model ?? null,
        entraDeviceId: i?.entraDeviceId ?? null, entraJoinType: i?.entraJoinType ?? null, mdmEnrollmentState: i?.mdmEnrollmentState ?? null,
        mdmEnrollmentId: i?.mdmEnrollmentId ?? null, identityReadAt: i?.identityReadAt ?? null,
      });
    }
    // 0.296 (P33, PROPOSED, §303): hardware, warranty, backup and protection, only behind P19's double opt-in.
    if (await summaryFeatureActive(SUMMARY_ASSETS_FEATURE, peer)) Object.assign(out, await this.summaryAssets(who.actor, who.customerId, endpointId));
    return out;
  }

  /**
   * P33's four groups, each only with the technician's own access to THIS
   * computer: none without computers:view on it, or under an `integration`
   * pause; `protection` only with security:view on it; `backup` null without
   * backups:view (DeviceFeedsService's own rule, §293). Built from what rem0te
   * already reads (the inventory row, the warranty columns, §293's protection
   * read model), never a restore claim from a backup job.
   */
  private async summaryAssets(actor: DelegatedActor['actor'], customerId: string, endpointId: string) {
    if (!this.acl.canOnEndpoint(actor, endpointId, [CAP.COMPUTERS_VIEW])) return {};
    if (await activePause(this.prisma, 'integration', customerId)) return {};
    const [inv, ep, feed] = await Promise.all([
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { manufacturer: true, model: true, cpuModel: true, memoryTotalMb: true, disks: true, chassisType: true, biosDate: true, collectedAt: true } }),
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { warrantyStartsAt: true, warrantyEndsAt: true, warrantySource: true, warrantyCheckedAt: true } }),
      this.feeds.protection(actor, endpointId),
    ]);
    if (!ep) return {};
    return {
      hardware: hardwareGroup(inv),
      warranty: warrantyGroup(ep),
      backup: feed.backup ? backupGroup(feed.backup) : null,
      ...(this.acl.canOnEndpoint(actor, endpointId, [CAP.SECURITY_VIEW]) ? { protection: protectionGroup(feed.protection) } : {}),
    };
  }

  // ── Reads, shared ─────────────────────────────────────────────────────────

  private async scopedRead(peer: Peer, kind: Kind, requestId: string, token: string | undefined, scope: string) {
    const claims = this.delegation.verifyToken(peer, token, scope);
    await this.delegation.consumeReadToken(peer, claims);
    const who = await this.delegation.requireActor(peer.id, claims);
    if (!/^[0-9a-f-]{36}$/.test(requestId)) throw notFound();
    const row = await this.prisma.integrationRequest.findUnique({ where: { peerId_requestId: { peerId: peer.id, requestId } } });
    // Another peer's, another organization's, another kind's and a missing request look the same.
    if (!row || row.kind !== kind || row.externalOrgId !== claims.org || row.customerId !== who.customerId) throw notFound();
    await this.delegation.assertEndpoint(who.actor, row.endpointId).catch(() => { throw notFound(); });
    return { row, who };
  }

  async events(peer: Peer, kind: 'diagnostic' | 'fix', requestId: string, after: number, token: string | undefined) {
    const { row } = await this.scopedRead(peer, kind, requestId, token, kind === 'diagnostic' ? 'diagnostics:read' : 'actions:read');
    const rows = await this.prisma.integrationRequestEvent.findMany({ where: { requestRowId: row.id, sequence: { gt: Math.max(0, after) } }, orderBy: { sequence: 'asc' }, take: 100 });
    return {
      request_id: row.requestId,
      last_event_sequence: row.lastEventSequence,
      events: rows.map((r) => ({ event: r.body, signature: { alg: 'Ed25519', kid: r.keyId, sig: r.signature } })),
    };
  }

  private async refused(peer: Peer, claims: DelegationClaims, kind: Kind, reason: string, body: Partial<Body>) {
    const org = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: peer.id, externalOrgId: claims.org } } }).catch(() => null);
    await this.audit.log({
      action: 'INTEGRATION_REQUEST_REFUSED', tenantId: org?.tenantId, customerId: org?.customerId, resource: 'integration_request',
      meta: { peer: peer.id, kind, reason, org: claims.org, technician: claims.sub, requestId: typeof body.request_id === 'string' ? body.request_id : null, endpointId: typeof body.rem0te_endpoint_id === 'string' ? body.rem0te_endpoint_id : null },
    }).catch(() => undefined);
  }
}

function notFound() { return new IntegrationError(404, 'NOT_FOUND', 'No such request'); }

/** A portal refusal (stable code, human message) as a recorded rejection; anything else is not a refusal. */
function refusalOf(e: unknown): { code: string; message: string } | null {
  if (!(e instanceof HttpException) || e instanceof IntegrationError) return null;
  // A 5xx is a fault, except the signer's own coded 503s (not configured, not answering), which are a plain refusal.
  if (e.getStatus() >= 500 && !(e.getStatus() === 503 && typeof e.getResponse() === 'object' && /^APPROVAL_SIGNER_/.test(String((e.getResponse() as { code?: unknown }).code)))) return null;
  const r = e.getResponse() as { code?: string; message?: unknown } | string;
  const code = typeof r === 'object' && r?.code && /^[A-Z_]{3,64}$/.test(r.code) ? r.code : e.getStatus() === 404 ? 'NOT_FOUND' : e.getStatus() === 403 ? 'FORBIDDEN' : 'REFUSED';
  const message = typeof r === 'object' && typeof r?.message === 'string' ? r.message.slice(0, 300) : 'Refused';
  return { code, message };
}

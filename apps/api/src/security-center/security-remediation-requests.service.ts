import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type SecurityRemediationRequest } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { controlById, effectiveStatus } from './controls';
import { REQUEST_STATES, checkExternalRef, checkNote, closedAt, dismissable, resolvesOn, type ClosedState, type RequestState } from './remediation-request';

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
export const REQUEST_LIST_MAX = 100;
const LIST_STATES = [...REQUEST_STATES, 'all'] as const;
const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());

/** The finding a request is for, as the public API's scope read it. */
export interface RequestedFinding {
  id: string; endpointId: string; tenantId: string; customerId: string; controlId: string; status: string; checkedAt: Date;
}

/**
 * Remediation requests (0.149, sec.api-remediation-request, §141). The only
 * writer of SecurityRemediationRequest.
 *
 *   create   from the public API only (SecurityRequestsService, after the
 *            Center's scope, the pool and the `integration` pause): the
 *            text, a current failing finding, one open request per computer
 *            and control (a second ask is the first one), then the audit row
 *            (logOrFail, SECURITY_REMEDIATION_REQUESTED: ids and flags,
 *            never the note or the reference), then the one insert.
 *   list     security:configure, the business, and the computers the person
 *            reaches with it.
 *   dismiss  security:configure and reach to the computer; never a fresh
 *            confirmation; one conditional write and its audit row in one
 *            transaction (SECURITY_REMEDIATION_DISMISSED).
 *
 *   resolve  0.153 (sec.remediation-request-act, §145): Rem0te closes an
 *            open request itself when its finding next reads a fresh pass
 *            taken after the request (remediation-request.ts resolvesOn).
 *            Called once, from SecurityFindingsService.store after a
 *            finding was written; one conditional write and its audit row
 *            (SECURITY_REMEDIATION_RESOLVED, no actor: ids and the
 *            evidence time) in one transaction.
 *   read     0.153: the public API reads one request back, with its state
 *            (open, dismissed or resolved) and when it closed, never the
 *            note or who dismissed it.
 *   close    0.156 (sec.webhooks-remediation-events, §148): dismiss and
 *            resolve each also insert one SecurityRemediationClose row
 *            (closeRow) inside the transaction of their conditional close,
 *            so the security webhook sweep, which reads only insert-only
 *            history, can send `remediation.closed`. This service is that
 *            table's only writer.
 *
 * **A request is a record.** Nothing here creates a plan, asks the approval
 * signer, queues a diagnostic or changes anything on a device. A person acts
 * on one, if at all, through the flows that already exist: the console's
 * card links to them (apps/web/lib/remediation-routes.ts) and they ask for
 * every approval and confirmation they always ask for.
 */
@Injectable()
export class SecurityRemediationRequestsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
  ) {}

  private view(r: SecurityRemediationRequest) {
    return {
      id: r.id, findingId: r.findingId, deviceId: r.endpointId, controlId: r.controlId,
      title: controlById(r.controlId)?.title ?? r.controlId,
      externalRef: r.externalRef, note: r.note, state: r.state as RequestState,
      requestedAt: r.requestedAt.toISOString(), dismissedAt: r.dismissedAt ? r.dismissedAt.toISOString() : null,
      // 0.153 (§145): the business, for the card's links into the existing flows, and when Rem0te closed it.
      customerId: r.customerId, resolvedAt: r.resolvedAt ? r.resolvedAt.toISOString() : null,
    };
  }

  /** What the public API answers: never the note back, never who dismissed it. */
  private apiView(r: SecurityRemediationRequest) {
    return {
      id: r.id, findingId: r.findingId, deviceId: r.endpointId, controlId: r.controlId,
      externalRef: r.externalRef, hasNote: r.note !== null, state: r.state as RequestState, requestedAt: r.requestedAt.toISOString(),
      // 0.153 (§145): when it closed (dismissed by a person or resolved by a fresh pass), and the pass's reading time.
      closedAt: iso(closedAt({ state: r.state, dismissedAt: r.dismissedAt?.getTime() ?? null, resolvedAt: r.resolvedAt?.getTime() ?? null })),
      resolvedEvidenceAt: r.resolvedEvidenceAt ? r.resolvedEvidenceAt.toISOString() : null,
    };
  }

  // ── Read one (the public API, 0.153) ──────────────────────────────────────

  /** One request, by id, inside the caller's already-scoped device where (SecurityRequestsService). A 404 otherwise. */
  async readForApi(id: string, devices: Prisma.EndpointWhereInput) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw new NotFoundException('Request not found');
    const r = await this.prisma.securityRemediationRequest.findFirst({ where: { id, endpoint: devices } });
    if (!r) throw new NotFoundException('Request not found');
    return this.apiView(r);
  }

  // ── Resolve on a fresh pass (0.153, §145) ─────────────────────────────────

  /**
   * 0.156 (sec.webhooks-remediation-events, §148): one close, as the
   * insert-only row the security webhook sweep reads. Ids, the control, the
   * closed state and three times only: never the note, the PSA's reference
   * or who dismissed it. 0143's trigger accepts it only when the request is
   * already closed exactly so. Written only by dismiss and resolvePassed,
   * each inside the transaction of its conditional close.
   */
  private closeRow(r: { id: string; tenantId: string; customerId: string; endpointId: string; controlId: string; requestedAt: Date }, state: ClosedState, at: Date, evidenceAt: Date | null) {
    return {
      requestId: r.id, tenantId: r.tenantId, customerId: r.customerId, endpointId: r.endpointId, controlId: r.controlId,
      state, requestedAt: r.requestedAt, at, evidenceAt,
    };
  }

  /**
   * Close every open request of one computer whose finding now reads a fresh
   * pass taken after the request. Called once, from SecurityFindingsService
   * after it stored a judgement. Each close is one conditional write (open
   * only) with its audit row in the same transaction; a request dismissed or
   * resolved meanwhile is left alone. Returns how many it closed.
   */
  async resolvePassed(endpointId: string, now = Date.now()): Promise<number> {
    const open = await this.prisma.securityRemediationRequest.findMany({ where: { endpointId, state: 'open' }, take: REQUEST_LIST_MAX });
    if (!open.length) return 0;
    const findings = await this.prisma.endpointSecurityFinding.findMany({
      where: { endpointId, controlId: { in: open.map((r) => r.controlId) } },
      select: { id: true, controlId: true, status: true, checkedAt: true },
    });
    const by = new Map(findings.map((f) => [f.controlId, f]));
    let n = 0;
    for (const r of open) {
      const f = by.get(r.controlId);
      const c = controlById(r.controlId);
      const reading = f && c ? { effective: effectiveStatus(c, f.status, f.checkedAt, now), checkedAt: f.checkedAt.getTime() } : null;
      if (!f || !resolvesOn({ state: r.state, requestedAt: r.requestedAt.getTime() }, reading)) continue;
      const at = new Date(now);
      const done = await this.prisma.$transaction(async (tx) => {
        const u = await tx.securityRemediationRequest.updateMany({ where: { id: r.id, state: 'open' }, data: { state: 'resolved', resolvedAt: at, resolvedEvidenceAt: f.checkedAt } });
        if (!u.count) return false;
        // 0.156 (§148): the insert-only close the webhook sweep reads (remediation.closed), in the same transaction.
        await tx.securityRemediationClose.create({ data: this.closeRow(r, 'resolved', at, f.checkedAt) });
        await tx.activityLog.create({
          data: this.audit.entry({
            action: 'SECURITY_REMEDIATION_RESOLVED', tenantId: r.tenantId, customerId: r.customerId,
            resource: 'security_remediation_request', resourceId: r.id,
            meta: { requestId: r.id, findingId: f.id, endpointId: r.endpointId, controlId: r.controlId, via: 'finding_pass', evidenceAt: f.checkedAt.toISOString() },
          }),
        });
        return true;
      });
      if (done) n++;
    }
    return n;
  }

  // ── Create (the public API) ───────────────────────────────────────────────

  async create(actor: ActorContext, finding: RequestedFinding, apiKeyId: string, raw: { externalRef?: unknown; note?: unknown }, now = Date.now()) {
    const ref = checkExternalRef(raw.externalRef);
    if (!ref.ok) throw new BadRequestException({ code: ref.code, message: ref.message });
    const note = checkNote(raw.note);
    if (!note.ok) throw new BadRequestException({ code: note.code, message: note.message });
    const control = controlById(finding.controlId);
    if (!control) throw new ConflictException({ code: 'CONTROL_UNKNOWN', message: 'This control is no longer in the catalog.' });
    if (effectiveStatus(control, finding.status, finding.checkedAt, now) !== 'fail') {
      throw new ConflictException({ code: 'FINDING_NOT_FAILING', message: 'Only a current failing finding can have a fix requested. An unknown or stale one needs evidence first (POST …/reassess).' });
    }
    const open = await this.prisma.securityRemediationRequest.findFirst({ where: { endpointId: finding.endpointId, controlId: finding.controlId, state: 'open' } });
    if (open) return { request: this.apiView(open), deduplicated: true };

    const id = randomBytes(16).toString('hex');
    await this.audit.logOrFail({
      action: 'SECURITY_REMEDIATION_REQUESTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: finding.tenantId, customerId: finding.customerId,
      resource: 'security_remediation_request', resourceId: id,
      meta: {
        requestId: id, findingId: finding.id, endpointId: finding.endpointId, controlId: finding.controlId,
        via: 'api-key', apiKeyId, hasNote: note.value !== null, hasExternalRef: ref.value !== null,
      },
    });
    try {
      const row = await this.prisma.securityRemediationRequest.create({
        data: {
          id, tenantId: finding.tenantId, customerId: finding.customerId, endpointId: finding.endpointId,
          findingId: finding.id, controlId: finding.controlId, apiKeyId, externalRef: ref.value, note: note.value, requestedAt: new Date(now),
        },
      });
      return { request: this.apiView(row), deduplicated: false };
    } catch (e) {
      // The one-open partial unique index: another request for the same computer and control landed first.
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        const first = await this.prisma.securityRemediationRequest.findFirst({ where: { endpointId: finding.endpointId, controlId: finding.controlId, state: 'open' } });
        if (first) return { request: this.apiView(first), deduplicated: true };
      }
      throw e;
    }
  }

  // ── The console ───────────────────────────────────────────────────────────

  /** The computers this person reaches with security:configure, as a where. */
  private reach(actor: ActorContext): Prisma.EndpointWhereInput {
    return { AND: [this.acl.endpointVisibilityWhere(actor), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_CONFIGURE)] };
  }

  /** The requests this person may act on: security:configure, then the computers they reach with it. Optionally one computer, one state. */
  async list(actor: ActorContext, q: Record<string, unknown>) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const endpointId = typeof q.endpointId === 'string' && q.endpointId ? q.endpointId : null;
    if (endpointId !== null && !ID_RE.test(endpointId)) throw new BadRequestException({ code: 'BAD_ID', message: 'endpointId is not an id.' });
    const state = (typeof q.state === 'string' && q.state ? q.state : 'open') as (typeof LIST_STATES)[number];
    if (!(LIST_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${LIST_STATES.join(', ')}.` });
    if (endpointId) await this.acl.assertEndpointInScope(actor, endpointId, CAP.SECURITY_CONFIGURE);
    const rows = await this.prisma.securityRemediationRequest.findMany({
      where: { AND: [{ endpoint: this.reach(actor) }, ...(endpointId ? [{ endpointId }] : []), ...(state === 'all' ? [] : [{ state }])] },
      orderBy: [{ requestedAt: 'desc' }, { id: 'asc' }], take: REQUEST_LIST_MAX + 1,
    });
    const page = rows.slice(0, REQUEST_LIST_MAX);
    return { state, requests: page.map((r) => ({ ...this.view(r), canDismiss: dismissable(r.state) })), more: rows.length > REQUEST_LIST_MAX };
  }

  /** Dismiss one. security:configure and reach to its computer; never a fresh confirmation. */
  async dismiss(actor: ActorContext, id: string) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!/^[0-9a-f]{32}$/.test(id)) throw new NotFoundException('Request not found');
    const r = await this.prisma.securityRemediationRequest.findFirst({ where: { id, endpoint: this.reach(actor) } });
    if (!r) throw new NotFoundException('Request not found');
    if (r.state === 'resolved') throw new ConflictException({ code: 'REQUEST_RESOLVED', message: 'This request was closed when its finding passed.' });
    if (!dismissable(r.state)) throw new ConflictException({ code: 'REQUEST_DISMISSED', message: 'This request has already been dismissed.' });
    const at = new Date();
    const done = await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityRemediationRequest.updateMany({ where: { id, state: 'open' }, data: { state: 'dismissed', dismissedAt: at, dismissedById: actor.userId } });
      if (!u.count) return false;
      // 0.156 (§148): the insert-only close the webhook sweep reads (remediation.closed), in the same transaction. Never who dismissed it.
      await tx.securityRemediationClose.create({ data: this.closeRow(r, 'dismissed', at, null) });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_REMEDIATION_DISMISSED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId, customerId: r.customerId,
          resource: 'security_remediation_request', resourceId: r.id,
          meta: { requestId: r.id, findingId: r.findingId, endpointId: r.endpointId, controlId: r.controlId, viaTechnicianAssignment: !!actor.technician },
        }),
      });
      return true;
    });
    if (!done) throw new ConflictException({ code: 'REQUEST_DISMISSED', message: 'This request was closed meanwhile: dismissed by someone else, or resolved when its finding passed.' });
    const row = await this.prisma.securityRemediationRequest.findUnique({ where: { id } });
    return { ...this.view(row!), canDismiss: false };
  }
}

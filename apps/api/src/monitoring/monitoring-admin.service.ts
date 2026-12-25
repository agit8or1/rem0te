import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type MonitorRule } from '@prisma/client';
import { isIP } from 'net';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { loadTrust, validatePeerUrl } from '../integration/peers';
import { parseTicketLinkHost, ticketLink } from '../psa/ticket-link';
import {
  type Destination, isEmailDestination, LIMITS, MONITOR_KINDS, NotifyPolicyInput, parseParams, RECOMMENDED, RULE_KEY, RuleInput, RulePatch, scopeKeyOf, scopeOfKey, SEVERITIES,
  AUTO_TICKET, TicketPolicyInput,
} from './engine';
import { MonitoringService, VIEW_INCLUDE } from './monitoring.service';
import { EmailService } from '../email/email.service';
import { maskAddress } from '../email/mail-content';
import { isMspActor, mayManageNotifications } from './notify-who';
import { AlertEventsService } from './alert-events.service';
import { GroupMembershipService } from '../group-policy/membership.service';
import { FINGERPRINT_RE, type Classification } from './classify';
import { explainAlert } from './explain';
import { answerAlert, freshnessOf } from './alert-questions';
import { evidenceOf, freshnessNow, recoveryOf } from './evidence';
import { AUTO_CREATOR, PsaService } from '../psa/psa.service';
import { BACKUP_AGENT_TEMPLATES, TEMPLATE_IDS } from './backup-agent-templates';
import { MONITOR_PROFILES, PROFILE_IDS, planKeys, planProfile } from './monitor-profiles';
import { connectEnabled } from '../connect/connect-env';

const bad = (e: z.ZodError) => new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
const ID = /^[A-Za-z0-9_-]{8,64}$/;

export const SuppressionInput = z.object({
  scope: z.enum(['global', 'business', 'site', 'endpoint']),
  businessId: z.string().regex(ID).optional(),
  siteId: z.string().regex(ID).optional(),
  endpointId: z.string().regex(ID).optional(),
  ruleKeys: z.array(z.string().regex(RULE_KEY)).max(16).default([]),
  reason: z.string().trim().min(3).max(300),
  startsAt: z.string().datetime({ offset: true }).optional(),
  endsAt: z.string().datetime({ offset: true }),
}).strict();
const NoteInput = z.object({ note: z.string().trim().max(300).optional() }).strict();
const ResolveInput = z.object({ note: z.string().trim().min(3).max(300) }).strict();
// 0.70: clearing a computer's alerts. The note is optional; the default says what clearing means.
const ClearInput = z.object({ note: z.string().trim().min(3).max(300).optional() }).strict();
const CLEAR_NOTE = 'Cleared from the console; raised again at the next check if the problem is still there.';
const CLEAR_MAX = 200;
const AlertQuery = z.object({
  state: z.enum(['open', 'acknowledged', 'resolved', 'active', 'all']).default('active'),
  severity: z.enum(['info', 'warning', 'critical']).optional(),
  endpointId: z.string().regex(ID).optional(),
  siteId: z.string().regex(ID).optional(),
  kind: z.string().max(32).optional(),
  /** 0.66: "similar alerts" — the same event fingerprint. */
  fingerprint: z.string().regex(FINGERPRINT_RE).optional(),
  before: z.string().datetime({ offset: true }).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
}).passthrough();

const MAX_WINDOW_MS = 14 * 24 * 3_600_000;


/** alertWhere's rule on an alert's own columns (0.152, §144). */
export interface AlertScope {
  /** The alert's business, or null for every business the person may see. */
  customerId: string | null;
  /** A technician's alert grants naming computers: only alerts on these. Null: no such limit. */
  endpointIds: string[] | null;
  /** The alert's computer must be one the person can see (endpointVisibilityWhere with `scope`); a site-wide alert never is. */
  endpointVisible: boolean;
  /** The business resolveScope gave. */
  scope: string | null;
}
/** 0.156 (ux.alert-ticket-links): an alert's ticket links as the server decided them; null means text. */
type AlertLinks = { auto: string | null; ticket: string | null };
const NO_LINKS: AlertLinks = { auto: null, ticket: null };

@Injectable()
export class MonitoringAdminService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly mon: MonitoringService,
    private readonly events: AlertEventsService,
    private readonly email: EmailService,
    private readonly groups: GroupMembershipService,
    private readonly psa: PsaService,
  ) {}

  // ── Who ───────────────────────────────────────────────────────────────────

  isMsp(a: ActorContext) { return isMspActor(a); }

  /**
   * The business a configuration read is about. An MSP manager who is not a
   * Platform Admin has no business of their own; for monitoring they address
   * any business (or none, meaning the global layer) like a Platform Admin.
   */
  private configScope(a: ActorContext, requested?: string | null): string | null {
    if (this.isMsp(a) && !a.isPlatformAdmin) return requested ?? a.businessId ?? null;
    return this.acl.resolveScope(a, requested);
  }

  assertConfigure(a: ActorContext, customerId: string) {
    if (this.isMsp(a)) return;
    this.acl.resolveScope(a, customerId); // 403 outside the business
    if (a.technician) {
      if (a.technician.businessId !== customerId || !a.technician.sources.some((s) => (s.capabilities as string[]).includes(CAP.MONITORING_CONFIGURE) && s.endpointIds === null)) {
        throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Configuring monitoring needs monitoring:configure for the whole customer.' });
      }
      return;
    }
    if (!this.acl.isBusinessOwner(a) && !a.capabilities.includes(CAP.MONITORING_CONFIGURE)) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Configuring monitoring needs the monitoring:configure permission.' });
    }
  }

  private assertPolicy(a: ActorContext, customerId: string | null) {
    if (!mayManageNotifications(a, customerId, this.acl.isBusinessOwner(a))) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: customerId ? 'Who is notified is set by a Business Owner of this business, or by the MSP.' : 'The global notification policy is set by the MSP.' });
    }
  }

  /**
   * Alerts this person may see, as the rule on an alert's own columns: its
   * business, the computers a technician's alert grants name, and whether the
   * computer must also be one they can see (`endpointVisible`, with the scope
   * to pass to endpointVisibilityWhere). Throws when they may see none.
   *
   * 0.152 (§144): `alertWhere` is built from this and nothing else, so the
   * endpoint health report's SQL count (reports/fleet-sql.ts, which reads only
   * the caller's visible computers) applies exactly the same rule.
   */
  alertScope(a: ActorContext, businessId?: string | null): AlertScope {
    const scope = this.acl.resolveScope(a, businessId);
    if (this.acl.isBusinessOwner(a)) return { customerId: scope, endpointIds: null, endpointVisible: false, scope };
    if (a.technician) {
      const g = a.technician.sources.filter((s) => (s.capabilities as string[]).includes(CAP.ALERTS_VIEW));
      if (!g.length) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Seeing alerts needs the monitoring:alerts permission.' });
      if (g.some((s) => s.endpointIds === null)) return { customerId: a.technician.businessId, endpointIds: null, endpointVisible: false, scope };
      return { customerId: a.technician.businessId, endpointIds: [...new Set(g.flatMap((s) => s.endpointIds ?? []))], endpointVisible: false, scope };
    }
    if (!a.capabilities.includes(CAP.ALERTS_VIEW)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Seeing alerts needs the monitoring:alerts permission.' });
    // A Business User sees computer alerts for computers they can see — never a site-wide one.
    return { customerId: scope, endpointIds: null, endpointVisible: true, scope };
  }

  /** Alerts this person may see. Throws when they may see none. */
  alertWhere(a: ActorContext, businessId?: string | null): Prisma.MonitorAlertWhereInput {
    const s = this.alertScope(a, businessId);
    return {
      ...(s.customerId ? { customerId: s.customerId } : {}),
      ...(s.endpointIds ? { endpointId: { in: s.endpointIds } } : {}),
      ...(s.endpointVisible ? { endpoint: this.acl.endpointVisibilityWhere(a, s.scope) } : {}),
    };
  }

  // ── Alerts ────────────────────────────────────────────────────────────────

  /**
   * 0.156 (ux.alert-ticket-links, §148): each alert's ticket links, decided
   * here and never in the browser, exactly as the device page's (§146). The
   * automatic PSA ticket's URL is a link only when its connector names a
   * ticket link host and the URL is https to exactly that host
   * (PsaService.linksForAlertTickets); a ClientSt0r ticket's only when it is
   * https to exactly the host of that peer's own events URL, a DNS name
   * (never an address or loopback). Anything else is null, and the console
   * shows the reference as text.
   */
  private async ticketLinks(rows: readonly Prisma.MonitorAlertGetPayload<{ include: typeof VIEW_INCLUDE }>[]): Promise<Map<string, AlertLinks>> {
    const autos = rows.filter((r) => r.autoTicket);
    const auto = await this.psa.linksForAlertTickets(autos.map((r) => ({ customerId: r.customerId, connectorKind: r.autoTicket!.connectorKind, connectorScope: r.autoTicket!.connectorScope, url: r.autoTicket!.url })));
    const autoBy = new Map(autos.map((r, i) => [r.id, auto[i]]));
    const peerHost = (id: string | null) => {
      if (!id) return null;
      let t: ReturnType<typeof loadTrust>;
      try { t = loadTrust(); } catch { return null; }
      const p = t?.peers.get(id);
      return p ? parseTicketLinkHost(p.eventsUrl.hostname) : null;
    };
    return new Map(rows.map((r) => [r.id, { auto: autoBy.get(r.id) ?? null, ticket: r.ticketUrl ? ticketLink(r.ticketUrl, peerHost(r.ticketPeerId)) : null }]));
  }

  private view(r: Prisma.MonitorAlertGetPayload<{ include: typeof VIEW_INCLUDE }>, links: AlertLinks = NO_LINKS) {
    return {
      id: r.id, kind: r.kind, monitor: r.ruleKey, severity: r.severity, state: r.state, title: r.title, detail: r.detail,
      business: r.customer ? { id: r.customer.id, name: r.customer.name } : null, site: r.site,
      computer: r.endpoint ? { id: r.endpoint.id, name: r.endpoint.name, hostname: r.endpoint.hostname } : null,
      // 0.92 (UX P1-6): how fresh the evidence is, from its source and the agent's last report. Never "fresh" without one.
      freshness: freshnessOf({ kind: r.kind, lastSeenAt: r.lastSeenAt, agentLastSeenAt: r.endpoint?.lastSeenAt ?? null, now: Date.now(), childCount: 0 }).status,
      firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt, occurrences: r.occurrences,
      notifyFrom: r.notifyFrom, escalationLevel: r.escalationLevel, lastNotifiedAt: r.lastNotifiedAt,
      suppressed: r.suppressed, suppressionId: r.suppressionId, parentId: r.parentId,
      acknowledgedAt: r.acknowledgedAt, acknowledgedById: r.acknowledgedById,
      resolvedAt: r.resolvedAt, resolvedById: r.resolvedById, resolvedBy: (r.resolvedAt ? (r.resolvedById ? 'person' : 'monitor') : null) as 'person' | 'monitor' | null, resolveNote: r.resolveNote,
      // 0.295 (§302, P27): the peer's ticket state, a view only (null unless ticket_state_v1 was on when it said one).
      ticket: r.ticketId ? { id: r.ticketId, url: r.ticketUrl, link: links.ticket, peer: r.ticketPeerId, linkedAt: r.ticketLinkedAt, state: r.ticketState, stateAt: r.ticketStateAt } : null,
      // 0.66: the classifier's verdict, in short (the full record is on the detail).
      classification: r.classification ? { class: (r.classification as unknown as Classification).class, basis: (r.classification as unknown as Classification).basis, matched: (r.classification as unknown as Classification).matched, version: r.classifierVersion } : null,
      fingerprint: r.fingerprint,
      // 0.55: the automatic PSA ticket. The URL is the connector's own answer (https only, cleanUrl);
      // 0.156: `link` is that URL only when the server decided it may be one (ticketLinks), else null.
      autoTicket: r.autoTicket ? {
        status: r.autoTicket.status, attempts: r.autoTicket.attempts, lastStatus: r.autoTicket.lastStatus, connectorKind: r.autoTicket.connectorKind,
        ref: r.autoTicket.ref, url: r.autoTicket.url, link: links.auto, lastAttemptAt: r.autoTicket.lastAttemptAt, nextAttemptAt: r.autoTicket.nextAttemptAt,
      } : null,
    };
  }

  async listAlerts(a: ActorContext, raw: unknown, businessId?: string | null) {
    const q = AlertQuery.safeParse(raw ?? {});
    if (!q.success) throw bad(q.error);
    const st = q.data.state;
    const where: Prisma.MonitorAlertWhereInput = {
      AND: [
        this.alertWhere(a, businessId),
        st === 'all' ? {} : st === 'active' ? { state: { in: ['OPEN', 'ACKNOWLEDGED'] } } : { state: st.toUpperCase() as 'OPEN' },
        q.data.severity ? { severity: q.data.severity.toUpperCase() as 'INFO' } : {},
        q.data.endpointId ? { endpointId: q.data.endpointId } : {},
        // 0.167 (§158): a site's alerts are the alerts naming it and those on its devices, as the dashboard counts them.
        q.data.siteId ? { OR: [{ siteId: q.data.siteId }, { endpoint: { siteId: q.data.siteId } }] } : {},
        q.data.kind ? { kind: q.data.kind } : {},
        q.data.fingerprint ? { fingerprint: q.data.fingerprint } : {},
        q.data.before ? { lastSeenAt: { lt: new Date(q.data.before) } } : {},
      ],
    };
    const rows = await this.prisma.monitorAlert.findMany({ where, include: VIEW_INCLUDE, orderBy: [{ lastSeenAt: 'desc' }], take: q.data.limit });
    const links = await this.ticketLinks(rows);
    return { alerts: rows.map((r) => this.view(r, links.get(r.id))), next: rows.length === q.data.limit ? rows[rows.length - 1].lastSeenAt.toISOString() : null };
  }

  private async alertFor(a: ActorContext, id: string, businessId?: string | null) {
    if (!ID.test(id)) throw new NotFoundException('Alert not found');
    const r = await this.prisma.monitorAlert.findFirst({ where: { AND: [{ id }, this.alertWhere(a, businessId)] }, include: VIEW_INCLUDE });
    if (!r) throw new NotFoundException('Alert not found');
    return r;
  }

  async getAlert(a: ActorContext, id: string, businessId?: string | null) {
    const r = await this.alertFor(a, id, businessId);
    const where = this.alertWhere(a, businessId);
    const [events, children, rule, similar, similarCount, recorded] = await Promise.all([
      this.prisma.monitorAlertEvent.findMany({ where: { alertId: id }, orderBy: { createdAt: 'asc' }, take: 200 }),
      this.prisma.monitorAlert.findMany({ where: { AND: [{ parentId: id }, where] }, include: VIEW_INCLUDE, take: 200, orderBy: { firstSeenAt: 'asc' } }),
      r.ruleId ? this.prisma.monitorRule.findUnique({ where: { id: r.ruleId }, select: { id: true, key: true, name: true, kind: true, severity: true, enabled: true, params: true, scopeKey: true } }) : null,
      // 0.66: the same event fingerprint, among the alerts this person may see.
      r.fingerprint ? this.prisma.monitorAlert.findMany({ where: { AND: [{ fingerprint: r.fingerprint, id: { not: id } }, where] }, include: VIEW_INCLUDE, take: 10, orderBy: { lastSeenAt: 'desc' } }) : [],
      r.fingerprint ? this.prisma.monitorAlert.count({ where: { AND: [{ fingerprint: r.fingerprint, id: { not: id } }, where] } }) : 0,
      // And how often this computer reported it, harmless or not (an alert is one row per problem).
      r.fingerprint && r.endpointId ? this.prisma.monitorEventFingerprint.findFirst({ where: { endpointId: r.endpointId, fingerprint: r.fingerprint }, select: { seen: true, firstSeenAt: true, lastSeenAt: true, class: true } }) : null,
    ]);
    const classification = (r.classification as unknown as Classification | null) ?? null;
    // 0.67: the approved alert quality rules that changed it (names only), and its false-positive reports.
    const ruleIds = [...new Set((classification?.qualityRules ?? []).filter((x) => typeof x === 'string'))].slice(0, 20);
    const [qualityRules, fpReports, myReport, psaTickets, psaConfigured] = await Promise.all([
      ruleIds.length ? this.prisma.alertQualityRule.findMany({ where: { id: { in: ruleIds } }, select: { id: true, name: true, status: true } }) : [],
      this.prisma.alertFalsePositiveReport.count({ where: { alertId: id } }),
      this.prisma.alertFalsePositiveReport.findFirst({ where: { alertId: id, reportedById: a.userId }, select: { reason: true, createdAt: true } }),
      // 0.92: tickets made for this alert (by a person or automatically), and whether a connector applies at all.
      this.prisma.psaTicket.findMany({ where: { sourceRef: `alert:${id}` }, orderBy: { createdAt: 'asc' }, take: 10, select: { ref: true, url: true, createdById: true } }),
      this.psa.configuredFor(r.customerId).catch(() => false),
    ]);
    const explanation = explainAlert({
      kind: r.kind, ruleKey: r.ruleKey, title: r.title, severity: r.severity, detail: r.detail, classification,
      rule: rule ? { name: rule.name, severity: rule.severity, params: (rule.params ?? {}) as Record<string, unknown> } : null,
      qualityRules: qualityRules.map((q) => ({ id: q.id, name: q.name })),
    });
    const links = await this.ticketLinks([r, ...children, ...similar]);
    const view = this.view(r, links.get(r.id));
    const questions = answerAlert({
      kind: r.kind, severity: r.severity, state: r.state, business: r.customer, site: r.site,
      device: r.endpoint ? { name: r.endpoint.name ?? r.endpoint.hostname ?? r.endpoint.id } : null,
      childCount: children.length, firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt, occurrences: r.occurrences, suppressed: r.suppressed,
      resolvedAt: r.resolvedAt, resolvedBy: view.resolvedBy, resolveNote: r.resolveNote, agentLastSeenAt: r.endpoint?.lastSeenAt ?? null,
      explanation, psaConfigured, now: Date.now(),
      tickets: [
        ...psaTickets.map((t) => ({ ref: t.ref, url: t.url, via: t.createdById === AUTO_CREATOR ? 'automatic' as const : 'psa' as const })),
        ...(r.ticketId ? [{ ref: r.ticketId, url: r.ticketUrl, via: 'clientst0r' as const }] : []),
      ],
    });
    // 0.281 (§288, mon.alert-evidence): the monitor's structured evidence, its freshness as of now, and the recovery observation.
    const ev = evidenceOf(r.detail);
    return {
      ...view,
      questions,
      evidence: ev ? { ...ev, freshnessNow: freshnessNow(ev, Date.now()) } : null,
      recovery: recoveryOf(r.detail),
      // 0.274 (§277): ClientSt0r tickets correlated with this alert over Agit8or Connect; null (nothing drawn) with Connect off.
      connectTickets: connectEnabled() ? await this.connectTicketRows({ alertId: id }) : null,
      events: events.map((e) => ({ type: e.type, actorId: e.actorId, detail: e.detail, at: e.createdAt })), children: children.map((c) => this.view(c, links.get(c.id))),
      explanation, classificationDetail: classification,
      rule: rule ? { ...rule, scope: scopeOfKey(rule.scopeKey) } : null,
      similar: { total: similarCount, recent: similar.map((x) => this.view(x, links.get(x.id))), onThisComputer: recorded },
      qualityRules, falsePositive: { reports: fpReports, mine: myReport },
    };
  }

  /**
   * 0.274 (§277, K4): ClientSt0r tickets correlated over Agit8or Connect
   * (clientst0r.ticket.status) with alerts this person may see (alertWhere),
   * narrowed to one computer or one business. A view of the hub's ticket: it
   * never says the alert or the computer is resolved or healthy.
   * `{ enabled: false }` with Connect off, so nothing is drawn.
   */
  async connectTickets(a: ActorContext, q: Record<string, unknown>, businessId?: string | null) {
    if (!connectEnabled()) return { enabled: false, tickets: [] };
    const where = this.alertWhere(a, businessId);
    const endpointId = typeof q.endpointId === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(q.endpointId) ? q.endpointId : null;
    if (!endpointId && !businessId) throw new BadRequestException({ code: 'INVALID', message: 'Name a computer (endpointId) or a business (businessId).' });
    return { enabled: true, tickets: await this.connectTicketRows({ alert: { is: where }, ...(endpointId ? { endpointId } : {}), ...(businessId ? { customerId: businessId } : {}) }) };
  }

  private async connectTicketRows(where: Prisma.ConnectTicketLinkWhereInput) {
    const rows = await this.prisma.connectTicketLink.findMany({
      where: { ...where, alertId: { not: null } }, orderBy: { updatedAt: 'desc' }, take: 50,
      select: { id: true, ticketId: true, state: true, observedAt: true, updatedAt: true, alertId: true, endpointId: true, connection: { select: { name: true, remoteDisplayName: true } }, alert: { select: { title: true, state: true } } },
    });
    return rows.map((r) => ({
      id: r.id, ticketId: r.ticketId, state: r.state, observedAt: r.observedAt, updatedAt: r.updatedAt, alertId: r.alertId, endpointId: r.endpointId,
      source: r.connection.remoteDisplayName ?? r.connection.name, alertTitle: r.alert?.title ?? null, alertState: r.alert?.state ?? null,
    }));
  }

  async acknowledge(a: ActorContext, id: string, raw: unknown, businessId?: string | null) {
    const d = NoteInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const r = await this.alertFor(a, id, businessId);
    // 0.292 (§298): the acknowledgement, its timeline row and the alert.updated event it owes are one transaction.
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.monitorAlert.updateMany({ where: { id, state: 'OPEN' }, data: { state: 'ACKNOWLEDGED', acknowledgedAt: new Date(), acknowledgedById: a.userId } });
      if (!u.count) throw new ConflictException({ code: 'NOT_OPEN', message: `This alert is ${r.state.toLowerCase()}.` });
      await tx.monitorAlertEvent.create({ data: { alertId: id, type: 'acknowledged', actorId: a.userId, detail: d.data.note ? { note: d.data.note } : undefined } });
      await this.events.owe(tx, id, 'alert.updated');
    });
    await this.audit.log({ action: 'MONITOR_ALERT_ACKNOWLEDGED', tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_alert', resourceId: id, meta: { monitor: r.ruleKey, note: d.data.note ?? null } });
    await this.events.flush(id);
    return this.getAlert(a, id, businessId);
  }

  async resolveAlert(a: ActorContext, id: string, raw: unknown, businessId?: string | null) {
    const d = ResolveInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const r = await this.alertFor(a, id, businessId);
    if (r.state === 'RESOLVED') throw new ConflictException({ code: 'NOT_OPEN', message: 'This alert is already resolved.' });
    await this.mon.resolve(r, a.userId, d.data.note);
    await this.audit.log({ action: 'MONITOR_ALERT_RESOLVED', tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_alert', resourceId: id, meta: { monitor: r.ruleKey, note: d.data.note } });
    return this.getAlert(a, id, businessId);
  }

  /**
   * 0.70: clear a computer's alerts — resolve every open or acknowledged
   * alert on that one computer the caller can see. It is the single-alert
   * resolve, repeated: the same visibility (`alertWhere` AND the computer),
   * the same `MonitoringService.resolve`, one MONITOR_ALERT_RESOLVED audit row
   * per alert. Nothing about the monitors changes, so a problem that is still
   * true is raised again by the next report or sweep: "cleared until the next
   * check", which is what the console says. Site-wide alerts (no computer) are
   * never touched.
   */
  async clearForComputer(a: ActorContext, endpointId: string, raw: unknown, businessId?: string | null) {
    if (!ID.test(endpointId)) throw new NotFoundException('Computer not found');
    const d = ClearInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const note = d.data.note ?? CLEAR_NOTE;
    const rows = await this.prisma.monitorAlert.findMany({
      where: { AND: [this.alertWhere(a, businessId), { endpointId }, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] },
      orderBy: { lastSeenAt: 'desc' }, take: CLEAR_MAX,
    });
    let cleared = 0;
    for (const r of rows) {
      if (!(await this.mon.resolve(r, a.userId, note))) continue; // resolved meanwhile
      cleared++;
      await this.audit.log({ action: 'MONITOR_ALERT_RESOLVED', tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_alert', resourceId: r.id, meta: { monitor: r.ruleKey, note, cleared: 'computer', endpointId } });
    }
    return { cleared, more: rows.length === CLEAR_MAX };
  }

  async summary(a: ActorContext, businessId?: string | null) {
    let where: Prisma.MonitorAlertWhereInput;
    try { where = this.alertWhere(a, businessId); } catch { return { visible: false, open: 0, acknowledged: 0, critical: 0, warning: 0, info: 0, suppressed: 0 }; }
    const rows = await this.prisma.monitorAlert.groupBy({ by: ['state', 'severity', 'suppressed'], where: { AND: [where, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] }, _count: true });
    const sum = (f: (r: (typeof rows)[number]) => boolean) => rows.filter(f).reduce((n, r) => n + r._count, 0);
    return {
      visible: true,
      open: sum((r) => r.state === 'OPEN'), acknowledged: sum((r) => r.state === 'ACKNOWLEDGED'),
      critical: sum((r) => r.severity === 'CRITICAL'), warning: sum((r) => r.severity === 'WARNING'), info: sum((r) => r.severity === 'INFO'),
      suppressed: sum((r) => r.suppressed),
    };
  }

  // ── Monitors ──────────────────────────────────────────────────────────────

  /** Resolve a requested scope into a scope key, checking the person may configure it. */
  private async scopeFor(a: ActorContext, s: { scope: 'global' | 'business' | 'site' | 'group' | 'endpoint'; businessId?: string; siteId?: string; groupId?: string; endpointId?: string }) {
    if (s.scope === 'global') {
      if (s.businessId || s.siteId || s.endpointId || s.groupId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A global monitor names no customer, site, group or device.' });
      if (!this.isMsp(a)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Global monitors are set by the MSP.' });
      return { scopeKey: 'global', customerId: null as string | null, siteId: null as string | null, endpointId: null as string | null, groupId: null as string | null, tenantId: a.tenantId };
    }
    if (s.scope === 'group') {
      // 0.35. The group must be a group of the business the request is about:
      // the caller's own (or, for the MSP, the one named, else the group's).
      // Another business's group is the same 404 as a made-up id.
      if (!s.groupId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'groupId is required.' });
      if (s.siteId || s.endpointId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A group monitor names no site or device.' });
      let customerId = s.businessId ?? a.businessId ?? null;
      if (!customerId && this.isMsp(a)) customerId = (await this.prisma.endpointGroup.findUnique({ where: { id: s.groupId }, select: { customerId: true } }).catch(() => null))?.customerId ?? null;
      if (!customerId) throw new NotFoundException('Group not found');
      if (!this.isMsp(a) && customerId !== a.businessId) throw new NotFoundException('Group not found');
      const g = await this.groups.groupForPolicy(customerId, s.groupId);
      this.assertConfigure(a, g.customerId);
      const c = await this.prisma.customer.findUnique({ where: { id: g.customerId }, select: { tenantId: true } });
      return { scopeKey: scopeKeyOf({ scope: 'group', id: g.id }), customerId: g.customerId, siteId: null, endpointId: null, groupId: g.id, tenantId: c?.tenantId ?? null };
    }
    if (s.scope === 'business') {
      const id = s.businessId ?? a.businessId;
      if (!id) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
      const c = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, tenantId: true } });
      if (!c) throw new NotFoundException('Business not found');
      this.assertConfigure(a, c.id);
      return { scopeKey: scopeKeyOf({ scope: 'business', id: c.id }), customerId: c.id, siteId: null, endpointId: null, groupId: null, tenantId: c.tenantId };
    }
    if (s.scope === 'site') {
      if (!s.siteId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'siteId is required.' });
      const site = await this.prisma.site.findUnique({ where: { id: s.siteId }, select: { id: true, customerId: true, tenantId: true } });
      if (!site) throw new NotFoundException('Site not found');
      try { this.assertConfigure(a, site.customerId); } catch (e) { if (e instanceof ForbiddenException && !this.isMsp(a) && a.businessId !== site.customerId) throw new NotFoundException('Site not found'); throw e; }
      return { scopeKey: scopeKeyOf({ scope: 'site', id: site.id }), customerId: site.customerId, siteId: site.id, endpointId: null, groupId: null, tenantId: site.tenantId };
    }
    if (!s.endpointId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'endpointId is required.' });
    const ep = await this.acl.assertEndpointInScope(a, s.endpointId, CAP.MONITORING_CONFIGURE);
    if (!ep.customerId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'That device is not in a customer yet.' });
    this.assertConfigure(a, ep.customerId);
    return { scopeKey: scopeKeyOf({ scope: 'endpoint', id: ep.id }), customerId: ep.customerId, siteId: null, endpointId: ep.id, groupId: null, tenantId: ep.tenantId };
  }

  private ruleView(r: MonitorRule & { group?: { name: string } | null }) {
    return {
      id: r.id, scopeKey: r.scopeKey, scope: scopeOfKey(r.scopeKey), businessId: r.customerId, siteId: r.siteId, endpointId: r.endpointId,
      groupId: r.groupId, priority: r.priority, group: r.groupId ? { id: r.groupId, name: r.group?.name ?? null } : null,
      key: r.key, kind: r.kind, name: r.name, enabled: r.enabled, severity: r.severity, params: r.params, updatedAt: r.updatedAt,
    };
  }

  /** A group monitor's priority must be free for its key in its business (the partial unique index says the same). */
  private priorityTaken(key: string, priority: number) {
    return new ConflictException({ code: 'PRIORITY_TAKEN', message: `Another device-group monitor called "${key}" in this customer already has priority ${priority}. Each group monitor with the same key needs its own priority, so a device in both groups is decided by it.` });
  }

  /** Rules at every scope this person can see in a business, plus the global ones (read-only below the MSP). */
  async listRules(a: ActorContext, businessId?: string | null) {
    const scope = this.configScope(a, businessId);
    const where: Prisma.MonitorRuleWhereInput = scope ? { OR: [{ scopeKey: 'global' }, { customerId: scope }] } : {};
    if (a.technician) where.AND = [{ OR: [{ endpointId: null }, { endpoint: this.acl.endpointRestrictionWhere(a, CAP.COMPUTERS_VIEW) }] }];
    const rows = await this.prisma.monitorRule.findMany({ where, orderBy: [{ scopeKey: 'asc' }, { key: 'asc' }], take: 1000, include: { group: { select: { name: true } } } });
    let mayConfigure = false;
    if (scope) { try { this.assertConfigure(a, scope); mayConfigure = true; } catch { /* read-only */ } }
    return {
      rules: rows.map((r) => this.ruleView(r)), recommended: RECOMMENDED, templates: BACKUP_AGENT_TEMPLATES, profiles: MONITOR_PROFILES, severities: SEVERITIES,
      may: { global: this.isMsp(a), business: mayConfigure },
    };
  }

  async createRule(a: ActorContext, raw: unknown) {
    const d = RuleInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const p = parseParams(d.data.kind, d.data.params);
    if (!p.ok) throw new BadRequestException({ code: 'INVALID_PARAMS', message: p.error });
    const s = await this.scopeFor(a, d.data);
    if (s.groupId && d.data.priority === undefined) throw new BadRequestException({ code: 'PRIORITY_REQUIRED', message: 'A device-group monitor needs a priority (1 first): it decides between two groups a device is in that both set this key.' });
    if (!s.groupId && d.data.priority !== undefined) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Only a device-group monitor has a priority; the others are decided by how specific their scope is.' });
    const priority = s.groupId ? d.data.priority! : null;
    if (priority !== null && await this.prisma.monitorRule.findFirst({ where: { customerId: s.customerId, key: d.data.key, priority, groupId: { not: null } }, select: { id: true } })) throw this.priorityTaken(d.data.key, priority);
    const n = await this.prisma.monitorRule.count({ where: { scopeKey: s.scopeKey } });
    if (n >= LIMITS.rulesPerScope) throw new BadRequestException({ code: 'TOO_MANY', message: `At most ${LIMITS.rulesPerScope} monitors at one scope.` });
    const dup = () => new ConflictException({ code: 'KEY_EXISTS', message: `A monitor called "${d.data.key}" already exists at this scope. Change that one instead.` });
    if (await this.prisma.monitorRule.findUnique({ where: { scopeKey_key: { scopeKey: s.scopeKey, key: d.data.key } }, select: { id: true } })) throw dup();
    try {
      const r = await this.prisma.monitorRule.create({
        data: { scopeKey: s.scopeKey, customerId: s.customerId, siteId: s.siteId, endpointId: s.endpointId, groupId: s.groupId, priority, key: d.data.key, kind: d.data.kind, name: d.data.name, enabled: d.data.enabled, severity: d.data.severity, params: p.params as Prisma.InputJsonValue, createdById: a.userId },
        include: { group: { select: { name: true } } },
      });
      await this.audit.log({ action: 'MONITOR_RULE_CHANGED', tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_rule', resourceId: r.id, meta: { op: 'create', scope: s.scopeKey, key: r.key, kind: r.kind, enabled: r.enabled, severity: r.severity, params: p.params, ...(s.groupId ? { groupId: s.groupId, priority } : {}) } });
      return this.ruleView(r);
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') {
        if (await this.prisma.monitorRule.findUnique({ where: { scopeKey_key: { scopeKey: s.scopeKey, key: d.data.key } }, select: { id: true } })) throw dup();
        if (priority !== null) throw this.priorityTaken(d.data.key, priority);
        throw dup();
      }
      throw e;
    }
  }

  /** Add the recommended monitors that are not already at this scope. Each is a normal, audited rule. */
  async addRecommended(a: ActorContext, raw: unknown) {
    const d = z.object({ scope: z.enum(['global', 'business']), businessId: z.string().regex(ID).optional() }).strict().safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const s = await this.scopeFor(a, d.data);
    const have = new Set((await this.prisma.monitorRule.findMany({ where: { scopeKey: s.scopeKey }, select: { key: true } })).map((r) => r.key));
    const added = [];
    for (const r of RECOMMENDED) {
      if (have.has(r.key)) continue;
      added.push(await this.createRule(a, { scope: d.data.scope, ...(s.customerId ? { businessId: s.customerId } : {}), key: r.key, kind: r.kind, name: r.name, severity: r.severity, params: r.params }));
    }
    return { added };
  }

  private async ruleFor(a: ActorContext, id: string) {
    if (!ID.test(id)) throw new NotFoundException('Monitor not found');
    const r = await this.prisma.monitorRule.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Monitor not found');
    if (r.scopeKey === 'global') { if (!this.isMsp(a)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Global monitors are changed by the MSP. Override one for your customer with the same key.' }); }
    else {
      if (!this.isMsp(a) && a.businessId !== r.customerId) throw new NotFoundException('Monitor not found');
      this.assertConfigure(a, r.customerId!);
      if (r.endpointId) await this.acl.assertEndpointInScope(a, r.endpointId, CAP.MONITORING_CONFIGURE);
    }
    return r;
  }

  async updateRule(a: ActorContext, id: string, raw: unknown) {
    const d = RulePatch.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const r = await this.ruleFor(a, id);
    if (d.data.priority !== undefined && !r.groupId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Only a device-group monitor has a priority.' });
    if (d.data.priority !== undefined && d.data.priority !== r.priority
      && await this.prisma.monitorRule.findFirst({ where: { customerId: r.customerId, key: r.key, priority: d.data.priority, groupId: { not: null }, id: { not: r.id } }, select: { id: true } })) {
      throw this.priorityTaken(r.key, d.data.priority);
    }
    let params: Record<string, unknown> | undefined;
    if (d.data.params) {
      const p = parseParams(r.kind as never, d.data.params);
      if (!p.ok) throw new BadRequestException({ code: 'INVALID_PARAMS', message: p.error });
      params = p.params;
    }
    let u;
    try {
      u = await this.prisma.monitorRule.update({ where: { id }, include: { group: { select: { name: true } } }, data: { ...(d.data.name ? { name: d.data.name } : {}), ...(d.data.enabled !== undefined ? { enabled: d.data.enabled } : {}), ...(d.data.severity ? { severity: d.data.severity } : {}), ...(params ? { params: params as Prisma.InputJsonValue } : {}), ...(d.data.priority !== undefined ? { priority: d.data.priority } : {}), updatedById: a.userId } });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002' && d.data.priority !== undefined) throw this.priorityTaken(r.key, d.data.priority);
      throw e;
    }
    await this.audit.log({ action: 'MONITOR_RULE_CHANGED', customerId: r.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_rule', resourceId: id, meta: { op: 'update', scope: r.scopeKey, key: r.key, before: { enabled: r.enabled, severity: r.severity, params: r.params, ...(r.groupId ? { priority: r.priority } : {}) }, after: { enabled: u.enabled, severity: u.severity, params: u.params, ...(r.groupId ? { priority: u.priority } : {}) } } as never });
    return this.ruleView(u);
  }

  async deleteRule(a: ActorContext, id: string) {
    const r = await this.ruleFor(a, id);
    await this.prisma.monitorRule.delete({ where: { id } });
    await this.audit.log({ action: 'MONITOR_RULE_CHANGED', customerId: r.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_rule', resourceId: id, meta: { op: 'delete', scope: r.scopeKey, key: r.key, kind: r.kind } });
    return { deleted: true };
  }

  // ── Maintenance windows ───────────────────────────────────────────────────

  /**
   * 0.81 (roadmap 4.2): add one backup-agent template's monitors at a scope.
   * Opt-in, a click like "Add recommended": each rule goes through createRule
   * (scope, permission, validation, audit), and a key already at the scope is
   * left as it is.
   */
  async addTemplate(a: ActorContext, raw: unknown) {
    const d = z.object({ template: z.enum(TEMPLATE_IDS), scope: z.enum(['global', 'business']), businessId: z.string().regex(ID).optional() }).strict().safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const t = BACKUP_AGENT_TEMPLATES.find((x) => x.id === d.data.template)!;
    const s = await this.scopeFor(a, d.data);
    const have = new Set((await this.prisma.monitorRule.findMany({ where: { scopeKey: s.scopeKey }, select: { key: true } })).map((r) => r.key));
    const added = [];
    for (const r of t.rules) {
      if (have.has(r.key)) continue;
      added.push(await this.createRule(a, { scope: d.data.scope, ...(s.customerId ? { businessId: s.customerId } : {}), key: r.key, kind: r.kind, name: r.name, severity: r.severity, params: r.params }));
    }
    return { added, template: t.id };
  }

  // ── Monitoring profiles (0.109, UX P1-14) ─────────────────────────────────

  private static readonly ProfileTarget = z.object({
    profile: z.enum(PROFILE_IDS),
    scope: z.enum(['global', 'business', 'group']),
    businessId: z.string().regex(ID).optional(),
    groupId: z.string().regex(ID).optional(),
    priority: z.number().int().min(1).max(999).optional(),
  }).strict();

  /**
   * What a profile would add at a scope, and what is already there and kept.
   * A read: scopeFor checks who may configure the scope, and nothing is
   * written. Group monitors need a priority, and a priority another group of
   * the business already uses for one of the keys is named here, before
   * anything is asked.
   */
  private async profilePlan(a: ActorContext, t: z.infer<typeof MonitoringAdminService.ProfileTarget>) {
    if (t.scope === 'group' && t.priority === undefined) throw new BadRequestException({ code: 'PRIORITY_REQUIRED', message: 'A device-group profile needs a priority (1 first): it decides between two groups a device is in.' });
    if (t.scope !== 'group' && (t.priority !== undefined || t.groupId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Only a device-group profile names a group and a priority.' });
    const s = await this.scopeFor(a, t);
    const profile = MONITOR_PROFILES.find((p) => p.id === t.profile)!;
    const existing = await this.prisma.monitorRule.findMany({ where: { scopeKey: s.scopeKey }, select: { key: true, kind: true, name: true, severity: true, enabled: true, params: true } });
    const plan = planProfile(profile, existing);
    const priorityTaken = s.groupId && plan.add.length
      ? (await this.prisma.monitorRule.findMany({ where: { customerId: s.customerId, priority: t.priority!, groupId: { not: null }, key: { in: plan.add.map((r) => r.key) } }, select: { key: true } })).map((r) => r.key).sort()
      : [];
    const room = LIMITS.rulesPerScope - existing.length;
    return { s, plan, priorityTaken, room };
  }

  async previewProfile(a: ActorContext, raw: unknown) {
    const d = MonitoringAdminService.ProfileTarget.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const { plan, priorityTaken, room } = await this.profilePlan(a, d.data);
    return { ...plan, keys: planKeys(plan), priorityTaken, fits: plan.add.length <= room };
  }

  /**
   * Add a profile's missing monitors, only if they are exactly the ones the
   * person confirmed (`confirm`, the preview's `keys`): anything else is a
   * 409 with the new preview, and nothing is written. Each monitor goes
   * through createRule (scope, permission, validation, audit). A monitor
   * that already exists at the scope is never changed, and one that appears
   * between the check and its create is reported as kept.
   */
  async addProfile(a: ActorContext, raw: unknown) {
    const d = MonitoringAdminService.ProfileTarget.extend({ confirm: z.array(z.string().regex(RULE_KEY)).max(64) }).strict().safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const { confirm, ...t } = d.data;
    const { s, plan, priorityTaken, room } = await this.profilePlan(a, t);
    const keys = planKeys(plan);
    if (keys.join(',') !== [...confirm].sort().join(',')) throw new ConflictException({ code: 'PROFILE_CHANGED', message: 'The monitors at this scope changed since the preview. Preview it again and confirm what it says now.', preview: { ...plan, keys, priorityTaken, fits: plan.add.length <= room } });
    if (priorityTaken.length) throw this.priorityTaken(priorityTaken[0], t.priority!);
    if (plan.add.length > room) throw new BadRequestException({ code: 'TOO_MANY', message: `At most ${LIMITS.rulesPerScope} monitors at one scope; this profile would add ${plan.add.length} and there is room for ${Math.max(0, room)}.` });
    const added = [];
    const kept = plan.keep.map((k) => k.key);
    for (const r of plan.add) {
      try {
        added.push(await this.createRule(a, {
          scope: t.scope, ...(s.customerId ? { businessId: s.customerId } : {}), ...(s.groupId ? { groupId: s.groupId, priority: t.priority } : {}),
          key: r.key, kind: r.kind, name: r.name, severity: r.severity, params: r.params,
        }));
      } catch (e) {
        if ((e as { response?: { code?: string } }).response?.code === 'KEY_EXISTS') { kept.push(r.key); continue; }
        throw e;
      }
    }
    return { profile: plan.profile, added, kept };
  }

  async listSuppressions(a: ActorContext, businessId?: string | null) {
    const scope = this.configScope(a, businessId);
    const rows = await this.prisma.monitorSuppression.findMany({
      where: { ...(scope ? { OR: [{ scopeKey: 'global' }, { customerId: scope }] } : {}), OR: [{ revokedAt: null, endsAt: { gt: new Date() } }, { createdAt: { gt: new Date(Date.now() - 30 * 86_400_000) } }] },
      orderBy: { startsAt: 'desc' }, take: 200,
    });
    const now = new Date();
    return rows.map((s) => ({ ...s, active: !s.revokedAt && s.startsAt <= now && s.endsAt > now }));
  }

  async createSuppression(a: ActorContext, raw: unknown) {
    const d = SuppressionInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const now = Date.now();
    const startsAt = d.data.startsAt ? new Date(d.data.startsAt) : new Date(now);
    const endsAt = new Date(d.data.endsAt);
    if (endsAt <= startsAt || endsAt.getTime() <= now) throw new BadRequestException({ code: 'INVALID_WINDOW', message: 'The window must end after it starts, and in the future.' });
    if (endsAt.getTime() - startsAt.getTime() > MAX_WINDOW_MS) throw new BadRequestException({ code: 'INVALID_WINDOW', message: 'A maintenance window is at most 14 days. Disable the monitor instead if it should stay quiet.' });
    if (startsAt.getTime() > now + 90 * 86_400_000) throw new BadRequestException({ code: 'INVALID_WINDOW', message: 'Schedule windows at most 90 days ahead.' });
    const s = await this.scopeFor(a, d.data);
    const row = await this.prisma.monitorSuppression.create({ data: { scopeKey: s.scopeKey, customerId: s.customerId, siteId: s.siteId, endpointId: s.endpointId, ruleKeys: [...new Set(d.data.ruleKeys)], reason: d.data.reason, startsAt, endsAt, createdById: a.userId } });
    await this.audit.log({ action: 'MONITOR_SUPPRESSION_CHANGED', tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_suppression', resourceId: row.id, meta: { op: 'create', scope: s.scopeKey, ruleKeys: row.ruleKeys, startsAt: startsAt.toISOString(), endsAt: endsAt.toISOString(), reason: row.reason } });
    return row;
  }

  async revokeSuppression(a: ActorContext, id: string) {
    if (!ID.test(id)) throw new NotFoundException('Window not found');
    const s = await this.prisma.monitorSuppression.findUnique({ where: { id } });
    if (!s || s.revokedAt) throw new NotFoundException('Window not found');
    if (s.scopeKey === 'global') { if (!this.isMsp(a)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Global windows are ended by the MSP.' }); }
    else { if (!this.isMsp(a) && a.businessId !== s.customerId) throw new NotFoundException('Window not found'); this.assertConfigure(a, s.customerId!); }
    const now = new Date();
    await this.prisma.monitorSuppression.update({ where: { id }, data: { revokedAt: now, revokedById: a.userId } });
    // Alerts it was holding are looked at again now, not at the original end.
    await this.prisma.monitorAlert.updateMany({ where: { suppressionId: id, state: 'OPEN' }, data: { notifyFrom: now, nextCheckAt: now } });
    await this.audit.log({ action: 'MONITOR_SUPPRESSION_CHANGED', customerId: s.customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_suppression', resourceId: id, meta: { op: 'revoke', scope: s.scopeKey } });
    return { revoked: true };
  }

  // ── Notification policy ───────────────────────────────────────────────────

  private maskUrl(u: string) { try { const x = new URL(u); return `${x.protocol}//${x.host}/…`; } catch { return '…'; } }

  async getPolicy(a: ActorContext, businessId?: string | null) {
    const scope = this.configScope(a, businessId);
    const [g, b] = await Promise.all([
      this.prisma.monitorNotifyPolicy.findUnique({ where: { scopeKey: 'global' } }),
      scope ? this.prisma.monitorNotifyPolicy.findUnique({ where: { scopeKey: `b:${scope}` } }) : null,
    ]);
    const mayBusiness = !!scope && (() => { try { this.assertPolicy(a, scope); return true; } catch { return false; } })();
    type Lv = { afterMinutes: number; minSeverity: string; destinations: Destination[] };
    const ids = (p: typeof g) => (p ? (p.levels as Lv[]).flatMap((l) => l.destinations.filter(isEmailDestination).map((d) => d.recipientId)) : []);
    const [ga, ba] = await Promise.all([this.email.addresses(ids(g), 'global'), b ? this.email.addresses(ids(b), b.scopeKey) : new Map()]);
    const show = (p: typeof g, full: boolean, book: typeof ga) => p && {
      scopeKey: p.scopeKey, ticketing: p.ticketing, updatedAt: p.updatedAt, updatedById: p.updatedById,
      levels: (p.levels as Lv[]).map((l) => ({
        ...l,
        destinations: l.destinations.map((d) => {
          if (!isEmailDestination(d)) return { label: d.label, url: full ? d.url : this.maskUrl(d.url) };
          const r = book.get(d.recipientId);
          return { label: d.label, recipientId: d.recipientId, email: r ? (full ? r.address : maskAddress(r.address)) : null, confirmed: !!r?.verifiedAt };
        }),
      })),
    };
    return {
      global: show(g, this.isMsp(a), ga), business: show(b, mayBusiness || this.isMsp(a), ba),
      effective: b ? 'business' : g ? 'global' : 'none',
      may: { global: this.isMsp(a), business: mayBusiness },
    };
  }

  async putPolicy(a: ActorContext, raw: unknown) {
    const d = NotifyPolicyInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const customerId = d.data.scope === 'business' ? (d.data.businessId ?? a.businessId) : null;
    if (d.data.scope === 'business' && !customerId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
    if (customerId) {
      const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true } });
      if (!c) throw new NotFoundException('Business not found');
    }
    this.assertPolicy(a, customerId);
    const scopeKey = customerId ? `b:${customerId}` : 'global';
    for (const l of d.data.levels) for (const dst of l.destinations) if (!isEmailDestination(dst)) this.checkDestination(dst.url, !customerId);
    // An email destination is a confirmed recipient of this policy's own scope — never a typed address.
    const emailIds = d.data.levels.flatMap((l) => l.destinations.filter(isEmailDestination).map((x) => x.recipientId));
    await this.email.assertConfirmed(emailIds, scopeKey);
    const book = await this.email.addresses(emailIds, scopeKey);
    const levels = d.data.levels as unknown as Prisma.InputJsonValue, ticketing = d.data.ticketing as unknown as Prisma.InputJsonValue;
    const row = await this.prisma.monitorNotifyPolicy.upsert({ where: { scopeKey }, create: { scopeKey, customerId, levels, ticketing, updatedById: a.userId }, update: { levels, ticketing, updatedById: a.userId } });
    this.mon.forgetPolicies();
    // Open alerts the sweep already looked at were parked until their next
    // level fell due — an hour out when there was no policy. Without this, an
    // alert raised before the policy existed waits that hour to be announced.
    // The escalation claim in notifyOne keeps a re-check from sending twice.
    await this.prisma.monitorAlert.updateMany({
      where: { state: 'OPEN', suppressed: false, nextCheckAt: { gt: new Date() }, ...(customerId ? { customerId } : {}) },
      data: { nextCheckAt: new Date() },
    });
    await this.audit.log({
      action: 'MONITOR_NOTIFY_POLICY_CHANGED', customerId: customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_notify_policy', resourceId: row.id,
      // Hosts only: a webhook URL's path is often its secret.
      meta: { scope: scopeKey, levels: d.data.levels.map((l) => ({ afterMinutes: l.afterMinutes, minSeverity: l.minSeverity, destinations: l.destinations.map((x) => (isEmailDestination(x) ? `${x.label} → email ${book.get(x.recipientId)?.address ?? x.recipientId}` : `${x.label} → ${this.maskUrl(x.url)}`)) })), ticketing: d.data.ticketing },
    });
    return this.getPolicy(a, customerId);
  }

  // ── Automatic PSA tickets (0.55) ──────────────────────────────────────────

  /**
   * The rule at the platform layer and at one business. Who may change it is
   * who may change who is notified (mayManageNotifications): a ticket carries
   * the alert and the computer's name to the PSA, as a notification does.
   */
  async getTicketPolicy(a: ActorContext, businessId?: string | null) {
    const scope = this.configScope(a, businessId);
    const [g, b] = await Promise.all([
      this.prisma.monitorTicketPolicy.findUnique({ where: { scopeKey: 'global' } }),
      scope ? this.prisma.monitorTicketPolicy.findUnique({ where: { scopeKey: `b:${scope}` } }) : null,
    ]);
    const mayBusiness = !!scope && (() => { try { this.assertPolicy(a, scope); return true; } catch { return false; } })();
    const show = (p: typeof g) => p && { scopeKey: p.scopeKey, enabled: p.enabled, minSeverity: p.minSeverity, kinds: p.kinds, enabledAt: p.enabledAt, updatedAt: p.updatedAt };
    return {
      global: show(g), business: show(b), effective: b ? 'business' : g ? 'global' : 'none',
      may: { global: this.isMsp(a), business: mayBusiness },
      kinds: MONITOR_KINDS, severities: SEVERITIES,
      limits: { perBusinessPerHour: AUTO_TICKET.perBusinessPerHour, maxAttempts: AUTO_TICKET.maxAttempts, backoffMinutes: AUTO_TICKET.backoffMinutes },
    };
  }

  /** The controller has already asked for fresh authentication (monitoring.autoticket). */
  async putTicketPolicy(a: ActorContext, raw: unknown) {
    const d = TicketPolicyInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    if (d.data.scope === 'global' && d.data.businessId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'The platform rule names no customer.' });
    const customerId = d.data.scope === 'business' ? (d.data.businessId ?? a.businessId) : null;
    if (d.data.scope === 'business' && !customerId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
    if (customerId) {
      const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true } });
      if (!c) throw new NotFoundException('Business not found');
    }
    this.assertPolicy(a, customerId);
    const scopeKey = customerId ? `b:${customerId}` : 'global';
    const cur = await this.prisma.monitorTicketPolicy.findUnique({ where: { scopeKey } });
    const kinds = [...new Set(d.data.kinds)].sort();
    // Switching on starts the clock: alerts first seen before it are never ticketed.
    const enabledAt = d.data.enabled ? (cur?.enabled && cur.enabledAt ? cur.enabledAt : new Date()) : null;
    const data = { enabled: d.data.enabled, minSeverity: d.data.minSeverity, kinds, enabledAt, updatedById: a.userId };
    const row = await this.prisma.monitorTicketPolicy.upsert({ where: { scopeKey }, create: { scopeKey, customerId, ...data }, update: data });
    const pub = (p: { enabled: boolean; minSeverity: string; kinds: string[] } | null) => p && { enabled: p.enabled, minSeverity: p.minSeverity, kinds: p.kinds };
    await this.audit.logOrFail({
      action: 'MONITOR_TICKET_POLICY_CHANGED', customerId: customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_ticket_policy', resourceId: row.id,
      meta: { scope: scopeKey, before: pub(cur), after: pub(row) },
    });
    return this.getTicketPolicy(a, customerId);
  }

  /** Remove a business's own rule (the platform rule applies to it again), or the platform rule. Fresh authentication, as putTicketPolicy. */
  async removeTicketPolicy(a: ActorContext, scope: 'global' | 'business', businessId?: string | null) {
    const customerId = scope === 'business' ? (businessId ?? a.businessId ?? null) : null;
    if (scope === 'business' && !customerId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
    this.assertPolicy(a, customerId);
    const cur = await this.prisma.monitorTicketPolicy.findUnique({ where: { scopeKey: customerId ? `b:${customerId}` : 'global' } });
    if (!cur) throw new NotFoundException('No rule is set here');
    await this.prisma.monitorTicketPolicy.delete({ where: { id: cur.id } });
    await this.audit.logOrFail({
      action: 'MONITOR_TICKET_POLICY_CHANGED', customerId: customerId ?? undefined, actorId: a.userId, actorIp: a.ip, resource: 'monitor_ticket_policy', resourceId: cur.id,
      meta: { scope: cur.scopeKey, before: { enabled: cur.enabled, minSeverity: cur.minSeverity, kinds: cur.kinds }, after: null },
    });
    return { removed: true };
  }

  /**
   * A business's destinations must be public HTTPS hosts: no IP literals, no
   * localhost, no internal names. The MSP's global policy may also use plain
   * http to loopback (a local relay), like every other peer URL.
   */
  private checkDestination(raw: string, global: boolean) {
    let u: URL;
    try { u = validatePeerUrl(raw, 'destination'); } catch (e) { throw new BadRequestException({ code: 'INVALID_DESTINATION', message: (e as Error).message }); }
    if (global) return;
    const h = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (u.protocol !== 'https:' || isIP(h) || h === 'localhost' || !h.includes('.') || /\.(local|internal|lan|home|corp|localdomain|localhost)$/.test(h)) {
      throw new BadRequestException({ code: 'INVALID_DESTINATION', message: 'A customer notification destination must be an https URL on a public host name.' });
    }
  }

  // ── One computer ──────────────────────────────────────────────────────────

  async endpointView(a: ActorContext, endpointId: string) {
    const ep = await this.acl.assertEndpointInScope(a, endpointId, CAP.COMPUTERS_VIEW);
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { id: true, customerId: true, siteId: true, accessMode: true, inventory: { select: { monitorReport: true, monitorReportedAt: true, software: true, softwareCount: true, collectedAt: true } } } });
    if (!full || !(await this.acl.canReachEndpoint(a, full, undefined, CAP.COMPUTERS_VIEW))) throw new NotFoundException('Computer not found');
    const { rules, scopes } = await this.mon.resolveFor(full);
    // Names for the scopes a rule came from or beat, so the page can say
    // "set for group Kiosks (priority 2), ahead of group Tills (priority 5)".
    const named = await this.scopeNames(scopes);
    let alerts: ReturnType<MonitoringAdminService['view']>[] | null;
    try {
      const rows = await this.prisma.monitorAlert.findMany({ where: { AND: [this.alertWhere(a, full.customerId), { endpointId: ep.id }] }, include: VIEW_INCLUDE, orderBy: { lastSeenAt: 'desc' }, take: 50 });
      const links = await this.ticketLinks(rows);
      alerts = rows.map((r) => this.view(r, links.get(r.id)));
    } catch { alerts = null; }
    const changes = await this.prisma.endpointChange.findMany({ where: { endpointId: ep.id }, orderBy: { detectedAt: 'desc' }, take: 100 });
    return {
      scopes, scopeNames: named,
      rules: rules.map((r) => ({ key: r.key, kind: r.kind, name: r.name, severity: r.severity, params: r.params, inheritedFrom: r.inheritedFrom, priority: r.priority ?? null, overrides: r.overrides, outranked: r.outranked, id: r.id })),
      report: full.inventory?.monitorReport ?? null, reportedAt: full.inventory?.monitorReportedAt ?? null,
      alerts, changes, software: full.inventory?.software ?? null, softwareCount: full.inventory?.softwareCount ?? null, inventoryAt: full.inventory?.collectedAt ?? null,
    };
  }

  private async scopeNames(scopes: string[]): Promise<Record<string, string>> {
    const ids = (p: string) => scopes.filter((k) => k.startsWith(`${p}:`)).map((k) => k.slice(2));
    const [b, s, g] = await Promise.all([
      this.prisma.customer.findMany({ where: { id: { in: ids('b') } }, select: { id: true, name: true } }),
      this.prisma.site.findMany({ where: { id: { in: ids('s') } }, select: { id: true, name: true } }),
      this.prisma.endpointGroup.findMany({ where: { id: { in: ids('g') } }, select: { id: true, name: true } }),
    ]);
    return {
      global: 'Global', ...Object.fromEntries(b.map((x) => [`b:${x.id}`, `business ${x.name}`])),
      ...Object.fromEntries(s.map((x) => [`s:${x.id}`, `site ${x.name}`])), ...Object.fromEntries(g.map((x) => [`g:${x.id}`, `group ${x.name}`])),
      ...Object.fromEntries(scopes.filter((k) => k.startsWith('e:')).map((k) => [k, 'this computer'])),
    };
  }

  /** For the preview on the rules page: what one computer would actually run. */
  async effectiveFor(a: ActorContext, endpointId: string) {
    const v = await this.endpointView(a, endpointId);
    return { scopes: v.scopes, scopeNames: v.scopeNames, rules: v.rules };
  }
}


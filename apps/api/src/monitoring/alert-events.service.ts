import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { Alert, AlertEvent, AlertEventR5, AlertTicketLink, AlertTicketLinkR9, CONTRACT, type ALERT_EVENT_TYPES } from '../integration/contract';
import { TICKET_STATE_FUTURE_SKEW_MS, ticketStateOffered } from '../integration/ticket-state';
import { R5_ONLY_KINDS, revision5Kind, revision5Offered, toContractAlertR5 } from '../integration/revision5';
import { loadTrust, type Peer } from '../integration/peers';
import { signAlertEvent } from '../integration/signer';
import { E, IntegrationError } from '../integration/errors';
import { patchSummaryFor } from '../patching/summary-db';
import { redactedPatchSummary } from '../patching/summary';
import { ConnectAlertBridge, legacyMayRaise } from '../connect/connect-clientst0r';
import { connectEnabled } from '../connect/connect-env';

type AlertEventType = (typeof ALERT_EVENT_TYPES)[number];

/** 0.292 (§298): how long the sweep leaves a new intent to the flush that follows its commit. */
export const FLUSH_GRACE_MS = 30_000;

const INCLUDE = {
  endpoint: { select: { name: true } },
  site: { select: { name: true } },
  // 0.286 (§293): the parent's kind, so outage_alert_id names only a site outage (the contract's meaning).
  parent: { select: { kind: true } },
} as const;
type Row = Prisma.MonitorAlertGetPayload<{ include: typeof INCLUDE }>;

/** The contract's view of an alert. Only sanitised, rem0te-built fields. */
export function toContractAlert(a: Row, patchSummary: ReturnType<typeof redactedPatchSummary> | null = null) {
  return {
    alert_id: a.id,
    monitor: a.ruleKey.slice(0, 64),
    kind: a.kind as never,
    severity: a.severity.toLowerCase() as 'info' | 'warning' | 'critical',
    state: a.state.toLowerCase() as 'open' | 'acknowledged' | 'resolved',
    title: a.title.slice(0, 300),
    rem0te_endpoint_id: a.endpointId,
    computer_name: a.endpoint?.name?.slice(0, 128) ?? null,
    site_name: a.site?.name?.slice(0, 128) ?? null,
    first_seen_at: a.firstSeenAt.toISOString(),
    last_seen_at: a.lastSeenAt.toISOString(),
    occurrences: a.occurrences,
    resolved_at: a.resolvedAt?.toISOString() ?? null,
    // The contract says "set for a computer alert grouped under a site outage". From 0.286 an offline alert can
    // also be grouped under a network monitor's alert (§293), which the peer is never sent: that is not named.
    outage_alert_id: a.parent?.kind === 'SITE_OUTAGE' ? a.parentId : null,
    ticket: a.ticketId ? { id: a.ticketId, url: a.ticketUrl } : null,
    patch_summary: patchSummary,
  };
}

/** The alert kinds the integration contract carries (integration/contract.ts). */
const CONTRACT_ALERT_KINDS: ReadonlySet<string> = new Set(Alert.shape.kind.options);

/**
 * Monitoring → ClientSt0r (v0.29). Alert events are signed, sequenced per
 * (peer, organization) and stored; the integration worker pushes them to
 * the peer's events URL, and the peer can always recover by polling.
 *
 * The peer sees an alert only once an `alert.raised` was emitted to it,
 * which happens only when the business's notification policy turns
 * ticketing on and the alert meets its severity floor. Every later route
 * (poll, read, link a ticket) is scoped to alerts the peer was told about,
 * for organizations mapped to it now.
 */
@Injectable()
export class AlertEventsService {
  private readonly logger = new Logger('AlertEvents');
  /** 0.274 (§277): the Agit8or Connect path (rem0te-clientst0r/1), asked first; with no business switched it always answers `legacy`. */
  private readonly connect: ConnectAlertBridge;
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) { this.connect = new ConnectAlertBridge(prisma); }

  /**
   * Record, INSIDE the caller's transaction, that this alert change owes an
   * event (0.292, §298, closing §288's crash window). Every alert change that
   * owes ClientSt0r an event calls this with the transaction that makes the
   * change, so the change and the record of the event it owes commit together
   * or not at all: a process that dies after the commit leaves the intent for
   * the monitoring sweep (retryOwed), and one that dies before it leaves
   * neither. A failure here fails the transaction, and so the change.
   *
   * What is recorded: an `AlertEventIntent` (an alert and an event type, no
   * body), only when an event can be owed. With Agit8or Connect off, that is
   * what emit asked before 0.292: a ticket-rmm-v1 trust file, the alert in a
   * business and of a contract kind, a trusted organization mapping, and for
   * `updated` and `resolved` a `raised` already written or still owed. With
   * Connect on, the path is decided when the event is delivered (drain asks
   * Connect first, as emit did), so the intent is always recorded for an
   * alert in a business. Called after the change, with the alert as the
   * transaction now sees it.
   *
   * The intent's first attempt is deferred by FLUSH_GRACE_MS: flush() right
   * after the commit delivers it, and the sweep takes it only if that did not
   * happen (the process died, or the write failed), so the two do not race.
   */
  async owe(tx: Prisma.TransactionClient, alertId: string, type: AlertEventType): Promise<boolean> {
    const a = await tx.monitorAlert.findUnique({ where: { id: alertId }, select: { customerId: true, kind: true } });
    if (!a?.customerId) return false;
    if (!connectEnabled()) {
      const trust = loadTrust();
      if (!trust) return false;
      // 0.36: the contract names the alert kinds it carries; one it does not (AGENT_SILENT) is not sent at all.
      // 0.294 (§301): except a kind only PROPOSED revision 5 carries (P13/P26), while this server's switch names
      // alert_events_r5 (P19), and then only to a peer that declares revision 5 and lists the feature (deliver).
      if (!CONTRACT_ALERT_KINDS.has(a.kind) && !revision5Kind(a.kind)) return false;
      const maps = (await tx.integrationOrgMapping.findMany({ where: { customerId: a.customerId, revokedAt: null }, select: { peerId: true } })).filter((m) => trust.peers.has(m.peerId));
      if (!maps.length) return false;
      // Only `raised` starts a peer's story; a later event is owed only when one was told (or is still owed).
      if (type !== 'alert.raised' && !(await tx.integrationAlertEvent.findFirst({ where: { alertId, type: 'alert.raised' }, select: { id: true } }))
        && !(await tx.alertEventIntent.findFirst({ where: { alertId }, select: { id: true } }))) return false;
    }
    await tx.alertEventIntent.create({ data: { alertId, type, nextAttemptAt: new Date(Date.now() + FLUSH_GRACE_MS) }, select: { id: true } });
    return true;
  }

  /**
   * After the transaction that called owe() has committed: deliver what this
   * alert owes, oldest first (drain). Never throws; whatever is still owed is
   * the monitoring sweep's. Returns the number of events written.
   */
  async flush(alertId: string): Promise<number> {
    try {
      return await this.drain(alertId);
    } catch (e) {
      this.logger.warn(`alert events for ${alertId} left for the sweep: ${(e as Error).message.split('\n')[0]}`);
      return 0;
    }
  }

  /**
   * The monitoring sweep's step (§288): every alert with an event owed and
   * due, oldest first. Bounded per pass; what is left is next pass's.
   */
  async retryOwed(now = new Date()) {
    const due = await this.prisma.alertEventIntent.findMany({ where: { nextAttemptAt: { lte: now } }, orderBy: { id: 'asc' }, take: 200, select: { alertId: true } });
    let written = 0;
    for (const alertId of [...new Set(due.map((d) => d.alertId))].slice(0, 50)) written += await this.drain(alertId);
    return written;
  }

  /** One alert's owed events in the order they were owed; stops at the first that is still owed, so none overtakes an older one. */
  private async drain(alertId: string) {
    const owed = await this.prisma.alertEventIntent.findMany({ where: { alertId }, orderBy: { id: 'asc' }, take: 20 });
    let written = 0;
    for (const o of owed) {
      // 0.274 (§277): one path per alert for its whole life. An alert raised over Agit8or Connect (a business an
      // administrator switched, a kind rem0te-clientst0r/1 carries) is never sent over ticket-rmm-v1 as well; every
      // other alert goes on exactly as before. 0.292 (§298): asked here, when the owed event is delivered, so an
      // intent left by a process that died is routed the same way as one delivered at once.
      let path: 'connect' | 'legacy' = 'legacy';
      try {
        path = await this.connect.emit(alertId, o.type as AlertEventType);
      } catch (e) {
        // Connect's own failure never blocks ticket-rmm-v1; its guard in deliver still refuses an alert pinned to Connect.
        this.logger.warn(`alert ${o.type} for ${alertId} over Agit8or Connect: ${(e as Error).name}`);
      }
      if (path === 'connect') { await this.prisma.alertEventIntent.deleteMany({ where: { id: o.id } }); continue; }
      const r = await this.deliver(alertId, o.type as AlertEventType, o.id);
      written += r.written;
      if (r.failed) {
        const attempts = o.attempts + 1;
        await this.prisma.alertEventIntent.updateMany({
          where: { id: o.id },
          data: { attempts, nextAttemptAt: new Date(Date.now() + Math.min(3_600_000, 2000 * 2 ** Math.min(attempts, 20))), lastError: r.failed.slice(0, 200) },
        });
        this.logger.warn(`alert event ${o.type} for ${alertId} is still owed (attempt ${attempts}): ${r.failed.slice(0, 200)}`);
        break;
      }
      await this.prisma.alertEventIntent.deleteMany({ where: { id: o.id } });
    }
    return written;
  }

  /**
   * Write one owed event for every organization that should have it and does
   * not yet. From 0.292 there is always an intent (owe() runs inside the
   * alert change's transaction, and a failure there fails the change), so the
   * 0.281 fallback with no intent is gone.
   */
  private async deliver(alertId: string, type: AlertEventType, intentId: bigint): Promise<{ written: number; failed: string | null }> {
    const trust = loadTrust();
    if (!trust) return { written: 0, failed: null };
    const a = await this.prisma.monitorAlert.findUnique({ where: { id: alertId }, include: INCLUDE });
    if (!a?.customerId || !(CONTRACT_ALERT_KINDS.has(a.kind) || revision5Kind(a.kind))) return { written: 0, failed: null };
    // 0.294 (§301): a revision 5 kind is written on its own sequence, and only for a revision 5 peer.
    const r5 = !CONTRACT_ALERT_KINDS.has(a.kind);
    const maps = await this.prisma.integrationOrgMapping.findMany({ where: { customerId: a.customerId, revokedAt: null } });
    const patch = await this.patchFor(a);
    let n = 0;
    let failed: string | null = null;
    for (const m of maps) {
      if (!trust.peers.has(m.peerId)) continue;
      if (await this.prisma.integrationAlertEvent.findFirst({ where: { intentId, peerId: m.peerId, externalOrgId: m.externalOrgId }, select: { id: true } })) continue;
      const had = await this.prisma.integrationAlertEvent.findFirst({ where: { alertId, peerId: m.peerId, externalOrgId: m.externalOrgId, type: 'alert.raised' }, select: { id: true } });
      if (type === 'alert.raised' ? had : !had) continue;
      if (r5) {
        // An older peer sees nothing, not even a gap. A document that could not be read is not a "no": the event stays owed.
        const offered = await revision5Offered(trust.peers.get(m.peerId)!);
        if (offered === 'no') continue;
        if (offered === 'unknown') { failed = `${m.peerId}/${m.externalOrgId}: revision 5 capabilities unavailable`; continue; }
      }
      try {
        const wrote = await this.prisma.$transaction(async (tx) => {
          // 0.274 (§277): under the business's route lock, never raise here an alert already raised over Agit8or Connect.
          if (type === 'alert.raised' && !(await legacyMayRaise(tx, m.customerId, alertId))) return false;
          const sequence = r5
            ? (await tx.integrationOrgMapping.update({ where: { id: m.id }, data: { lastAlertR5Sequence: { increment: 1 } }, select: { lastAlertR5Sequence: true } })).lastAlertR5Sequence
            : (await tx.integrationOrgMapping.update({ where: { id: m.id }, data: { lastAlertSequence: { increment: 1 } }, select: { lastAlertSequence: true } })).lastAlertSequence;
          const view = toContractAlert(a, patch);
          const ev = {
            contract: CONTRACT, event_id: randomUUID(), sequence, type,
            occurred_at: new Date().toISOString(), peer_id: m.peerId, organization_id: m.externalOrgId, alert: r5 ? toContractAlertR5(view, a) : view,
          } as AlertEvent | AlertEventR5;
          // never sign something the contract (or, at revision 5, the proposed schema) would refuse
          if (r5) AlertEventR5.parse(ev); else AlertEvent.parse(ev);
          const sig = signAlertEvent(ev);
          await tx.integrationAlertEvent.create({
            data: { id: ev.event_id, revision: r5 ? 5 : 3, peerId: m.peerId, externalOrgId: m.externalOrgId, sequence: ev.sequence, alertId, type, body: ev as unknown as Prisma.InputJsonValue, signature: sig.sig, keyId: sig.kid, intentId },
          });
          return true;
        });
        if (wrote) n++;
      } catch (e) {
        // §288: another sweeper wrote this organization's event for this intent first; it is not owed twice.
        if ((e as { code?: string }).code === 'P2002' && await this.prisma.integrationAlertEvent.findFirst({ where: { intentId, peerId: m.peerId, externalOrgId: m.externalOrgId }, select: { id: true } })) continue;
        // The cause is a driver's last line (Prisma's message opens with a code frame).
        const why = String((e as Error).message ?? e).split('\n').map((x) => x.trim()).filter(Boolean).at(-1) ?? 'error';
        failed = `${m.peerId}/${m.externalOrgId}: ${why}`.slice(0, 200);
        this.logger.warn(`alert event ${type} for ${alertId} → ${failed}`);
      }
    }
    if (n) await this.prisma.monitorAlertEvent.create({ data: { alertId, type: 'ticket_event', detail: { event: type, organizations: n } } }).catch(() => undefined);
    return { written: n, failed };
  }

  /**
   * 0.295 (§302, P27): the peer's ticket state, as a view. Written only on the
   * alert's own link (same peer, same ticket), and only when it is newer than
   * the state held (a compare-and-set on ticketStateAt): an older state_at
   * changes nothing. It writes the two ticket-state columns and nothing else —
   * never the alert's state, acknowledgement or resolution — and sends no event.
   */
  private async recordTicketState(peer: Peer, m: { tenantId: string; customerId: string; externalOrgId: string }, alertId: string, ticketId: string, s: { ticketState: string; ticketStateAt: Date }) {
    const w = await this.prisma.monitorAlert.updateMany({
      where: { id: alertId, ticketPeerId: peer.id, ticketId, OR: [{ ticketStateAt: null }, { ticketStateAt: { lt: s.ticketStateAt } }] },
      data: { ticketState: s.ticketState, ticketStateAt: s.ticketStateAt },
    });
    if (w.count !== 1) return false;
    await this.prisma.monitorAlertEvent.create({ data: { alertId, type: 'ticket_state', detail: { peer: peer.id, organization: m.externalOrgId, ticketId, ticketState: s.ticketState, stateAt: s.ticketStateAt.toISOString() } } });
    return true;
  }

  /** The redacted patch summary a REBOOT_PENDING computer alert carries (contract revision 2). */
  private async patchFor(a: Row) {
    if (a.kind !== 'REBOOT_PENDING' || !a.endpointId) return null;
    return redactedPatchSummary(await patchSummaryFor(this.prisma, a.endpointId));
  }

  private async mapping(peer: Peer, org: string | undefined) {
    if (!org || !/^[A-Za-z0-9._:@-]{1,128}$/.test(org)) throw E.invalid('organization_id is required');
    const m = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: peer.id, externalOrgId: org } } });
    if (!m || m.revokedAt) throw E.forbidden('Organization is not mapped');
    return m;
  }

  /** An alert this peer was told about for this organization; NOT_FOUND otherwise. */
  private async scoped(peer: Peer, org: string, alertId: string) {
    const m = await this.mapping(peer, org);
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(alertId)) throw new IntegrationError(404, 'NOT_FOUND', 'No such alert');
    const told = await this.prisma.integrationAlertEvent.findFirst({ where: { alertId, peerId: peer.id, externalOrgId: org }, select: { id: true } });
    const a = told ? await this.prisma.monitorAlert.findFirst({ where: { id: alertId, customerId: m.customerId }, include: INCLUDE }) : null;
    if (!a) throw new IntegrationError(404, 'NOT_FOUND', 'No such alert');
    // 0.294 (§301): a revision 5 kind only while this peer is a revision 5 peer; otherwise the same 404.
    if (R5_ONLY_KINDS.has(a.kind) && (await revision5Offered(peer)) !== 'yes') throw new IntegrationError(404, 'NOT_FOUND', 'No such alert');
    return { m, a };
  }

  /**
   * Gap fill. Revision 3 (the default) reads revision 3 events only, so a
   * revision 5 event is never in it and its sequence has no gap (P13's rule).
   * `revision=5` (0.294, §301) reads the revision 5 sequence, and only for a
   * peer that is a revision 5 peer now; for any other it is the same 404 as a
   * route that does not exist.
   */
  async poll(peer: Peer, org: string | undefined, after: number, revision: 3 | 5 = 3) {
    const m = await this.mapping(peer, org);
    if (revision === 5 && (await revision5Offered(peer)) !== 'yes') throw new IntegrationError(404, 'NOT_FOUND', 'Not found');
    const rows = await this.prisma.integrationAlertEvent.findMany({
      where: { peerId: peer.id, externalOrgId: m.externalOrgId, revision, sequence: { gt: Math.max(0, after) } }, orderBy: { sequence: 'asc' }, take: 100,
    });
    return {
      organization_id: m.externalOrgId,
      ...(revision === 5 ? { revision: 5 as const } : {}),
      last_sequence: revision === 5 ? m.lastAlertR5Sequence : m.lastAlertSequence,
      events: rows.map((r) => ({ alert_event: r.body, signature: { alg: 'Ed25519', kid: r.keyId, sig: r.signature } })),
    };
  }

  /** The view a peer reads: revision 3's, or for a revision 5 kind (only reachable by a revision 5 peer, scoped) P26's. */
  private async view(a: Row) {
    const v = toContractAlert(a, await this.patchFor(a));
    return R5_ONLY_KINDS.has(a.kind) ? toContractAlertR5(v, a) : v;
  }

  async get(peer: Peer, org: string | undefined, alertId: string) {
    const { a } = await this.scoped(peer, org ?? '', alertId);
    return this.view(a);
  }

  /**
   * ClientSt0r says which ticket it opened. Idempotent for the same ticket;
   * a different ticket is a conflict — re-linking is a human decision made
   * in rem0te, not something a peer can overwrite.
   */
  async linkTicket(peer: Peer, alertId: string, raw: unknown) {
    // 0.295 (§302, PROPOSED P27): an optional ticket_state is accepted only while this server's switch names
    // ticket_state_v1 AND the peer's signed capabilities list it (P19); otherwise the body is revision 3's, strict,
    // and a ticket_state field is refused as before. A ticket state is a view: it never acknowledges, resolves or
    // suppresses the alert, and no alert event follows it.
    const withState = await ticketStateOffered(peer);
    const p = (withState ? AlertTicketLinkR9 : AlertTicketLink).safeParse(raw);
    if (!p.success) throw E.invalid(p.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 300));
    const body = p.data as { organization_id: string; ticket_id: string; ticket_url: string | null; ticket_state?: string; state_at?: string };
    const state = withState && body.ticket_state && body.state_at ? { ticketState: body.ticket_state, ticketStateAt: new Date(body.state_at) } : null;
    if (state && state.ticketStateAt.getTime() > Date.now() + TICKET_STATE_FUTURE_SKEW_MS) throw E.invalid('state_at: in the future');
    const { a, m } = await this.scoped(peer, body.organization_id, alertId);
    if (a.ticketId) {
      if (a.ticketId === body.ticket_id && a.ticketPeerId === peer.id) {
        if (state) await this.recordTicketState(peer, m, a.id, body.ticket_id, state);
        const now = state ? (await this.prisma.monitorAlert.findUnique({ where: { id: a.id }, include: INCLUDE }))! : a;
        return { replayed: true, alert: await this.view(now) };
      }
      throw new IntegrationError(409, 'TICKET_ALREADY_LINKED', 'This alert is already linked to a different ticket');
    }
    // 0.292 (§298): the link, its timeline row and the event it owes are one transaction.
    await this.prisma.$transaction(async (tx) => {
      const r = await tx.monitorAlert.updateMany({
        where: { id: a.id, ticketId: null },
        data: { ticketPeerId: peer.id, ticketId: body.ticket_id, ticketUrl: body.ticket_url, ticketLinkedAt: new Date(), ...(state ?? {}) },
      });
      if (!r.count) throw new IntegrationError(409, 'TICKET_ALREADY_LINKED', 'This alert is already linked to a different ticket');
      await tx.monitorAlertEvent.create({ data: { alertId: a.id, type: 'ticket_linked', detail: { peer: peer.id, organization: m.externalOrgId, ticketId: body.ticket_id, ...(state ? { ticketState: state.ticketState, stateAt: state.ticketStateAt.toISOString() } : {}) } } });
      await this.owe(tx, a.id, 'alert.updated');
    });
    await this.audit.log({
      action: 'MONITOR_ALERT_TICKET_LINKED', tenantId: m.tenantId, customerId: m.customerId, resource: 'monitor_alert', resourceId: a.id,
      meta: { peer: peer.id, organization: m.externalOrgId, ticketId: body.ticket_id },
    });
    await this.flush(a.id);
    const fresh = await this.prisma.monitorAlert.findUnique({ where: { id: a.id }, include: INCLUDE });
    return { replayed: false, alert: await this.view(fresh!) };
  }
}

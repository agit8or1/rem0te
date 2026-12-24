import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { Alert, AlertEvent, AlertTicketLink, CONTRACT, type ALERT_EVENT_TYPES } from '../integration/contract';
import { loadTrust, type Peer } from '../integration/peers';
import { signAlertEvent } from '../integration/signer';
import { E, IntegrationError } from '../integration/errors';
import { patchSummaryFor } from '../patching/summary-db';
import { redactedPatchSummary } from '../patching/summary';
import { ConnectAlertBridge, legacyMayRaise } from '../connect/connect-clientst0r';

type AlertEventType = (typeof ALERT_EVENT_TYPES)[number];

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
   * Append an event for every live organization mapping of the alert's
   * business. `alert.raised` is emitted once per peer; `updated` and
   * `resolved` only to peers that already had `raised`.
   *
   * 0.281 (§288, cs.alert-events-durable-emit): durable. Before anything is
   * signed, the event is recorded as owed (AlertEventIntent). Each
   * organization's event is written in its own transaction carrying the
   * intent's id, which the database allows once per intent and organization;
   * once every organization has its event the intent is deleted. A write that
   * fails (until 0.281 it was only logged, and that event was lost) leaves
   * the intent owed, and the monitoring sweep retries it (retryOwed), the
   * alert's owed events oldest first, with backoff. A retry, or two sweepers
   * at once, can never write an organization a second event for one intent.
   */
  async emit(alertId: string, type: AlertEventType) {
    // 0.274 (§277): one path per alert for its whole life. An alert raised over Agit8or Connect (a business an
    // administrator switched, a kind rem0te-clientst0r/1 carries) is never sent over ticket-rmm-v1 as well; every
    // other alert goes on exactly as before. Called for a raise only after the maintenance-window check (§17).
    try {
      if ((await this.connect.emit(alertId, type)) === 'connect') return 0;
    } catch (e) {
      // Connect's own failure never blocks ticket-rmm-v1; its guard below still refuses an alert pinned to Connect.
      this.logger.warn(`alert ${type} for ${alertId} over Agit8or Connect: ${(e as Error).name}`);
    }
    const trust = loadTrust();
    if (!trust) return 0;
    const a = await this.prisma.monitorAlert.findUnique({ where: { id: alertId }, include: INCLUDE });
    if (!a?.customerId) return 0;
    // 0.36: the contract names the alert kinds it carries. One it does not
    // (AGENT_SILENT) is not sent at all, rather than failing AlertEvent.parse
    // per peer; carrying it is a contract revision agreed with ClientSt0r.
    if (!CONTRACT_ALERT_KINDS.has(a.kind)) return 0;
    const maps = (await this.prisma.integrationOrgMapping.findMany({ where: { customerId: a.customerId, revokedAt: null } })).filter((m) => trust.peers.has(m.peerId));
    if (!maps.length) return 0;
    // Only `raised` starts a peer's story; a later event is owed only when one was told (or is still owed).
    if (type !== 'alert.raised' && !(await this.prisma.integrationAlertEvent.findFirst({ where: { alertId, type: 'alert.raised' }, select: { id: true } }))
      && !(await this.prisma.alertEventIntent.findFirst({ where: { alertId }, select: { id: true } }))) return 0;
    let owed: { id: bigint } | null = null;
    try {
      owed = await this.prisma.alertEventIntent.create({ data: { alertId, type }, select: { id: true } });
    } catch (e) {
      // Nothing could be recorded: try once as before 0.281, with nothing to retry it.
      this.logger.warn(`alert event ${type} for ${alertId}: could not be recorded as owed: ${(e as Error).message}`);
    }
    if (!owed) return (await this.deliver(alertId, type, null)).written;
    return this.drain(alertId);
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
   * not yet. `intentId` null is the fallback when nothing could be recorded.
   */
  private async deliver(alertId: string, type: AlertEventType, intentId: bigint | null): Promise<{ written: number; failed: string | null }> {
    const trust = loadTrust();
    if (!trust) return { written: 0, failed: null };
    const a = await this.prisma.monitorAlert.findUnique({ where: { id: alertId }, include: INCLUDE });
    if (!a?.customerId || !CONTRACT_ALERT_KINDS.has(a.kind)) return { written: 0, failed: null };
    const maps = await this.prisma.integrationOrgMapping.findMany({ where: { customerId: a.customerId, revokedAt: null } });
    const patch = await this.patchFor(a);
    let n = 0;
    let failed: string | null = null;
    for (const m of maps) {
      if (!trust.peers.has(m.peerId)) continue;
      if (intentId !== null && await this.prisma.integrationAlertEvent.findFirst({ where: { intentId, peerId: m.peerId, externalOrgId: m.externalOrgId }, select: { id: true } })) continue;
      const had = await this.prisma.integrationAlertEvent.findFirst({ where: { alertId, peerId: m.peerId, externalOrgId: m.externalOrgId, type: 'alert.raised' }, select: { id: true } });
      if (type === 'alert.raised' ? had : !had) continue;
      try {
        const wrote = await this.prisma.$transaction(async (tx) => {
          // 0.274 (§277): under the business's route lock, never raise here an alert already raised over Agit8or Connect.
          if (type === 'alert.raised' && !(await legacyMayRaise(tx, m.customerId, alertId))) return false;
          const seq = await tx.integrationOrgMapping.update({ where: { id: m.id }, data: { lastAlertSequence: { increment: 1 } }, select: { lastAlertSequence: true } });
          const ev: AlertEvent = {
            contract: CONTRACT, event_id: randomUUID(), sequence: seq.lastAlertSequence, type,
            occurred_at: new Date().toISOString(), peer_id: m.peerId, organization_id: m.externalOrgId, alert: toContractAlert(a, patch),
          };
          AlertEvent.parse(ev); // never sign something the contract would refuse
          const sig = signAlertEvent(ev);
          await tx.integrationAlertEvent.create({
            data: { id: ev.event_id, peerId: m.peerId, externalOrgId: m.externalOrgId, sequence: ev.sequence, alertId, type, body: ev as unknown as Prisma.InputJsonValue, signature: sig.sig, keyId: sig.kid, intentId },
          });
          return true;
        });
        if (wrote) n++;
      } catch (e) {
        // §288: another sweeper wrote this organization's event for this intent first; it is not owed twice.
        if ((e as { code?: string }).code === 'P2002' && intentId !== null && await this.prisma.integrationAlertEvent.findFirst({ where: { intentId, peerId: m.peerId, externalOrgId: m.externalOrgId }, select: { id: true } })) continue;
        // The cause is a driver's last line (Prisma's message opens with a code frame).
        const why = String((e as Error).message ?? e).split('\n').map((x) => x.trim()).filter(Boolean).at(-1) ?? 'error';
        failed = `${m.peerId}/${m.externalOrgId}: ${why}`.slice(0, 200);
        this.logger.warn(`alert event ${type} for ${alertId} → ${failed}`);
      }
    }
    if (n) await this.prisma.monitorAlertEvent.create({ data: { alertId, type: 'ticket_event', detail: { event: type, organizations: n } } }).catch(() => undefined);
    return { written: n, failed };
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
    return { m, a };
  }

  async poll(peer: Peer, org: string | undefined, after: number) {
    const m = await this.mapping(peer, org);
    const rows = await this.prisma.integrationAlertEvent.findMany({
      where: { peerId: peer.id, externalOrgId: m.externalOrgId, sequence: { gt: Math.max(0, after) } }, orderBy: { sequence: 'asc' }, take: 100,
    });
    return {
      organization_id: m.externalOrgId,
      last_sequence: m.lastAlertSequence,
      events: rows.map((r) => ({ alert_event: r.body, signature: { alg: 'Ed25519', kid: r.keyId, sig: r.signature } })),
    };
  }

  async get(peer: Peer, org: string | undefined, alertId: string) {
    const { a } = await this.scoped(peer, org ?? '', alertId);
    return toContractAlert(a, await this.patchFor(a));
  }

  /**
   * ClientSt0r says which ticket it opened. Idempotent for the same ticket;
   * a different ticket is a conflict — re-linking is a human decision made
   * in rem0te, not something a peer can overwrite.
   */
  async linkTicket(peer: Peer, alertId: string, raw: unknown) {
    const p = AlertTicketLink.safeParse(raw);
    if (!p.success) throw E.invalid(p.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 300));
    const { a, m } = await this.scoped(peer, p.data.organization_id, alertId);
    if (a.ticketId) {
      if (a.ticketId === p.data.ticket_id && a.ticketPeerId === peer.id) return { replayed: true, alert: toContractAlert(a, await this.patchFor(a)) };
      throw new IntegrationError(409, 'TICKET_ALREADY_LINKED', 'This alert is already linked to a different ticket');
    }
    const r = await this.prisma.monitorAlert.updateMany({
      where: { id: a.id, ticketId: null },
      data: { ticketPeerId: peer.id, ticketId: p.data.ticket_id, ticketUrl: p.data.ticket_url, ticketLinkedAt: new Date() },
    });
    if (!r.count) throw new IntegrationError(409, 'TICKET_ALREADY_LINKED', 'This alert is already linked to a different ticket');
    await this.prisma.monitorAlertEvent.create({ data: { alertId: a.id, type: 'ticket_linked', detail: { peer: peer.id, organization: m.externalOrgId, ticketId: p.data.ticket_id } } });
    await this.audit.log({
      action: 'MONITOR_ALERT_TICKET_LINKED', tenantId: m.tenantId, customerId: m.customerId, resource: 'monitor_alert', resourceId: a.id,
      meta: { peer: peer.id, organization: m.externalOrgId, ticketId: p.data.ticket_id },
    });
    await this.emit(a.id, 'alert.updated');
    const fresh = await this.prisma.monitorAlert.findUnique({ where: { id: a.id }, include: INCLUDE });
    return { replayed: false, alert: toContractAlert(fresh!, await this.patchFor(fresh!)) };
  }
}

import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { GroupMembershipService } from '../group-policy/membership.service';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { likeEscape } from '../common/like';
import type { ExportFormat } from '../security-center/security-compliance.service';
import {
  CSV_HEADER, LEVELS, LOGS, MAX_RANGE_DAYS, SEARCH_MAX_DEVICES, SOURCES, SOURCE_LABEL, STORED_STATEMENT,
  auditFilters, csvLine, rowOut, type DeviceRef, type EventRowOut, type EventSearchQuery, type RawEventRow,
} from './query';

/** An ISO 8601 UTC time as the agent and sanitizeEvents write it; anything else is not cast (a bad cast would fail the whole query). */
const ISO_RE = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$';

/**
 * Central event-log search (0.265, mon.event-log-search, §268;
 * docs/event-log-search.md); from 0.316 (§327) it also reads the events
 * collected under a customer's event log collection policy. Reads only: it writes nothing but the audit
 * entry of each search (EVENT_LOG_SEARCHED) and export (REPORT_EXPORTED),
 * and it asks no device for anything.
 *
 * Scope, exactly the device list's, narrowed to the event-log capability:
 *   - `computers:event_logs` (assertCapability), the capability that gates
 *     every event-log read on one device (endpoints.service latestEventLog,
 *     getCommand), so the search never shows a log line the per-device tab
 *     would not;
 *   - a customer filter is assertBusinessInScope (another business's id is
 *     refused);
 *   - the devices are endpointVisibilityWhere for that customer (a Business
 *     User sees only the computers granted to them or company-wide), AND
 *     endpointRestrictionWhere for `computers:event_logs` (a technician sees
 *     only the computers of grants that carry it), AND not archived;
 *   - a group filter names a group of a customer the caller can address,
 *     whose members are computed as policies compute them
 *     (GroupMembershipService), then intersected with the above.
 * The stored rows are then read only for those device ids, in one
 * parameterised query: every value is a bound parameter, the text filter an
 * escaped ILIKE.
 */
@Injectable()
export class EventLogSearchService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly membership: GroupMembershipService,
  ) {}

  /** The visible device ids for this query, refused above SEARCH_MAX_DEVICES. */
  private async deviceIds(actor: ActorContext, q: EventSearchQuery): Promise<{ ids: string[]; customer: { id: string; name: string } | null }> {
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    let customer: { id: string; name: string } | null = null;
    if (q.customerId) {
      const b = await this.acl.assertBusinessInScope(actor, q.customerId);
      customer = { id: b.id, name: b.name };
    }
    const and: Prisma.EndpointWhereInput[] = [
      this.acl.endpointVisibilityWhere(actor, q.customerId),
      this.acl.endpointRestrictionWhere(actor, CAP.COMPUTERS_EVENT_LOGS),
      { status: { not: 'ARCHIVED' } },
    ];
    if (q.siteId) and.push({ siteId: q.siteId });
    if (q.endpointId) and.push({ id: q.endpointId });
    if (q.tag) and.push({ tags: { some: { tag: q.tag } } });
    if (q.groupId) and.push({ id: { in: await this.groupMembers(actor, q) } });
    const rows = await this.prisma.endpoint.findMany({ where: { AND: and }, select: { id: true }, orderBy: { id: 'asc' }, take: SEARCH_MAX_DEVICES + 1 });
    if (rows.length > SEARCH_MAX_DEVICES) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `This search covers more than ${SEARCH_MAX_DEVICES} devices. Pick a customer, site or group and search again.` });
    }
    return { ids: rows.map((r) => r.id), customer };
  }

  /**
   * A group's members now. The group must belong to a customer the caller can
   * address (another's, a pre-0.33 group with no customer and a made-up id are
   * all the same 404). A rule group whose rule cannot be read, or that picks
   * devices by their alerts, matches nothing for a policy and is refused here
   * in words rather than silently returning nothing.
   */
  private async groupMembers(actor: ActorContext, q: EventSearchQuery): Promise<string[]> {
    const scope = this.acl.businessWhere(actor, q.customerId);
    const g = await this.prisma.endpointGroup.findFirst({ where: { id: q.groupId!, ...scope, NOT: { customerId: null } }, select: { id: true, name: true, customerId: true } });
    if (!g?.customerId) throw new NotFoundException('Group not found');
    const snap = await this.membership.snapshot([g.id]);
    const use = snap.groups.get(g.id)?.use;
    if (use === 'reads_alerts' || use === 'unreadable') {
      throw new BadRequestException({ code: 'GROUP_NOT_SEARCHABLE', message: use === 'reads_alerts'
        ? `"${g.name}" picks devices by their alerts, so its members are not computed outside the device list. Search by its customer, site or tag instead.`
        : `"${g.name}" has a rule this server cannot read, so it matches no device. Fix the rule first.` });
    }
    return snap.members(g.id);
  }

  /** The three stored sources as one row set, with every filter applied. Bound parameters only. */
  private rowsSql(ids: string[], q: EventSearchQuery): Prisma.Sql {
    const text = q.text !== null ? `%${likeEscape(q.text)}%` : null;
    const provider = q.provider !== null ? `%${likeEscape(q.provider)}%` : null;
    const logs = q.logs.length ? q.logs.map((l) => l.toLowerCase()) : null;
    const parts: Prisma.Sql[] = [];
    if (q.sources.includes('collected')) {
      // 0.316 (§327): events the devices forwarded under their customer's collection policy. Typed columns (no JSON);
      // the window is applied inside, on the (endpointId, at) index.
      parts.push(Prisma.sql`(
        SELECT 'collected'::text AS "source", ce."id"::text AS "key", ce."endpointId" AS "endpointId", (ce."at" AT TIME ZONE 'UTC') AS "at", ce."log" AS "log",
               ce."level" AS "level", ce."provider" AS "provider", ce."eventId" AS "eventId", ce."message" AS "message",
               NULL::int AS "seen", NULL::timestamptz AS "firstSeenAt", (ce."at" AT TIME ZONE 'UTC') AS "eventAt",
               NULL::text AS "class", NULL::text AS "monitorKey", NULL::text AS "commandId", ce."redacted" AS "redacted",
               (ce."at" AT TIME ZONE 'UTC') AS "lo", (ce."at" AT TIME ZONE 'UTC') AS "hi"
        FROM "CollectedEvent" ce
        WHERE ce."endpointId" = ANY(${ids}::text[])
          AND ce."at" >= (${q.from.toISOString()}::timestamptz AT TIME ZONE 'UTC') AND ce."at" <= (${q.to.toISOString()}::timestamptz AT TIME ZONE 'UTC'))`);
    }
    if (q.sources.includes('monitored')) {
      parts.push(Prisma.sql`(
        SELECT 'monitored'::text AS "source", f."id" AS "key", f."endpointId" AS "endpointId", (f."lastSeenAt" AT TIME ZONE 'UTC') AS "at", f."log" AS "log",
               f."level" AS "level", f."provider" AS "provider", f."eventId"::bigint AS "eventId",
               LEFT(CASE WHEN jsonb_typeof(f."sample"->'message') = 'string' THEN f."sample"->>'message' END, 2000) AS "message",
               f."seen" AS "seen", (f."firstSeenAt" AT TIME ZONE 'UTC') AS "firstSeenAt",
               CASE WHEN (f."sample"->>'at') ~ ${ISO_RE} THEN (f."sample"->>'at')::timestamptz END AS "eventAt",
               f."class" AS "class", f."ruleKey" AS "monitorKey", NULL::text AS "commandId", NULL::boolean AS "redacted",
               (f."firstSeenAt" AT TIME ZONE 'UTC') AS "lo", (f."lastSeenAt" AT TIME ZONE 'UTC') AS "hi"
        FROM "MonitorEventFingerprint" f
        WHERE f."endpointId" = ANY(${ids}::text[]))`);
    }
    if (q.sources.includes('fetched')) {
      // DISTINCT ON: two fetches of overlapping hours return the same event twice; the newest fetch's copy is kept.
      parts.push(Prisma.sql`(
        SELECT DISTINCT ON (c."endpointId", ev_at, ev_id, ev_provider, md5(coalesce(ev_message, '')))
               'fetched'::text AS "source", c."id" || ':' || e.ord AS "key", c."endpointId" AS "endpointId", coalesce(ev_at, c."completedAt" AT TIME ZONE 'UTC') AS "at",
               c."params"->>'logName' AS "log", ev_level AS "level", ev_provider AS "provider", ev_id AS "eventId", ev_message AS "message",
               NULL::int AS "seen", NULL::timestamptz AS "firstSeenAt", ev_at AS "eventAt", NULL::text AS "class", NULL::text AS "monitorKey", c."id" AS "commandId", NULL::boolean AS "redacted",
               coalesce(ev_at, c."completedAt" AT TIME ZONE 'UTC') AS "lo", coalesce(ev_at, c."completedAt" AT TIME ZONE 'UTC') AS "hi"
        FROM "EndpointCommand" c
        CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c."result"->'events') = 'array' THEN c."result"->'events' ELSE '[]'::jsonb END) WITH ORDINALITY AS e(ev, ord)
        CROSS JOIN LATERAL (SELECT
          CASE WHEN (e.ev->>'timeCreated') ~ ${ISO_RE} THEN (e.ev->>'timeCreated')::timestamptz END AS ev_at,
          CASE WHEN jsonb_typeof(e.ev->'eventId') = 'number' AND (e.ev->>'eventId') ~ '^[0-9]{1,10}$' THEN (e.ev->>'eventId')::bigint END AS ev_id,
          CASE WHEN jsonb_typeof(e.ev->'level') = 'number' AND (e.ev->>'level') ~ '^[0-5]$' THEN (e.ev->>'level')::int END AS ev_level,
          LEFT(CASE WHEN jsonb_typeof(e.ev->'provider') = 'string' THEN e.ev->>'provider' END, 128) AS ev_provider,
          LEFT(CASE WHEN jsonb_typeof(e.ev->'message') = 'string' THEN e.ev->>'message' END, 2000) AS ev_message) v
        WHERE c."type" = 'EVENT_LOG_QUERY' AND c."status" = 'SUCCEEDED' AND c."endpointId" = ANY(${ids}::text[])
        ORDER BY c."endpointId", ev_at, ev_id, ev_provider, md5(coalesce(ev_message, '')), c."completedAt" DESC NULLS LAST)`);
    }
    const where: Prisma.Sql[] = [
      // A monitored event counts when its first-to-last-seen span overlaps the window; a fetched one when it happened in it.
      Prisma.sql`r."hi" >= ${q.from.toISOString()}::timestamptz`,
      Prisma.sql`r."lo" <= ${q.to.toISOString()}::timestamptz`,
    ];
    if (logs) where.push(Prisma.sql`lower(r."log") = ANY(${logs}::text[])`);
    if (q.levelValues.length) where.push(Prisma.sql`r."level" = ANY(${q.levelValues}::int[])`);
    if (q.eventId !== null) where.push(Prisma.sql`r."eventId" = ${q.eventId}::bigint`);
    if (provider) where.push(Prisma.sql`r."provider" ILIKE ${provider}`);
    if (text) where.push(Prisma.sql`(r."message" ILIKE ${text} OR r."provider" ILIKE ${text})`);
    return Prisma.sql`SELECT r.* FROM (${Prisma.join(parts, ' UNION ALL ')}) r WHERE ${Prisma.join(where, ' AND ')}`;
  }

  private async devices(ids: string[]): Promise<Map<string, DeviceRef>> {
    const rows = ids.length ? await this.prisma.endpoint.findMany({
      where: { id: { in: ids } },
      select: { id: true, name: true, hostname: true, customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } } },
    }) : [];
    return new Map(rows.map((e) => [e.id, { id: e.id, name: e.hostname || e.name, customer: e.customer, site: e.site }]));
  }

  private async read(ids: string[], q: EventSearchQuery, limit: number, offset: number): Promise<EventRowOut[]> {
    if (!ids.length) return [];
    const raw = await this.prisma.$queryRaw<RawEventRow[]>`${this.rowsSql(ids, q)} ORDER BY "at" DESC NULLS LAST, "source", "key" LIMIT ${limit} OFFSET ${offset}`;
    const devs = await this.devices([...new Set(raw.map((r) => r.endpointId))]);
    return raw.map((r) => rowOut(r, devs.get(r.endpointId)));
  }

  /** One page of results, newest first, with the total and what is (and is not) searched. */
  async search(actor: ActorContext, q: EventSearchQuery) {
    const { ids, customer } = await this.deviceIds(actor, q);
    let total = 0;
    let rows: EventRowOut[] = [];
    if (ids.length) {
      const [c] = await this.prisma.$queryRaw<{ n: bigint }[]>`SELECT count(*)::bigint AS n FROM (${this.rowsSql(ids, q)}) x`;
      total = Number(c?.n ?? 0);
      rows = await this.read(ids, q, q.pageSize, (q.page - 1) * q.pageSize);
    }
    // Owner decision 2026-12-22: a search is audited as its export is, with logOrFail before the
    // results leave, so a search nobody could see afterwards is refused (503 AUDIT_UNAVAILABLE).
    // One row per request (each page is a request): one insert, ids, closed filters and counts only.
    await this.audit.logOrFail({
      action: 'EVENT_LOG_SEARCHED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: customer?.id ?? (actor.isPlatformAdmin ? undefined : actor.businessId ?? undefined),
      resource: 'event_logs', resourceId: 'search',
      meta: { rows: rows.length, total, devices: ids.length, page: q.page, pageSize: q.pageSize, filters: auditFilters(q), viaTechnicianAssignment: !!actor.technician },
    });
    return {
      statement: STORED_STATEMENT,
      scope: { customer, devices: ids.length },
      filters: { sources: q.sources, logs: q.logs, levels: q.levels, from: q.from.toISOString(), to: q.to.toISOString() },
      options: { sources: SOURCES.map((s) => ({ value: s, label: SOURCE_LABEL[s] })), logs: LOGS, levels: LEVELS, maxRangeDays: MAX_RANGE_DAYS },
      total, page: q.page, pageSize: q.pageSize, rows,
    };
  }

  /**
   * Every matching row as CSV or JSON: refused above EXPORT_MAX_ROWS
   * (EXPORT_TOO_LARGE), never cut. Read through the same scope as search().
   * Every CSV cell goes through csvCell (event text is device-reported).
   * Audited as REPORT_EXPORTED with logOrFail before it leaves: ids, closed
   * filters and counts; free text only as present or not, never its words.
   */
  async export(actor: ActorContext, q: EventSearchQuery, format: ExportFormat): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    const { ids, customer } = await this.deviceIds(actor, q);
    const rows = await this.read(ids, q, EXPORT_MAX_ROWS + 1, 0);
    if (rows.length > EXPORT_MAX_ROWS) {
      throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This search has more than ${EXPORT_MAX_ROWS} events. Narrow it with a customer, device, log, level or time range and export again.` });
    }
    const report = 'event-logs';
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: customer?.id ?? (actor.isPlatformAdmin ? undefined : actor.businessId ?? undefined),
      resource: 'report', resourceId: report,
      meta: { report, format, rows: rows.length, devices: ids.length, filters: auditFilters(q), viaTechnicianAssignment: !!actor.technician },
    });
    const now = new Date();
    const stamp = now.toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      // Preserve the exact values on JSON.parse without emitting markup from filters or device fields.
      const body = JSON.stringify({
        report, generatedAt: now.toISOString(), statement: STORED_STATEMENT,
        scope: { customer, devices: ids.length }, filters: { ...auditFilters(q), tag: q.tag, provider: q.provider, text: q.text }, rows,
      }, null, 2).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
      return { filename: `${report}-${stamp}.json`, body, contentType: 'application/json; charset=utf-8', rows: rows.length };
    }
    const lines = [CSV_HEADER, ...rows.map(csvLine)].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, body: '﻿' + lines.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: rows.length };
  }
}

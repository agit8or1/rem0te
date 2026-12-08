import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CATEGORIES, CONTROLS, SEVERITIES, controlById, effectiveStatus, isStale } from '../security-center/controls';
import { assessedPlatform } from '../security-center/posix-facts';
import { LATEST_WITHIN_DAYS, deviceState, type DailyScore, type DeviceScoreFacts, type DeviceState as ScoreState, type Rollup } from '../security-center/rollups';
import { SCORES_VERSION, bandOf, utcDay, type Confidence } from '../security-center/scores';
import { exceptionState } from '../security-center/exceptions';
import { parseRevision } from '../security-center/policies';
import {
  DEVICE_STATES, STATEMENT as VULN_STATEMENT, VULNERABILITIES_VERSION,
  deviceExposure, rankCves, summarise, tallyCves, type DeviceExposure,
} from '../security-center/vulnerabilities';
import {
  EXCEPTED_SCAN_MAX, FINDING_FILTERS, ROLLUP_MAX_DEVICES, STATEMENT, SecurityComplianceService, type FindingFilter,
} from '../security-center/security-compliance.service';
import { SecurityExceptionsService } from '../security-center/security-exceptions.service';
import { SecurityPoliciesService } from '../security-center/security-policies.service';
import { VulnFeedService, type FeedView } from '../security-center/feeds/vuln-feed.service';
import {
  COMPLIANCE_PAGE, CVE_KEY_RE, DAY_RE, ID_RE, SECURITY_PAGE, SecurityQueryProblem,
  assertKnown, byKey, decodeCursor, encodeCursor, filterDigest, pageAfter, parseId, parseLimit, parseOneOf, parseSince,
  type SecurityRoute,
} from './security-query';

const DAY = 86_400_000;
type Raw = Record<string, unknown>;
type Scope = Awaited<ReturnType<SecurityComplianceService['scope']>>;
/** The organisation-wide question: an API key is pinned to its own business by scope() itself. */
const KEY_SCOPE = { customerId: null, siteId: null } as const;
export const EXCEPTION_STATES = ['active', 'ended', 'all'] as const;
const EXCEPTION_READ_MAX = 50_000;

/** Turn a query problem into the 400 the public API answers with. */
function parsed<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    if (e instanceof SecurityQueryProblem) throw new BadRequestException({ code: e.code, message: e.message });
    throw e;
  }
}
const iso = (d: Date | number | null | undefined) => (d === null || d === undefined ? null : new Date(d).toISOString());
const deviceName = (e: { name: string; hostname: string | null }) => e.hostname || e.name;
const last = <T>(xs: readonly T[]): T | undefined => xs[xs.length - 1];

/** Every page answers in the same envelope. `asOf` is when the page was read: the next sync's `updatedSince`. */
function pageOf<T>(route: SecurityRoute, digest: string, items: T[], lastKey: string | null, more: boolean, limit: number, asOf: number) {
  return { items, nextCursor: more && lastKey !== null ? encodeCursor(route, digest, lastKey) : null, limit, asOf: new Date(asOf).toISOString() };
}

/**
 * The security read API for PSA tools (0.130, in.security-api, §122;
 * docs/PUBLIC-API.md). Read-only: it writes nothing, and like every other
 * public read it records no audit row.
 *
 * Every read starts in the Security & Compliance Center's own scope()
 * (§116): security:view, then the key's business (an API key is a Business
 * Owner pinned to it, never a Platform Admin), then endpointVisibilityWhere
 * AND a grant carrying security:view. A device, finding, exception or
 * policy of another business is outside that and reads as a 404 or not at
 * all. A device named by id must be inside it (deviceIn), or it is a 404.
 *
 * What never leaves: a finding's basis and fingerprint, an exception's
 * reason (only `hasReason`) and fingerprint, a policy revision's reason, and
 * who created, granted or ended anything. Every item is an explicit object
 * literal, so a column added to a table is not added to a response.
 *
 * Unknown, stale and excepted are fields of their own and never pass:
 * `passing` is true only for a current, fresh pass.
 */
@Injectable()
export class SecurityReadService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly center: SecurityComplianceService,
    private readonly exceptions: SecurityExceptionsService,
    private readonly policiesSvc: SecurityPoliciesService,
    private readonly feeds: VulnFeedService,
  ) {}

  /** A device named by id, inside the key's scope, or a 404. */
  private async deviceIn(s: Scope, id: string) {
    const d = await this.prisma.endpoint.findFirst({ where: { AND: [s.where, { id }] }, select: { id: true } });
    if (!d) throw new NotFoundException('Device not found');
  }

  // ── Findings ──────────────────────────────────────────────────────────────

  /** Rows read fresh: each control's own freshness limit. A control no longer in the catalog is never fresh. */
  private freshWhere(now: number): Prisma.EndpointSecurityFindingWhereInput {
    const byLimit = new Map<number, string[]>();
    for (const c of CONTROLS) byLimit.set(c.freshnessMs, [...(byLimit.get(c.freshnessMs) ?? []), c.id]);
    return { OR: [...byLimit.entries()].map(([ms, ids]) => ({ controlId: { in: ids }, checkedAt: { gte: new Date(now - ms) } })) };
  }

  /** The current failures in this view an exception holds on, as the Center decides them (exceptions.ts through holdingFor). */
  private async exceptedIds(s: Scope, base: Prisma.EndpointSecurityFindingWhereInput, now: number): Promise<string[]> {
    const pairs = await this.exceptions.openPairs(s.auditCustomerId ? [s.auditCustomerId] : null, now);
    if (!pairs.length) return [];
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      where: { AND: [base, { status: 'fail' }, this.freshWhere(now), { OR: pairs }] },
      select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, fingerprint: true },
      take: EXCEPTED_SCAN_MAX,
    });
    return [...(await this.exceptions.holdingFor(rows, now)).keys()];
  }

  async findings(actor: ActorContext, raw: Raw, p: Raw, fixedDevice: string | null = null) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return {
        limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince),
        status: parseOneOf(p.status, FINDING_FILTERS, 'status'), severity: parseOneOf(p.severity, SEVERITIES, 'severity'),
        category: parseOneOf(p.category, CATEGORIES, 'category'), controlId: parseOneOf(p.controlId, CONTROLS.map((c) => c.id), 'controlId'),
        deviceId: fixedDevice ? parseId(fixedDevice, 'id') : parseId(p.deviceId, 'deviceId'),
      };
    });
    const route: SecurityRoute = fixedDevice ? 'device-findings' : 'findings';
    const digest = filterDigest(route, { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, route, digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    if (q.deviceId) await this.deviceIn(s, q.deviceId);
    const now = Date.now();
    const base: Prisma.EndpointSecurityFindingWhereInput = {
      AND: [
        { endpoint: s.where },
        ...(q.deviceId ? [{ endpointId: q.deviceId }] : []),
        ...(q.severity ? [{ severity: q.severity }] : []),
        ...(q.category ? [{ category: q.category }] : []),
        ...(q.controlId ? [{ controlId: q.controlId }] : []),
        ...(q.since !== null ? [{ assessedAt: { gte: new Date(q.since) } }] : []),
      ],
    };
    const status = await this.statusWhere(q.status, s, base, now);
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      where: { AND: [base, status, ...(after ? [{ id: { gt: after } }] : [])] },
      orderBy: { id: 'asc' }, take: q.limit + 1,
      select: {
        id: true, endpointId: true, customerId: true, controlId: true, category: true, severity: true, status: true, evidence: true,
        managedBy: true, checkedAt: true, statusSince: true, assessedAt: true, fingerprint: true,
        endpoint: { select: { name: true, hostname: true, siteId: true } },
      },
    });
    const page = rows.slice(0, q.limit);
    // Which of this page's current failures an exception holds on. The fingerprint is read for this decision only.
    const fails = page.filter((r) => { const c = controlById(r.controlId); return !!c && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const held = await this.exceptions.holdingFor(fails.map((r) => ({ id: r.id, endpointId: r.endpointId, customerId: r.customerId, controlId: r.controlId, status: r.status, fingerprint: r.fingerprint })), now);
    const items = page.map((r) => {
      const c = controlById(r.controlId);
      const stale = c ? isStale(c, r.checkedAt, now) : true;
      const effective = c ? effectiveStatus(c, r.status, r.checkedAt, now) : 'unknown';
      const h = held.get(r.id) ?? null;
      return {
        id: r.id,
        device: { id: r.endpointId, name: deviceName(r.endpoint) },
        customerId: r.customerId,
        siteId: r.endpoint.siteId,
        controlId: r.controlId,
        title: c?.title ?? r.controlId,
        category: r.category,
        severity: r.severity,
        critical: c?.critical ?? false,
        status: effective,
        storedStatus: r.status,
        unknown: effective === 'unknown',
        stale,
        staleAt: c ? iso(r.checkedAt.getTime() + c.freshnessMs) : null,
        excepted: h !== null,
        exception: h ? { id: h.id, scopeKind: h.scopeKind, expiresAt: h.expiresAt } : null,
        passing: effective === 'pass' && !stale && h === null,
        evidence: r.evidence,
        managedBy: r.managedBy,
        checkedAt: iso(r.checkedAt),
        statusSince: iso(r.statusSince),
        updatedAt: iso(r.assessedAt),
      };
    });
    return { ...pageOf(route, digest, items, last(page)?.id ?? null, rows.length > q.limit, q.limit, now), statement: STATEMENT };
  }

  private async statusWhere(status: FindingFilter | null, s: Scope, base: Prisma.EndpointSecurityFindingWhereInput, now: number): Promise<Prisma.EndpointSecurityFindingWhereInput> {
    if (status === null) return {};
    if (status === 'excepted') return { id: { in: await this.exceptedIds(s, base, now) } };
    if (status === 'stale') return { NOT: this.freshWhere(now) };
    return { AND: [{ status }, this.freshWhere(now)] };
  }

  // ── Scores ────────────────────────────────────────────────────────────────

  private scoreOf(x: DeviceScoreFacts, today: number) {
    const state: ScoreState = deviceState(x, today);
    const l = state === 'no_snapshot' || state === 'not_applicable' ? null : x.latest;
    return {
      state,
      score: state === 'scored' ? l!.score : null,
      band: state === 'scored' && l!.score !== null ? bandOf(l!.score) : null,
      coverage: l?.coverage ?? null,
      confidence: l?.confidence ?? null,
      excepted: l?.excepted ?? 0,
      // No recent snapshot is stale, and stale is never a number.
      stale: state === 'no_snapshot',
      enoughEvidence: state === 'scored',
    };
  }

  /** Each device's latest daily score (today or yesterday, UTC), a page of devices at a time. */
  async scores(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince), deviceId: parseId(p.deviceId, 'deviceId') };
    });
    const digest = filterDigest('scores', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'scores', digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    if (q.deviceId) await this.deviceIn(s, q.deviceId);
    const now = Date.now();
    const today = utcDay(now);
    const devices = await this.prisma.endpoint.findMany({
      where: {
        AND: [
          s.where,
          ...(q.deviceId ? [{ id: q.deviceId }] : []),
          ...(after ? [{ id: { gt: after } }] : []),
          ...(q.since !== null ? [{ scoreDaily: { some: { computedAt: { gte: new Date(q.since) } } } }] : []),
        ],
      },
      orderBy: { id: 'asc' }, take: q.limit + 1,
      select: { id: true, name: true, hostname: true, platform: true, customerId: true, siteId: true },
    });
    const page = devices.slice(0, q.limit);
    const rows = page.length ? await this.prisma.endpointScoreDaily.findMany({
      where: { endpointId: { in: page.map((d) => d.id) }, day: { gte: new Date(today - (LATEST_WITHIN_DAYS - 1) * DAY) } },
      orderBy: { day: 'desc' },
      select: { endpointId: true, day: true, postureScore: true, postureCoverage: true, postureConfidence: true, postureExcepted: true, healthScore: true, healthCoverage: true, healthConfidence: true, computedAt: true },
    }) : [];
    const latest = new Map<string, (typeof rows)[number]>();
    for (const r of rows) if (!latest.has(r.endpointId)) latest.set(r.endpointId, r);
    const items = page.map((d) => {
      const r = latest.get(d.id) ?? null;
      const at = (score: number | null, coverage: number | null, confidence: string, excepted?: number): DailyScore | null => (r
        ? { day: r.day.getTime(), score, coverage, confidence: confidence as Confidence, computedAt: r.computedAt.getTime(), ...(excepted === undefined ? {} : { excepted }) } : null);
      return {
        device: { id: d.id, name: deviceName(d) },
        customerId: d.customerId,
        siteId: d.siteId,
        platform: d.platform,
        posture: this.scoreOf({ applicable: assessedPlatform(d.platform) !== null, latest: at(r?.postureScore ?? null, r?.postureCoverage ?? null, r?.postureConfidence ?? 'low', r?.postureExcepted ?? 0) }, today),
        health: this.scoreOf({ applicable: true, latest: at(r?.healthScore ?? null, r?.healthCoverage ?? null, r?.healthConfidence ?? 'low') }, today),
        snapshotDay: r ? r.day.toISOString().slice(0, 10) : null,
        computedAt: iso(r?.computedAt),
      };
    });
    return { ...pageOf('scores', digest, items, last(page)?.id ?? null, devices.length > q.limit, q.limit, now), scoresVersion: SCORES_VERSION };
  }

  /** One device's stored daily scores, newest day first. History is never recomputed. */
  async scoreHistory(actor: ActorContext, id: string, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince), deviceId: parseId(id, 'id') };
    });
    const digest = filterDigest('score-history', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'score-history', digest, DAY_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    await this.deviceIn(s, q.deviceId!);
    const now = Date.now();
    const rows = await this.prisma.endpointScoreDaily.findMany({
      where: {
        AND: [
          { endpointId: q.deviceId!, endpoint: s.where },
          ...(after ? [{ day: { lt: new Date(`${after}T00:00:00Z`) } }] : []),
          ...(q.since !== null ? [{ computedAt: { gte: new Date(q.since) } }] : []),
        ],
      },
      orderBy: { day: 'desc' }, take: q.limit + 1,
      select: {
        day: true, scoresVersion: true, postureScore: true, postureBand: true, postureCoverage: true, postureConfidence: true, postureExcepted: true,
        healthScore: true, healthBand: true, healthCoverage: true, healthConfidence: true, computedAt: true,
      },
    });
    const page = rows.slice(0, q.limit);
    const state = (score: number | null, coverage: number | null): ScoreState => (coverage === null ? 'not_applicable' : score === null ? 'not_enough_evidence' : 'scored');
    const items = page.map((r) => ({
      day: r.day.toISOString().slice(0, 10),
      scoresVersion: r.scoresVersion,
      posture: {
        state: state(r.postureScore, r.postureCoverage), score: r.postureScore, band: r.postureBand, coverage: r.postureCoverage,
        confidence: r.postureConfidence, excepted: r.postureExcepted, enoughEvidence: r.postureScore !== null,
      },
      health: {
        state: state(r.healthScore, r.healthCoverage), score: r.healthScore, band: r.healthBand, coverage: r.healthCoverage,
        confidence: r.healthConfidence, enoughEvidence: r.healthScore !== null,
      },
      computedAt: iso(r.computedAt),
    }));
    const end = last(page);
    return pageOf('score-history', digest, items, end ? end.day.toISOString().slice(0, 10) : null, rows.length > q.limit, q.limit, now);
  }

  // ── Customer roll-ups ─────────────────────────────────────────────────────

  /** One row per customer in the key's scope (for a key, its own business): the Center's roll-ups of both scores. */
  async customers(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, SECURITY_PAGE) };
    });
    const digest = filterDigest('customers', {});
    const after = parsed(() => decodeCursor(p.cursor, 'customers', digest, ID_RE));
    const now = Date.now();
    const out = await this.center.customers(actor, KEY_SCOPE);
    const view = (r: Omit<Rollup, 'oldestAt'> & { oldestAt: string | null }) => ({
      devices: r.devices, scored: r.scored, notEnoughEvidence: r.notEnoughEvidence, noSnapshot: r.noSnapshot, notApplicable: r.notApplicable,
      excepted: r.excepted, score: r.score, band: r.band, label: r.label, bands: r.bands, coverage: r.coverage,
      oldestAt: r.oldestAt, confidence: r.confidence, confidenceCounts: r.confidenceCounts,
    });
    const rows = out.customers.filter((c) => c.ref).sort((a, b) => byKey(a.ref!.id, b.ref!.id));
    const { items, more } = pageAfter(rows, (c) => c.ref!.id, after, q.limit);
    return {
      ...pageOf('customers', digest, items.map((c) => ({ customer: { id: c.ref!.id, name: c.ref!.name }, devices: c.devices, posture: view(c.posture), health: view(c.health) })),
        last(items)?.ref?.id ?? null, more, q.limit, now),
      statement: STATEMENT,
    };
  }

  // ── Exceptions ────────────────────────────────────────────────────────────

  /**
   * The key's business's exceptions, read only. A one-device exception is
   * listed when its device is in scope; a group or customer exception when
   * the reader reads the whole customer (a key always does: it is the
   * business's owner). Never the reason (hasReason), the fingerprint, or who
   * granted or ended it.
   */
  async exceptionList(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return {
        limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince),
        state: parseOneOf(p.state, EXCEPTION_STATES, 'state') ?? 'all',
        controlId: parseOneOf(p.controlId, CONTROLS.map((c) => c.id), 'controlId'), deviceId: parseId(p.deviceId, 'deviceId'),
      };
    });
    const digest = filterDigest('exceptions', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'exceptions', digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    if (q.deviceId) await this.deviceIn(s, q.deviceId);
    const business = s.customer?.id ?? null;
    if (!business) throw new NotFoundException('Customer not found');
    const now = Date.now();
    const ids = (await this.prisma.endpoint.findMany({ where: s.where, select: { id: true }, take: EXCEPTION_READ_MAX })).map((x) => x.id);
    const whole = !actor.technician && this.acl.isBusinessOwner(actor);
    const rows = await this.prisma.securityException.findMany({
      where: {
        AND: [
          { customerId: business },
          q.state === 'active' ? { endedAt: null, expiresAt: { gt: new Date(now) } } : q.state === 'ended' ? { OR: [{ endedAt: { not: null } }, { expiresAt: { lte: new Date(now) } }] } : {},
          { OR: [{ scopeKind: 'endpoint', endpointId: { in: ids } }, ...(whole ? [{ scopeKind: { in: ['group', 'customer'] } }] : [])] },
          ...(q.controlId ? [{ controlId: q.controlId }] : []),
          ...(q.deviceId ? [{ endpointId: q.deviceId }] : []),
          // Granted, ended, or expired (a change no row records) since then.
          ...(q.since !== null ? [{ OR: [{ createdAt: { gte: new Date(q.since) } }, { endedAt: { gte: new Date(q.since) } }, { expiresAt: { gte: new Date(q.since), lte: new Date(now) } }] }] : []),
          ...(after ? [{ id: { gt: after } }] : []),
        ],
      },
      orderBy: { id: 'asc' }, take: q.limit + 1,
      select: { id: true, customerId: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, expiresAt: true, createdAt: true, endedAt: true, endReason: true },
    });
    const page = rows.slice(0, q.limit);
    const items = page.map((e) => ({
      id: e.id,
      controlId: e.controlId,
      title: controlById(e.controlId)?.title ?? e.controlId,
      scopeKind: e.scopeKind,
      deviceId: e.endpointId,
      groupId: e.groupId,
      customerId: e.customerId,
      state: exceptionState({ endedAt: e.endedAt ? e.endedAt.getTime() : null, expiresAt: e.expiresAt.getTime() }, now),
      expiresAt: iso(e.expiresAt),
      createdAt: iso(e.createdAt),
      endedAt: iso(e.endedAt),
      endReason: e.endReason,
      // 0115 requires a reason on every exception; the text stays in Rem0te.
      hasReason: true,
      // An exception is never a pass: the finding it holds on keeps its real status.
      passing: false,
    }));
    return pageOf('exceptions', digest, items, last(page)?.id ?? null, rows.length > q.limit, q.limit, now);
  }

  // ── Vulnerabilities ───────────────────────────────────────────────────────

  private async loadExposure(where: Prisma.EndpointWhereInput, now: number) {
    const devices = await this.prisma.endpoint.findMany({
      where, orderBy: { id: 'asc' }, take: ROLLUP_MAX_DEVICES + 1,
      select: {
        id: true, name: true, hostname: true, platform: true, agentVersion: true, customerId: true, siteId: true,
        inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } },
      },
    });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view.` });
    return devices.map((d) => ({
      d,
      x: deviceExposure({ platform: d.platform, agentVersion: d.agentVersion, scannedAt: d.inventory?.updatesCheckedAt?.getTime() ?? null, pendingUpdates: d.inventory?.pendingUpdates ?? null }, now) as DeviceExposure,
    }));
  }

  private feedView(views: readonly FeedView[]) {
    return views.map((v) => ({ feed: v.feed, enabled: v.enabled, state: v.state, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours }));
  }

  /** The CVEs the visible devices' pending updates name, by CVE id. Exposed and unconfirmed (a stale scan) are counted apart. */
  async vulnerabilities(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, SECURITY_PAGE), kev: parseOneOf(p.kev, ['only'] as const, 'kev') };
    });
    const digest = filterDigest('vulnerabilities', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'vulnerabilities', digest, CVE_KEY_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    const now = Date.now();
    const [loaded, views] = await Promise.all([this.loadExposure(s.where, now), this.feeds.views(now)]);
    const tallies = tallyCves(loaded.map((l) => l.x));
    const facts = await this.feeds.factsFor(tallies.map((t) => t.cve), views);
    let rows = rankCves(tallies.map((t) => ({ ...t, kev: facts.kev.get(t.cve) ?? null, epss: facts.epss.get(t.cve) ?? null, cvss: facts.cvss.get(t.cve) ?? null })));
    if (q.kev) rows = rows.filter((r) => r.kev);
    rows.sort((a, b) => byKey(a.cve, b.cve));
    const { items, more } = pageAfter(rows, (r) => r.cve, after, q.limit);
    return {
      ...pageOf('vulnerabilities', digest, items.map((r) => ({
        cve: r.cve, exposed: r.exposed, unconfirmed: r.unconfirmed, kbs: [...r.kbs],
        kev: r.kev ? { dateAdded: r.kev.dateAdded, dueDate: r.kev.dueDate, ransomware: r.kev.ransomware } : null,
        epss: r.epss ? { score: r.epss.score, percentile: r.epss.percentile, scoreDate: r.epss.scoreDate } : null,
        // 0.143 (sec.vuln-cvss): the NVD's base score, only when the NVD feed is on.
        cvss: r.cvss ? { score: r.cvss.score, version: r.cvss.version, severity: r.cvss.severity } : null,
      })), last(items)?.cve ?? null, more, q.limit, now),
      version: VULNERABILITIES_VERSION,
      summary: summarise(loaded.map((l) => l.x)),
      feeds: this.feedView(views),
      statement: VULN_STATEMENT,
    };
  }

  /** Each visible device's exposure, by device id. Unknown is a state of its own, never "none reported". */
  async vulnerableDevices(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return {
        limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince),
        state: parseOneOf(p.state, DEVICE_STATES, 'state'), deviceId: parseId(p.deviceId, 'deviceId'),
      };
    });
    const digest = filterDigest('vulnerable-devices', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'vulnerable-devices', digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    if (q.deviceId) await this.deviceIn(s, q.deviceId);
    const now = Date.now();
    const where: Prisma.EndpointWhereInput = {
      AND: [
        s.where,
        ...(q.deviceId ? [{ id: q.deviceId }] : []),
        ...(q.since !== null ? [{ inventory: { updatesCheckedAt: { gte: new Date(q.since) } } }] : []),
      ],
    };
    const [loaded, views] = await Promise.all([this.loadExposure(where, now), this.feeds.views(now)]);
    const list = (q.state ? loaded.filter((l) => l.x.state === q.state) : loaded).sort((a, b) => byKey(a.d.id, b.d.id));
    const { items, more } = pageAfter(list, (l) => l.d.id, after, q.limit);
    const facts = await this.feeds.factsFor([...new Set(items.flatMap((l) => l.x.cves.map((c) => c.cve)))], views);
    return {
      ...pageOf('vulnerable-devices', digest, items.map(({ d, x }) => ({
        device: { id: d.id, name: deviceName(d) },
        customerId: d.customerId,
        siteId: d.siteId,
        platform: d.platform,
        state: x.state,
        reason: x.reason,
        unknown: x.state === 'unknown',
        scannedAt: iso(x.scannedAt),
        pendingUpdates: x.pendingUpdates,
        // Only a fresh scan's CVEs are exposure; an unknown device's last report is unconfirmed, never counted.
        cves: x.state === 'exposed' ? x.cves.map((c) => ({ cve: c.cve, kev: facts.kev.has(c.cve), epss: facts.epss.get(c.cve)?.score ?? null, kbs: c.updates.map((u) => u.kb).filter((k): k is string => !!k) })) : [],
        unconfirmedCves: x.state === 'unknown' ? x.cves.map((c) => c.cve) : [],
      })), last(items)?.d.id ?? null, more, q.limit, now),
      statement: VULN_STATEMENT,
    };
  }

  // ── Policies and compliance ───────────────────────────────────────────────

  /** The key's business's policies and the global ones, with the current revision's settings and the assignments in scope. Read only. */
  async policies(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, SECURITY_PAGE), since: parseSince(p.updatedSince) };
    });
    const digest = filterDigest('policies', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'policies', digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    const business = s.customer?.id ?? null;
    if (!business) throw new NotFoundException('Customer not found');
    const now = Date.now();
    const since = q.since !== null ? new Date(q.since) : null;
    const rows = await this.prisma.securityPolicy.findMany({
      where: {
        AND: [
          { OR: [{ customerId: business }, { customerId: null }] },
          ...(since ? [{ OR: [{ createdAt: { gte: since } }, { revisions: { some: { createdAt: { gte: since } } } }, { assignments: { some: { OR: [{ createdAt: { gte: since } }, { endedAt: { gte: since } }] } } }] }] : []),
          ...(after ? [{ id: { gt: after } }] : []),
        ],
      },
      orderBy: { id: 'asc' }, take: q.limit + 1,
      select: { id: true, name: true, mode: true, customerId: true, createdAt: true },
    });
    const page = rows.slice(0, q.limit);
    const ids = page.map((pol) => pol.id);
    const [revisions, assignments] = ids.length ? await Promise.all([
      this.prisma.securityPolicyRevision.findMany({
        where: { policyId: { in: ids } }, orderBy: [{ policyId: 'asc' }, { number: 'desc' }], distinct: ['policyId'],
        select: { policyId: true, number: true, digest: true, document: true, createdAt: true },
      }),
      this.prisma.securityPolicyAssignment.findMany({
        where: { AND: [{ policyId: { in: ids } }, { OR: [{ customerId: business }, { customerId: null }] }] },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: 5_000,
        select: { id: true, policyId: true, scopeKind: true, exclude: true, customerId: true, siteId: true, groupId: true, endpointId: true, value: true, createdAt: true, endedAt: true },
      }),
    ]) : [[], []];
    const latest = new Map(revisions.map((r) => [r.policyId, r]));
    const items = page.map((pol) => {
      const r = latest.get(pol.id);
      const doc = r ? parseRevision(r.document) : null;
      const mine = assignments.filter((a) => a.policyId === pol.id);
      const changed = [pol.createdAt, r?.createdAt, ...mine.flatMap((a) => [a.createdAt, a.endedAt])].filter((x): x is Date => !!x).map((x) => x.getTime());
      return {
        id: pol.id,
        name: pol.name,
        mode: pol.mode,
        global: pol.customerId === null,
        customerId: pol.customerId,
        revision: r?.number ?? 0,
        digest: r?.digest ?? null,
        settings: doc?.ok ? doc.doc.settings.map((x) => ({ controlId: x.control, value: x.value })) : [],
        assignments: mine.map((a) => ({
          id: a.id, scopeKind: a.scopeKind, exclude: a.exclude, customerId: a.customerId, siteId: a.siteId, groupId: a.groupId,
          deviceId: a.endpointId, value: a.value, createdAt: iso(a.createdAt), endedAt: iso(a.endedAt), active: a.endedAt === null,
        })),
        createdAt: iso(pol.createdAt),
        updatedAt: iso(Math.max(...changed)),
      };
    });
    return pageOf('policies', digest, items, last(page)?.id ?? null, rows.length > q.limit, q.limit, now);
  }

  /**
   * Each visible device's effective policy and compliance, a page of devices
   * at a time, decided by SecurityPoliciesService.effective (policies.ts) on
   * read. Audit mode only: nothing is enforced. Compliant only from a current
   * pass; unknown, stale and excepted are their own states.
   */
  async compliance(actor: ActorContext, raw: Raw, p: Raw) {
    const q = parsed(() => {
      assertKnown(raw, Object.keys(p));
      return { limit: parseLimit(p.limit, COMPLIANCE_PAGE), deviceId: parseId(p.deviceId, 'deviceId') };
    });
    const digest = filterDigest('compliance', { ...q, limit: null });
    const after = parsed(() => decodeCursor(p.cursor, 'compliance', digest, ID_RE));
    const s = await this.center.scope(actor, KEY_SCOPE);
    if (q.deviceId) await this.deviceIn(s, q.deviceId);
    const now = Date.now();
    const devices = await this.prisma.endpoint.findMany({
      where: { AND: [s.where, ...(q.deviceId ? [{ id: q.deviceId }] : []), ...(after ? [{ id: { gt: after } }] : [])] },
      orderBy: { id: 'asc' }, take: q.limit + 1,
      select: { id: true, customerId: true, siteId: true },
    });
    const page = devices.slice(0, q.limit);
    const items = [];
    for (const d of page) {
      const e = await this.policiesSvc.effective(actor, d.id, now);
      items.push({
        device: { id: e.device.id, name: e.device.name },
        customerId: d.customerId,
        siteId: d.siteId,
        os: e.device.os,
        mode: e.mode,
        state: e.state,
        policies: e.policies.map((x) => ({ id: x.id, name: x.name, revision: x.revision, state: x.state })),
        settings: e.settings.map((x) => ({ controlId: x.controlId, value: x.value, setting: x.state, compliance: x.compliance })),
        excluded: e.excluded.map((x) => ({ policyId: x.policyId, assignmentId: x.assignmentId, scopeKind: x.scopeKind })),
        otherPlatform: e.otherPlatform,
      });
    }
    return pageOf('compliance', digest, items, last(page)?.id ?? null, devices.length > q.limit, q.limit, now);
  }
}


import { BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit, Optional, Inject } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import type { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { BlackoutService } from '../blackouts/blackout.service';
import { SOFTWARE_INSTALL } from '../actions/catalog';
import { localTime, nextOccurrence, describePolicyWindow } from '../actions/patch-policy';
import { compareVersions as agentVersionCompare } from '../common/agent-contract';
import { SoftwareService } from '../software/software.service';
import { PUBLISHER_CHECK_MIN_AGENT, type CuratedEntry } from '../software/curated';
import {
  AUTO_RETRY_MS, BulkUpdateDto, CURATED_ID_RE, DeferDto, MAX_AUTO_ATTEMPTS, MAX_AUTO_PER_PASS, RULE_WORDS, STATE_WORDS, SaveSettingsDto, ThirdPartySettings, UNKNOWN_WORDS, UpdateRequestDto, VERIFICATION_WORDS,
  assessApp, autoDueAt, autoWindow, cveTies, deferralHolds, readSettings, ruleOf, tally, verifyUpdate,
  type Assessment, type Latest, type ThirdPartySettings as Settings,
} from '../software/third-party';
import { VulnAppsService } from '../security-center/vuln-apps.service';
import { ThirdPartySignedPolicyService, type LivePolicy } from './signed-policy.service';
import { deploymentIdFor } from '../actions/third-party-policy-doc';
import type { CuratedFeedView } from '../actions/signer.client';
import { parseAppsQuery } from '../security-center/vuln-apps.service';

/**
 * Third-party application patching (0.264, §267, pm.third-party-patching;
 * docs/third-party-patching.md). Windows only.
 *
 * Reads: which curated applications each Windows device has, at which
 * version, against the newest the server's winget index names (third-party.ts
 * assessApp: unknown is never current), each customer's setting, deferrals,
 * and what became of each update (verified only by a later inventory).
 *
 * Writes: the customer's setting (its Business Owner in person or a Platform
 * Admin, who may also change its software catalog, holding Approve updates,
 * with a fresh sign-in), deferrals (Approve updates), and requests. A
 * request is SoftwareService.curatedUpdate: the curated install path at the
 * exact newest version, through single → requestRing → ActionsService.
 * createPlan, so the approval signer, the actions pause, containment,
 * blackouts, revocation and the agent's hash and publisher checks all apply
 * exactly as to any install. Nothing here approves or signs.
 *
 * Automatic requests (THIRD_PARTY_SWEEP, every THIRD_PARTY_SWEEP_SECONDS,
 * default 300; THIRD_PARTY_SWEEP=off stops it): only for an application whose
 * rule is 'auto', once its version has been the index's newest for afterDays
 * (plus ringDays for each patch policy ring the device is in), only inside the
 * customer's maintenance window, never under a blackout or a deferral, never
 * in direct mode (the signer would sign with no person: §58), on behalf of
 * the setting's author with their present reach, one claimed row per attempt,
 * at most three attempts a version and none once a plan exists. Each plan
 * still waits for its approvers on the signer.
 */

type Ep = { id: string; name: string; hostname: string | null; platform: string | null; customerId: string | null; tenantId: string | null; agentVersion: string | null; isOnline: boolean; status: string };
type Inv = { software: unknown; collectedAt: Date | null } | null;
type Run = { endpointId: string; status: string; resultAt: Date | null; createdAt: Date; jobId: string; job: { status: string; params: unknown; approvalUrl: string | null; createdAt: Date } };

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const EP_SELECT = { id: true, name: true, hostname: true, platform: true, customerId: true, tenantId: true, agentVersion: true, isOnline: true, status: true } as const;
const MAX_DEVICES = 2000;
/** 0.317 (§328): a request the sweep makes under a third-party policy is an automatic one, as the ordinary sweep's (no fresh sign-in of its own). */
const AUTOMATIC = true;

function bad(e: z.ZodError): never {
  throw new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
}
const isWindows = (p: string | null | undefined) => (p ?? '').toLowerCase().startsWith('windows');
const codeOf = (e: unknown): { code: string; message: string } => {
  if (e instanceof HttpException) {
    const r = e.getResponse() as { code?: string; message?: string | string[] } | string;
    return typeof r === 'string' ? { code: 'REFUSED', message: r.slice(0, 400) } : { code: (r.code ?? 'REFUSED').slice(0, 64), message: String(r.message ?? e.message).slice(0, 400) };
  }
  return { code: 'ERROR', message: ((e as Error)?.message ?? 'error').slice(0, 400) };
};

@Injectable()
export class ThirdPartyPatchingService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('ThirdPartyPatching');
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly blackouts: BlackoutService,
    private readonly software: SoftwareService,
    private readonly signed: ThirdPartySignedPolicyService,
    @Optional() @Inject(VulnAppsService) private readonly vulnApps?: VulnAppsService,
  ) {}

  // ── The sweep ─────────────────────────────────────────────────────────────

  static sweepEnabled() { return process.env.THIRD_PARTY_SWEEP !== 'off'; }
  static sweepSeconds() { return Math.max(2, Number(process.env.THIRD_PARTY_SWEEP_SECONDS) || 300); }

  onModuleInit() {
    if (!ThirdPartyPatchingService.sweepEnabled()) return;
    const every = ThirdPartyPatchingService.sweepSeconds() * 1000;
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(30_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  // ── Shared reads ──────────────────────────────────────────────────────────

  private catalog(): CuratedEntry[] { return this.software.curatedEntries(); }

  /** The newest version the index names for each curated application, and when the index was read. */
  private latestMap(cat: CuratedEntry[]): Promise<Map<string, Latest>> { return this.software.curatedLatest(cat); }

  private async releases(): Promise<Map<string, Date>> {
    const rows = await this.prisma.thirdPartyRelease.findMany({ select: { curatedId: true, version: true, firstSeenAt: true }, take: 5000, orderBy: { firstSeenAt: 'desc' } });
    return new Map(rows.map((r) => [`${r.curatedId}@${r.version}`, r.firstSeenAt]));
  }

  /** Record that the index names these versions now: "available since" counts from the first time this server saw each. */
  private async recordReleases(cat: CuratedEntry[], latest: Map<string, Latest>) {
    const data = cat.map((c) => ({ curatedId: c.id, version: latest.get(c.id)?.version ?? '' })).filter((r) => r.version && r.version.length <= 64);
    if (data.length) await this.prisma.thirdPartyRelease.createMany({ data, skipDuplicates: true });
  }

  private async settingsOf(customerId: string) {
    const row = await this.prisma.thirdPartyPatchSetting.findUnique({ where: { customerId } });
    return { row, settings: readSettings(row), invalid: !!row && !readSettings(row) };
  }

  private async activeDeferrals(customerId: string, now: Date) {
    return this.prisma.thirdPartyDeferral.findMany({ where: { customerId, endedAt: null, until: { gt: now } }, orderBy: { until: 'desc' }, take: 500 });
  }

  /** Each device's patch policy ring (its live row in an ACTIVE policy; the lowest if several), 0 when none. */
  private async ringsOf(endpointIds: string[]): Promise<Map<string, number>> {
    const rows = endpointIds.length ? await this.prisma.patchPolicyComputer.findMany({ where: { endpointId: { in: endpointIds }, live: true, policy: { status: 'ACTIVE' } }, select: { endpointId: true, ring: true } }) : [];
    const m = new Map<string, number>();
    for (const r of rows) m.set(r.endpointId, Math.min(m.get(r.endpointId) ?? r.ring, r.ring));
    return m;
  }

  /** Software install plans on these devices, newest first (any path: curated install, catalog, update). */
  private async runsOf(endpointIds: string[], take = 2000): Promise<Run[]> {
    if (!endpointIds.length) return [];
    return this.prisma.actionTarget.findMany({
      where: { endpointId: { in: endpointIds }, job: { actionId: SOFTWARE_INSTALL.id } }, orderBy: { createdAt: 'desc' }, take,
      select: { endpointId: true, status: true, resultAt: true, createdAt: true, jobId: true, job: { select: { status: true, params: true, approvalUrl: true, createdAt: true } } },
    }) as unknown as Run[];
  }

  private runsFor(runs: Run[], endpointId: string, cur: CuratedEntry) {
    const pkg = cur.wingetId.toLowerCase();
    return runs.filter((r) => r.endpointId === endpointId && String((r.job.params as { packageId?: string } | null)?.packageId ?? '').toLowerCase() === pkg);
  }

  private runView(r: Run, cur: CuratedEntry, inv: Inv) {
    const version = String((r.job.params as { version?: string } | null)?.version ?? '');
    const v = verifyUpdate({ status: r.status, resultAt: r.resultAt, jobStatus: r.job.status }, cur, version, inv);
    return { jobId: r.jobId, version, status: r.status, jobStatus: r.job.status, verification: v, words: VERIFICATION_WORDS[v], approvalUrl: r.job.status === 'AWAITING_APPROVAL' ? r.job.approvalUrl : null, requestedAt: r.createdAt, resultAt: r.resultAt };
  }

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
    const id = this.acl.requireScope(actor, businessId);
    await this.acl.assertBusinessInScope(actor, id);
    const b = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, tenantId: true, isArchived: true } });
    if (!b || b.isArchived) throw new NotFoundException('Business not found');
    return b;
  }

  /** Who may change the setting: whoever may change the customer's software catalog (the sweep writes its entries), holding Approve updates. */
  private settingsRefusal(actor: ActorContext, customerId: string): string | null {
    if (!this.software.mayEditBusinessCatalog(actor, customerId)) return 'Third-party patching is set by this customer\'s Business Owner (in person) or a Platform Admin: an automatic update moves the customer\'s software catalog entry.';
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.PATCHING_APPROVE)) return 'Changing third-party patching needs Approve updates (patching:approve).';
    return null;
  }

  private deferRefusal(actor: ActorContext): string | null {
    return actor.isPlatformAdmin || this.acl.can(actor, CAP.PATCHING_APPROVE) ? null : 'Deferring an update needs Approve updates (patching:approve).';
  }

  /**
   * Why this update cannot be requested by a person now, or null. The same
   * checks the request makes, so a button is drawn only when it works; the
   * request asks them again, and createPlan once more.
   */
  private updateRefusal(s: Settings | null, cur: CuratedEntry, a: Assessment, deferred: boolean): { code: string; message: string } | null {
    const rule = ruleOf(s, cur.id);
    if (rule.mode === 'off') return { code: 'THIRD_PARTY_OFF', message: 'Third-party patching is off for this customer. Turn it on under Patching → Third-party updates.' };
    if (rule.mode === 'excluded') return { code: 'APP_EXCLUDED', message: `${cur.name} is excluded from third-party patching for this customer.` };
    if (deferred) return { code: 'THIRD_PARTY_DEFERRED', message: `${cur.name}'s updates are deferred here. End the deferral to update it now.` };
    if (a.state === 'current') return { code: 'NOT_UPDATE_AVAILABLE', message: `${cur.name} is current on this device.` };
    if (a.state === 'not_installed') return { code: 'NOT_INSTALLED', message: `${cur.name} is not installed on this device; third-party patching updates installed applications only.` };
    if (a.state === 'unknown') return { code: 'STATE_UNKNOWN', message: `Whether ${cur.name} needs an update is unknown: ${UNKNOWN_WORDS[a.unknown!]}` };
    return null;
  }

  private async deviceRefusal(actor: ActorContext, ep: Ep): Promise<string | null> {
    if (!ep.agentVersion || agentVersionCompare(ep.agentVersion, PUBLISHER_CHECK_MIN_AGENT) < 0) return `This device's agent (${ep.agentVersion ?? 'unknown version'}) is older than ${PUBLISHER_CHECK_MIN_AGENT} and cannot check an installer's publisher. Let it update first.`;
    const full = await this.actions.endpointFor(ep.id);
    if (!full) return 'Computer not found.';
    const st = await this.software.availability(actor, full, SOFTWARE_INSTALL);
    return st.possible ? null : `${st.reason}${st.fix ? ` ${st.fix}` : ''}`;
  }

  /** Possible CVEs from the third-party feed, tied to curated applications. Never counted as exposed; null when not readable here. */
  private async deviceCves(actor: ActorContext, endpointId: string) {
    if (!this.vulnApps) return null;
    try {
      const v = await this.vulnApps.forDevice(actor, endpointId);
      return { feed: v.feed, matches: v.matches.map((m: { names: string[]; cves: string[]; cveCount: number }) => ({ names: m.names, cves: m.cves, cveCount: m.cveCount })) };
    } catch { return null; }
  }

  private async customerCves(actor: ActorContext, customerId: string) {
    if (!this.vulnApps) return null;
    try {
      const v = await this.vulnApps.list(actor, parseAppsQuery({ customerId, view: 'products', pageSize: '100' }));
      return { feed: v.feed, matches: ((v as { products?: { names: string[]; cves: string[]; cveCount: number; devices: number; version: string }[] }).products ?? []) };
    } catch { return null; }
  }

  private cveFor(cur: CuratedEntry, cves: { matches: { names: string[]; cves: string[]; cveCount: number }[] } | null) {
    if (!cves) return null;
    const hits = cves.matches.filter((m) => cveTies(cur, m.names));
    const ids = [...new Set(hits.flatMap((m) => m.cves))];
    return { possible: hits.reduce((n, m) => n + m.cveCount, 0), cves: ids.slice(0, 10), label: 'possible' as const };
  }

  private settingsView(row: { revision: number; updatedById: string; updatedAt: Date } | null, s: Settings | null, invalid: boolean) {
    return {
      enabled: !!s?.enabled, settings: s, revision: row?.revision ?? 0, updatedAt: row?.updatedAt ?? null, updatedById: row?.updatedById ?? null,
      invalid, windowWords: s?.window ? describePolicyWindow(s.window) : null,
    };
  }

  // ── One device (its Patches tab) ──────────────────────────────────────────

  async deviceView(actor: ActorContext, endpointId: string, now = new Date()) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: EP_SELECT });
    if (!ep || !ep.customerId) throw new NotFoundException('Computer not found');
    if (!isWindows(ep.platform)) return { supported: false as const, reason: 'Third-party patching is Windows only: the curated catalog installs through winget.' };
    const cat = this.catalog();
    const [{ row, settings, invalid }, latest, rel, inv, deferrals, runs, rings] = await Promise.all([
      this.settingsOf(ep.customerId), this.latestMap(cat), this.releases(),
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { software: true, collectedAt: true } }),
      this.activeDeferrals(ep.customerId, now), this.runsOf([endpointId], 200), this.ringsOf([endpointId]),
    ]);
    const deviceProblem = settings?.enabled ? await this.deviceRefusal(actor, ep) : null;
    const cves = await this.deviceCves(actor, endpointId);
    const ring = rings.get(endpointId) ?? 0;
    const apps = cat.map((cur) => {
      const a = assessApp(cur, inv, latest.get(cur.id)!, now);
      const rule = ruleOf(settings, cur.id);
      const deferral = deferrals.find((d) => d.curatedId === cur.id && deferralHolds(d, endpointId, now)) ?? null;
      const firstSeen = a.latest ? rel.get(`${cur.id}@${a.latest}`) ?? null : null;
      const refusal = this.updateRefusal(settings, cur, a, !!deferral) ?? (deviceProblem ? { code: 'SOFTWARE_NOT_POSSIBLE', message: deviceProblem } : null);
      const mine = this.runsFor(runs, endpointId, cur).slice(0, 5).map((r) => this.runView(r, cur, inv));
      return {
        curatedId: cur.id, name: cur.name, publisher: cur.publisher, wingetId: cur.wingetId, validation: cur.validation.state,
        state: a.state, stateWords: STATE_WORDS[a.state], unknown: a.unknown, unknownWords: a.unknown ? UNKNOWN_WORDS[a.unknown] : null,
        installed: a.installed, latest: a.latest, firstSeenAt: firstSeen,
        rule: rule.mode, ruleWords: RULE_WORDS[rule.mode], afterDays: rule.mode === 'auto' ? rule.afterDays : null,
        dueAt: rule.mode === 'auto' && firstSeen && settings ? autoDueAt(firstSeen, rule.afterDays, ring, settings.ringDays) : null,
        deferral: deferral ? { id: deferral.id, until: deferral.until, reason: deferral.reason, wholeCustomer: deferral.endpointId === null } : null,
        update: refusal ? { possible: false, code: refusal.code, reason: refusal.message } : { possible: true, code: null, reason: null },
        runs: mine, cve: this.cveFor(cur, cves),
      };
    });
    const shown = apps.filter((x) => x.state !== 'not_installed' || x.runs.length > 0);
    return {
      supported: true as const, businessId: ep.customerId, inventoryAt: inv?.collectedAt ?? null, ring,
      setting: this.settingsView(row, settings, invalid),
      counts: tally(shown.map((x) => x.state)),
      notInstalled: apps.filter((x) => x.state === 'not_installed').length,
      apps: shown,
      mayDefer: !this.deferRefusal(actor),
      cveFeed: cves ? cves.feed : null,
    };
  }

  // ── One customer (Patching → Third-party updates) ────────────────────────

  async customerView(actor: ActorContext, businessId: unknown, now = new Date()) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const b = await this.customer(actor, businessId);
    const cat = this.catalog();
    const devices = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { customerId: b.id, status: { not: 'ARCHIVED' } }] },
      select: { ...EP_SELECT, inventory: { select: { software: true, collectedAt: true } } }, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: MAX_DEVICES + 1,
    });
    if (devices.length > MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${MAX_DEVICES} devices in this customer.` });
    const win = devices.filter((d) => isWindows(d.platform));
    const [{ row, settings, invalid }, latest, rel, deferrals, runs, mode, blackout] = await Promise.all([
      this.settingsOf(b.id), this.latestMap(cat), this.releases(), this.activeDeferrals(b.id, now), this.runsOf(win.map((d) => d.id)),
      this.actions.approvalModeForBusiness(actor, b.id).catch(() => null), this.blackouts.activeFor(b.id, now),
    ]);
    const cves = await this.customerCves(actor, b.id);
    // Whether each device could take a plan now (agent, signer, access, online): asked once per device that has an update to make, so a device is chosen only where the request would work.
    const deviceProblem = new Map<string, string | null>();
    if (settings?.enabled) {
      for (const d of win) {
        if (cat.some((cur) => assessApp(cur, d.inventory as Inv, latest.get(cur.id)!, now).state === 'update_available')) deviceProblem.set(d.id, await this.deviceRefusal(actor, d));
      }
    }
    const apps = cat.map((cur) => {
      const rule = ruleOf(settings, cur.id);
      const l = latest.get(cur.id)!;
      const firstSeen = l.version ? rel.get(`${cur.id}@${l.version}`) ?? null : null;
      const rows = win.map((d) => {
        const inv = d.inventory as Inv;
        const a = assessApp(cur, inv, l, now);
        const deferral = deferrals.find((x) => x.curatedId === cur.id && deferralHolds(x, d.id, now)) ?? null;
        const last = this.runsFor(runs, d.id, cur)[0];
        return {
          endpointId: d.id, name: d.hostname ?? d.name, online: d.isOnline, state: a.state, unknown: a.unknown, unknownWords: a.unknown ? UNKNOWN_WORDS[a.unknown] : null,
          installed: a.installed, deferred: !!deferral, last: last ? this.runView(last, cur, inv) : null,
          eligible: !this.updateRefusal(settings, cur, a, !!deferral) && !deviceProblem.get(d.id),
          problem: a.state === 'update_available' ? deviceProblem.get(d.id) ?? null : null,
        };
      }).filter((r) => r.state !== 'not_installed' || r.last);
      const custDeferral = deferrals.find((x) => x.curatedId === cur.id && x.endpointId === null) ?? null;
      return {
        curatedId: cur.id, name: cur.name, publisher: cur.publisher, wingetId: cur.wingetId, validation: cur.validation.state,
        latest: l.version, firstSeenAt: firstSeen, rule: rule.mode, ruleWords: RULE_WORDS[rule.mode], afterDays: rule.mode === 'auto' ? rule.afterDays : null,
        counts: tally(rows.map((r) => r.state)), devices: rows,
        deferral: custDeferral ? { id: custDeferral.id, until: custDeferral.until, reason: custDeferral.reason } : null,
        cve: this.cveFor(cur, cves),
      };
    });
    const autos = apps.filter((a) => a.rule === 'auto').length;
    const w = settings?.window ? autoWindow(settings.window, now) : null;
    const next = settings?.window ? nextOccurrence(now, settings.window) : null;
    const author = row && autos ? await this.authorProblem(row) : null;
    const live = mode === 'direct' ? await this.signed.live(b.id, now) : null;
    const auto = !autos ? null : {
      // What the sweep would do for this customer now, in words: the same checks, read live.
      sweep: ThirdPartyPatchingService.sweepEnabled() ? 'on' : 'off',
      blockedBy: !ThirdPartyPatchingService.sweepEnabled() ? 'The automatic sweep is switched off on this server (THIRD_PARTY_SWEEP=off).'
        : mode === 'direct' && !live ? 'This customer is in direct mode on the approval signer, which signs a plan at once with no person: automatic requests are made in direct mode only under a third-party update policy (approved once on the signer, as a Windows patch policy). Request each update by hand, or propose one.'
          : mode === null ? 'The approval signer did not answer, so nothing can be requested.'
            : blackout ? `The blackout "${blackout.name}" holds updates until ${blackout.endsAt.toISOString()}.`
              : author,
      windowOpen: !!w?.ok, nextWindow: next ? { start: next.start, end: next.end } : null,
    };
    const recent = await this.prisma.thirdPartyAutoRequest.findMany({ where: { customerId: b.id }, orderBy: { createdAt: 'desc' }, take: 20 });
    const names = new Map(win.map((d) => [d.id, d.hostname ?? d.name]));
    const index = await this.software.indexStatus();
    return {
      business: { id: b.id, name: b.name }, approval: mode,
      setting: this.settingsView(row, settings, invalid), mayEdit: !this.settingsRefusal(actor, b.id), editRefusal: this.settingsRefusal(actor, b.id), mayDefer: !this.deferRefusal(actor),
      index: { refreshedAt: index.refreshedAt, lastError: index.lastError },
      devices: win.length, notWindows: devices.length - win.length,
      totals: tally(apps.flatMap((a) => a.devices.map((d) => d.state))),
      apps, auto,
      deferrals: deferrals.map((d) => ({ id: d.id, curatedId: d.curatedId, endpointId: d.endpointId, device: d.endpointId ? names.get(d.endpointId) ?? null : null, until: d.until, reason: d.reason, createdAt: d.createdAt })),
      autoRequests: recent.map((r) => ({ at: r.createdAt, curatedId: r.curatedId, version: r.version, endpointId: r.endpointId, device: names.get(r.endpointId) ?? null, attempt: r.attempt, jobId: r.jobId, code: r.code, message: r.message })),
      cveFeed: cves ? cves.feed : null,
    };
  }

  /** Why the setting's author can no longer request on its behalf, or null. */
  private async authorProblem(row: { updatedById: string; tenantId: string | null; customerId: string }): Promise<string | null> {
    const a = await this.actors.contextFor(row.updatedById, row.tenantId ?? '', row.customerId).catch(() => null);
    if (!a) return 'Whoever last saved this setting no longer has access to this customer. Someone who may change it must save it again.';
    if (!this.software.mayEditBusinessCatalog(a, row.customerId)) return 'Whoever last saved this setting may no longer change the customer\'s software catalog. Someone who may must save it again.';
    return null;
  }

  // ── The setting ───────────────────────────────────────────────────────────

  async saveSettings(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const p = SaveSettingsDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const b = await this.customer(actor, p.data.businessId);
    const why = this.settingsRefusal(actor, b.id);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const s = ThirdPartySettings.safeParse(p.data.settings);
    if (!s.success) bad(s.error);
    const ids = new Set(this.catalog().map((c) => c.id));
    const unknownApp = Object.keys(s.data.apps).find((k) => !ids.has(k));
    if (unknownApp) throw new BadRequestException({ code: 'UNKNOWN_APP', message: `${unknownApp} is not in the curated catalog.` });
    assertFresh(freshMethod, { action: 'software.catalog' });
    const cur = await this.prisma.thirdPartyPatchSetting.findUnique({ where: { customerId: b.id } });
    if ((cur?.revision ?? 0) !== p.data.revision) throw new ConflictException({ code: 'SETTINGS_CHANGED', message: 'Someone changed this setting since you opened it. Reload and try again.' });
    const data = { enabled: s.data.enabled, defaultMode: s.data.defaultMode, apps: s.data.apps as Prisma.InputJsonValue, ringDays: s.data.ringDays, window: (s.data.window ?? Prisma.DbNull) as Prisma.InputJsonValue, updatedById: actor.userId, updatedAt: new Date() };
    await this.prisma.$transaction(async (tx) => {
      if (cur) {
        const u = await tx.thirdPartyPatchSetting.updateMany({ where: { customerId: b.id, revision: cur.revision }, data: { ...data, revision: cur.revision + 1 } });
        if (!u.count) throw new ConflictException({ code: 'SETTINGS_CHANGED', message: 'Someone changed this setting at the same moment. Reload and try again.' });
      } else {
        await tx.thirdPartyPatchSetting.create({ data: { customerId: b.id, tenantId: b.tenantId, ...data, revision: 1 } });
      }
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'THIRD_PARTY_SETTINGS_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id, resource: 'third_party_patch_setting', resourceId: b.id,
        meta: { before: cur ? readSettings(cur) : null, after: s.data, revision: (cur?.revision ?? 0) + 1, reason: p.data.reason },
      }) });
    }).catch((e) => {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'SETTINGS_CHANGED', message: 'Someone saved this setting at the same moment. Reload and try again.' });
      throw e;
    });
    return this.customerView(actor, b.id);
  }

  // ── The policy approved once on the signer (0.317, §328) ─────────────────

  /** Propose a revision of the customer's third-party policy: the setting's own fresh sign-in, then ThirdPartySignedPolicyService. */
  async proposeSignedPolicy(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const b = await this.customer(actor, (raw as { businessId?: unknown } | null)?.businessId);
    const why = this.settingsRefusal(actor, b.id);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    assertFresh(freshMethod, { action: 'software.catalog' });
    return this.signed.propose(actor, raw);
  }

  // ── Deferrals ─────────────────────────────────────────────────────────────

  async defer(actor: ActorContext, raw: unknown) {
    const p = DeferDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const b = await this.customer(actor, p.data.businessId);
    const why = this.deferRefusal(actor);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (!this.catalog().some((c) => c.id === p.data.curatedId)) throw new NotFoundException({ code: 'CURATED_NOT_FOUND', message: 'That application is not in the curated catalog.' });
    if (p.data.endpointId) {
      await this.acl.assertEndpointInScope(actor, p.data.endpointId, CAP.COMPUTERS_VIEW);
      const ep = await this.prisma.endpoint.findUnique({ where: { id: p.data.endpointId }, select: { customerId: true } });
      if (ep?.customerId !== b.id) throw new NotFoundException('Computer not found');
    }
    const now = new Date();
    const d = await this.prisma.$transaction(async (tx) => {
      const row = await tx.thirdPartyDeferral.create({ data: { tenantId: b.tenantId, customerId: b.id, endpointId: p.data.endpointId ?? null, curatedId: p.data.curatedId, until: new Date(now.getTime() + p.data.days * 86_400_000), reason: p.data.reason, createdById: actor.userId, createdAt: now } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'THIRD_PARTY_UPDATE_DEFERRED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id, resource: 'third_party_deferral', resourceId: row.id, meta: { curatedId: row.curatedId, endpointId: row.endpointId, until: row.until.toISOString(), reason: row.reason } }) });
      return row;
    });
    return { id: d.id, curatedId: d.curatedId, endpointId: d.endpointId, until: d.until, reason: d.reason };
  }

  async endDeferral(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Deferral not found');
    const d = await this.prisma.thirdPartyDeferral.findUnique({ where: { id } });
    if (!d) throw new NotFoundException('Deferral not found');
    await this.customer(actor, d.customerId).catch(() => { throw new NotFoundException('Deferral not found'); });
    if (d.endpointId) await this.acl.assertEndpointInScope(actor, d.endpointId, CAP.COMPUTERS_VIEW).catch(() => { throw new NotFoundException('Deferral not found'); });
    const why = this.deferRefusal(actor);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (d.endedAt) throw new ConflictException({ code: 'ALREADY_ENDED', message: 'This deferral has already ended.' });
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.thirdPartyDeferral.updateMany({ where: { id, endedAt: null }, data: { endedAt: new Date(), endedById: actor.userId } });
      if (!u.count) throw new ConflictException({ code: 'ALREADY_ENDED', message: 'This deferral has already ended.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'THIRD_PARTY_DEFERRAL_ENDED', actorId: actor.userId, actorIp: actor.ip, tenantId: d.tenantId ?? undefined, customerId: d.customerId, resource: 'third_party_deferral', resourceId: id, meta: { curatedId: d.curatedId, endpointId: d.endpointId, until: d.until.toISOString() } }) });
    });
    return { id, ended: true };
  }

  // ── A person's request ────────────────────────────────────────────────────

  /** The schedule of the next maintenance window's opening, and how many whole hours it lasts. */
  private nextWindowSchedule(s: Settings | null, now: Date) {
    if (!s?.window) throw new ConflictException({ code: 'NO_WINDOW', message: 'This customer has no third-party maintenance window. Set one, or request the update now.' });
    const o = nextOccurrence(now, s.window);
    if (!o) throw new ConflictException({ code: 'NO_WINDOW', message: 'The maintenance window has no next occurrence.' });
    const at = o.start > now ? o.start : now;
    const l = localTime(at, s.window.timezone);
    const p2 = (n: number) => String(n).padStart(2, '0');
    return { schedule: { local: `${l.y}-${p2(l.m)}-${p2(l.d)}T${p2(l.hh)}:${p2(l.mm)}`, timeZone: s.window.timezone }, hours: Math.max(1, Math.floor((o.end.getTime() - at.getTime()) / 3_600_000)) };
  }

  private async requestOne(actor: ActorContext, ep: Ep, cur: CuratedEntry, dto: { version: string; reason?: string; windowHours: number; when: 'now' | 'next_window' }, freshMethod: string | null, ctx: { settings: Settings | null; latest: Latest; deferrals: { curatedId: string; endpointId: string | null; until: Date; endedAt: Date | null }[]; now: Date }) {
    if (!isWindows(ep.platform)) throw new ConflictException({ code: 'NOT_WINDOWS', message: 'Third-party patching is Windows only.' });
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId: ep.id }, select: { software: true, collectedAt: true } });
    const a = assessApp(cur, inv, ctx.latest, ctx.now);
    const deferred = ctx.deferrals.some((d) => d.curatedId === cur.id && deferralHolds(d, ep.id, ctx.now));
    const r = this.updateRefusal(ctx.settings, cur, a, deferred);
    if (r) throw new ConflictException(r);
    if (a.latest !== dto.version) throw new ConflictException({ code: 'LATEST_CHANGED', message: `The newest ${cur.name} the index names is now ${a.latest}, not ${dto.version}. Reload and check it again.` });
    const w = dto.when === 'next_window' ? this.nextWindowSchedule(ctx.settings, ctx.now) : null;
    const out = await this.software.curatedUpdate(actor, ep.id, cur, dto.version, {
      reason: dto.reason ?? null, windowHours: w ? Math.min(dto.windowHours, w.hours) : dto.windowHours, freshMethod, ...(w ? { schedule: w.schedule } : {}),
    });
    await this.audit.log({
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      action: 'THIRD_PARTY_UPDATE_REQUESTED', resource: 'endpoint', resourceId: ep.id,
      meta: { curatedId: cur.id, packageId: cur.wingetId, from: a.installed, to: dto.version, jobId: out.job.id, when: dto.when },
    });
    return out;
  }

  async requestUpdate(actor: ActorContext, endpointId: string, curatedId: string, raw: unknown, freshMethod: string | null) {
    const p = UpdateRequestDto.safeParse(raw);
    if (!p.success) bad(p.error);
    if (!CURATED_ID_RE.test(curatedId)) throw new NotFoundException({ code: 'CURATED_NOT_FOUND', message: 'That application is not in the curated catalog.' });
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: EP_SELECT });
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    const cat = this.catalog();
    const cur = cat.find((c) => c.id === curatedId);
    if (!cur) throw new NotFoundException({ code: 'CURATED_NOT_FOUND', message: 'That application is not in the curated catalog.' });
    const now = new Date();
    const [{ settings }, latest, deferrals] = await Promise.all([this.settingsOf(ep.customerId), this.latestMap([cur]), this.activeDeferrals(ep.customerId, now)]);
    return this.requestOne(actor, ep, cur, p.data, freshMethod, { settings, latest: latest.get(cur.id)!, deferrals, now });
  }

  /** Several devices of one customer: one plan each, each checked as if requested alone; a result per device. */
  async bulkUpdate(actor: ActorContext, curatedId: string, raw: unknown, freshMethod: string | null) {
    const p = BulkUpdateDto.safeParse(raw);
    if (!p.success) bad(p.error);
    if (new Set(p.data.endpointIds).size !== p.data.endpointIds.length) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A device is named twice.' });
    const b = await this.customer(actor, p.data.businessId);
    const cur = this.catalog().find((c) => c.id === curatedId);
    if (!cur) throw new NotFoundException({ code: 'CURATED_NOT_FOUND', message: 'That application is not in the curated catalog.' });
    const now = new Date();
    const [{ settings }, latest, deferrals] = await Promise.all([this.settingsOf(b.id), this.latestMap([cur]), this.activeDeferrals(b.id, now)]);
    const results: ({ endpointId: string; ok: true; jobId: string; status: string } | { endpointId: string; ok: false; code: string; message: string })[] = [];
    for (const id of p.data.endpointIds) {
      try {
        await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
        const ep = await this.prisma.endpoint.findUnique({ where: { id }, select: EP_SELECT });
        if (!ep || ep.customerId !== b.id) throw new NotFoundException({ code: 'NOT_FOUND', message: 'Computer not found' });
        const out = await this.requestOne(actor, ep, cur, p.data, freshMethod, { settings, latest: latest.get(cur.id)!, deferrals, now });
        results.push({ endpointId: id, ok: true, jobId: out.job.id, status: out.job.status });
      } catch (e) {
        const c = codeOf(e);
        // A missing fresh sign-in refuses every device the same way: say it once, as the route's answer.
        if (c.code === 'STEP_UP_REQUIRED' && !results.length) throw e;
        results.push({ endpointId: id, ok: false, ...c });
      }
    }
    return { curatedId, version: p.data.version, requested: results.filter((r) => r.ok).length, refused: results.filter((r) => !r.ok).length, results };
  }

  // ── The automatic sweep ───────────────────────────────────────────────────

  async sweep(now = new Date()): Promise<{ proposed: number; refused: number } | null> {
    if (this.busy) return null;
    this.busy = true;
    let proposed = 0, refused = 0;
    try {
      let cat: CuratedEntry[];
      try { cat = this.catalog(); } catch { return null; }
      const latest = await this.latestMap(cat);
      await this.recordReleases(cat, latest);
      // 0.317 (§328): first, plans under third-party policies approved once on the signer (policySweep).
      const under = await this.policySweep(cat, now);
      proposed += under.proposed; refused += under.refused;
      const covered = under.covered;
      const rows = await this.prisma.thirdPartyPatchSetting.findMany({ where: { enabled: true }, orderBy: { customerId: 'asc' } });
      let budget = MAX_AUTO_PER_PASS;
      for (const row of rows) {
        if (budget <= 0) break;
        const s = readSettings(row);
        if (!s?.enabled) continue;
        const autos = cat.filter((c) => ruleOf(s, c.id).mode === 'auto');
        if (!autos.length) continue;
        const w = autoWindow(s.window, now);
        if (!w.ok) continue;
        if (await this.blackouts.activeFor(row.customerId, now)) continue;
        // Direct mode would sign at admission with no person (§58): nothing is requested automatically there.
        const pol = this.signer.configured() ? await this.signer.policy(row.customerId).catch(() => null) : null;
        if (pol?.status !== 200 || pol.body.approval === 'direct') continue;
        const actor = await this.actors.contextFor(row.updatedById, row.tenantId ?? '', row.customerId).catch(() => null);
        if (!actor || !this.software.mayEditBusinessCatalog(actor, row.customerId)) continue;
        const devices = await this.prisma.endpoint.findMany({
          where: { customerId: row.customerId, status: 'ACTIVE', isOnline: true },
          select: { ...EP_SELECT, inventory: { select: { software: true, collectedAt: true } } }, orderBy: { id: 'asc' }, take: MAX_DEVICES,
        });
        const win = devices.filter((d) => isWindows(d.platform) && d.agentVersion && agentVersionCompare(d.agentVersion, PUBLISHER_CHECK_MIN_AGENT) >= 0);
        if (!win.length) continue;
        const [rel, deferrals, runs, rings] = await Promise.all([this.releases(), this.activeDeferrals(row.customerId, now), this.runsOf(win.map((d) => d.id)), this.ringsOf(win.map((d) => d.id))]);
        for (const d of win) {
          for (const cur of autos) {
            if (budget <= 0) break;
            const rule = ruleOf(s, cur.id);
            if (rule.mode !== 'auto') continue;
            // 0.317 (§328): an application on a device under an active policy, with a usable feed, is the policy pass's.
            if (covered.has(`${d.id}|${cur.id}`)) continue;
            const a = assessApp(cur, d.inventory as Inv, latest.get(cur.id)!, now);
            if (a.state !== 'update_available' || !a.latest) continue;
            if (deferrals.some((x) => x.curatedId === cur.id && deferralHolds(x, d.id, now))) continue;
            const seen = rel.get(`${cur.id}@${a.latest}`);
            if (!seen || autoDueAt(seen, rule.afterDays, rings.get(d.id) ?? 0, s.ringDays) > now) continue;
            // A plan for this version already exists on this device (a person's, or an earlier pass's): never another.
            if (this.runsFor(runs, d.id, cur).some((r) => (r.job.params as { version?: string } | null)?.version === a.latest)) continue;
            const prior = await this.prisma.thirdPartyAutoRequest.findMany({ where: { endpointId: d.id, curatedId: cur.id, version: a.latest }, orderBy: { attempt: 'desc' } });
            if (prior.some((x) => x.jobId) || prior.length >= MAX_AUTO_ATTEMPTS || (prior[0] && now.getTime() - prior[0].createdAt.getTime() < AUTO_RETRY_MS)) continue;
            let claim;
            try {
              claim = await this.prisma.thirdPartyAutoRequest.create({ data: { customerId: row.customerId, endpointId: d.id, curatedId: cur.id, version: a.latest, attempt: prior.length + 1, code: 'CLAIMED', message: 'Asking for a plan.' } });
            } catch (e) {
              if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') continue;
              throw e;
            }
            budget--;
            try {
              const out = await this.software.curatedUpdate(actor, d.id, cur, a.latest, { reason: null, windowHours: w.hours, freshMethod: null, standing: true });
              await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { jobId: out.job.id, code: 'REQUESTED', message: `Plan ${out.job.id} is ${String(out.job.status).toLowerCase().replace(/_/g, ' ')}.` } });
              await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId, actorId: actor.userId, action: 'THIRD_PARTY_AUTO_PROPOSED', resource: 'endpoint', resourceId: d.id, meta: { curatedId: cur.id, packageId: cur.wingetId, from: a.installed, to: a.latest, jobId: out.job.id, attempt: claim.attempt, firstSeenAt: seen.toISOString(), afterDays: rule.afterDays } });
              proposed++;
            } catch (e) {
              const c = codeOf(e);
              await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { code: c.code, message: c.message } });
              await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId, actorId: actor.userId, action: 'THIRD_PARTY_AUTO_REFUSED', resource: 'endpoint', resourceId: d.id, meta: { curatedId: cur.id, to: a.latest, attempt: claim.attempt, code: c.code } });
              refused++;
            }
          }
        }
      }
    } catch (e) {
      this.logger.warn(`third-party sweep: ${(e as Error).message}`);
    } finally { this.busy = false; }
    return { proposed, refused };
  }

  /**
   * 0.317 (§328, pm.third-party-signed-policy): automatic updates under a
   * customer's third-party policy approved once on the approval signer (or,
   * exactly as a Windows patch policy, active at once in direct mode). The
   * update repository is relayed to the signer first, which verifies the
   * curated version feed from its own pinned root; each plan is asked for at
   * the feed's version, on behalf of the policy's author, and the signer
   * decides it. What the signer refuses falls back, in signed mode, to an
   * ordinary plan that waits for its approvers; in direct mode nothing does
   * (§58). Never in a blackout; one claimed attempt at a time, three at most.
   */
  private async policySweep(cat: CuratedEntry[], now: Date): Promise<{ proposed: number; refused: number; covered: Set<string> }> {
    let proposed = 0, refused = 0;
    const covered = new Set<string>();
    await this.signed.relayFeed();
    await this.signed.retryRevocations();
    const feed = await this.signed.feed();
    if (!feed?.feed?.usable) return { proposed, refused, covered };
    const rows = await this.prisma.thirdPartySignedPolicy.findMany({ where: { status: 'ACTIVE', revokedAt: null }, distinct: ['customerId'], orderBy: [{ customerId: 'asc' }, { revision: 'desc' }], select: { customerId: true, tenantId: true } });
    let budget = MAX_AUTO_PER_PASS;
    for (const row of rows) {
      if (budget <= 0) break;
      const live = await this.signed.live(row.customerId, now);
      if (!live) continue;
      if (await this.blackouts.activeFor(row.customerId, now)) continue;
      const pol = await this.signer.policy(row.customerId).catch(() => null);
      if (pol?.status !== 200) continue;
      const direct = pol.body.approval === 'direct';
      const author = await this.actors.contextFor(live.doc.createdBy.userId, row.tenantId ?? '', row.customerId).catch(() => null);
      if (!author || !this.software.mayEditBusinessCatalog(author, row.customerId)) continue;
      const ids = live.doc.rings.flat().map((c) => c.endpointId);
      const devices = await this.prisma.endpoint.findMany({
        where: { id: { in: ids }, customerId: row.customerId, status: 'ACTIVE', isOnline: true },
        select: { ...EP_SELECT, inventory: { select: { software: true, collectedAt: true } } }, orderBy: { id: 'asc' },
      });
      const win = devices.filter((d) => isWindows(d.platform) && d.agentVersion && agentVersionCompare(d.agentVersion, PUBLISHER_CHECK_MIN_AGENT) >= 0);
      if (!win.length) continue;
      const [deferrals, runs] = await Promise.all([this.activeDeferrals(row.customerId, now), this.runsOf(win.map((d) => d.id))]);
      const apps = cat.filter((c) => live.doc.apps.some((a) => a.id === c.id) && feed.feed!.apps.some((a) => a.id === c.id));
      for (const id of ids) for (const cur of apps) covered.add(`${id}|${cur.id}`);
      for (const d of win) {
        for (const cur of apps) {
          if (budget <= 0) break;
          if (deferrals.some((x) => x.curatedId === cur.id && deferralHolds(x, d.id, now))) continue;
          const tp = this.policyCandidate(live, feed, cur, d, now);
          if (!tp) continue;
          if (this.runsFor(runs, d.id, cur).some((r) => (r.job.params as { version?: string } | null)?.version === tp.version)) continue;
          if (tp.ring > 0 && !(await this.ringSigned(row.customerId, tp.deploymentId, tp.ring - 1))) continue;
          const claim = await this.claim(row.customerId, d.id, cur.id, tp.version, now);
          if (!claim) continue;
          budget--;
          const out = await this.askUnderPolicy(author, live, cur, d, tp, claim, row, direct);
          if (out === 'refused') refused++; else proposed++;
        }
      }
    }
    return { proposed, refused, covered };
  }

  /** One claimed attempt per device, application and version (at most three, an hour apart, none once a plan exists), or null. */
  private async claim(customerId: string, endpointId: string, curatedId: string, version: string, now: Date) {
    const prior = await this.prisma.thirdPartyAutoRequest.findMany({ where: { endpointId, curatedId, version }, orderBy: { attempt: 'desc' } });
    if (prior.some((x) => x.jobId) || prior.length >= MAX_AUTO_ATTEMPTS || (prior[0] && now.getTime() - prior[0].createdAt.getTime() < AUTO_RETRY_MS)) return null;
    try {
      return await this.prisma.thirdPartyAutoRequest.create({ data: { customerId, endpointId, curatedId, version, attempt: prior.length + 1, code: 'CLAIMED', message: 'Asking for a plan.' } });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') return null;
      throw e;
    }
  }

  /**
   * 0.317 (§328): what a plan under the policy would be for this device and
   * application now, or null: the application in the document and in the
   * feed the signer verified (usable), the device in a ring, the version newer
   * than what its inventory shows, the days passed since the signer first saw
   * the version, and the policy's window open with an hour left. The signer
   * decides it again from its own copies; this only avoids asking in vain.
   */
  private policyCandidate(live: LivePolicy, feed: CuratedFeedView | null, cur: CuratedEntry, d: { id: string; inventory: unknown }, now: Date) {
    const mine = live.doc.apps.find((a) => a.id === cur.id);
    const fa = feed?.feed?.usable ? feed.feed.apps.find((a) => a.id === cur.id) : null;
    if (!mine || !fa || !fa.firstSeenAt) return null;
    const ring = live.doc.rings.findIndex((r) => r.some((c) => c.endpointId === d.id));
    if (ring < 0) return null;
    const a = assessApp(cur, d.inventory as Inv, { version: fa.version, indexAt: now }, now);
    if (a.state !== 'update_available') return null;
    if (Date.parse(fa.firstSeenAt) + (mine.afterDays + ring * live.doc.ringDays) * 86_400_000 > now.getTime()) return null;
    const w = autoWindow(live.doc.window, now);
    if (!w.ok) return null;
    return { version: fa.version, ring, deploymentId: deploymentIdFor(cur.id, fa.version), hours: w.hours, installed: a.installed };
  }

  /** Has the signer signed a plan for this ring of this version's deployment (any device)? Read from the plans this portal holds. */
  private async ringSigned(customerId: string, deploymentId: string, ring: number) {
    const n = await this.prisma.actionJob.count({ where: {
      customerId, actionId: SOFTWARE_INSTALL.id, status: { notIn: ['REJECTED', 'CANCELED', 'EXPIRED', 'AWAITING_APPROVAL'] },
      AND: [{ plan: { path: ['display', 'deployment', 'id'], equals: deploymentId } }, { plan: { path: ['display', 'deployment', 'ring'], equals: ring } }],
    } });
    return n > 0;
  }

  /**
   * Ask for one plan under the policy. Signed by the signer: done. Refused:
   * in signed mode the same version is asked for as an ordinary plan that
   * waits for its approvers (the owner's rule: anything the signer refuses
   * falls back to approvers); in direct mode nothing is asked (§58).
   */
  private async askUnderPolicy(
    author: ActorContext, live: LivePolicy, cur: CuratedEntry, d: { id: string }, tp: { version: string; ring: number; deploymentId: string; hours: number; installed: string | null },
    claim: { id: string; attempt: number }, row: { tenantId: string | null; customerId: string }, direct: boolean,
  ): Promise<'signed' | 'fallback' | 'refused'> {
    const start = new Date();
    const window = { notBefore: start, notAfter: new Date(start.getTime() + tp.hours * 3_600_000) };
    try {
      const out = await this.software.curatedUpdate(author, d.id, cur, tp.version, {
        reason: null, windowHours: tp.hours, freshMethod: null, standing: AUTOMATIC,
        thirdParty: { policyId: live.id, digest: live.digest, policyName: live.name, deploymentId: tp.deploymentId, ring: tp.ring, rings: live.doc.rings.length, window },
      });
      await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { jobId: out.job.id, code: 'SIGNED_UNDER_POLICY', message: `Plan ${out.job.id} was signed by the approval signer under the third-party policy (revision ${live.doc.revision}).` } });
      await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId, actorId: author.userId, action: 'THIRD_PARTY_AUTO_PROPOSED', resource: 'endpoint', resourceId: d.id, meta: { curatedId: cur.id, packageId: cur.wingetId, from: tp.installed, to: tp.version, jobId: out.job.id, attempt: claim.attempt, underPolicy: live.id, revision: live.doc.revision, ring: tp.ring, direct } });
      return 'signed';
    } catch (e) {
      const c = codeOf(e);
      const signerCode = e instanceof HttpException ? (e.getResponse() as { signerCode?: string | null }).signerCode ?? null : null;
      await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId, actorId: author.userId, action: 'THIRD_PARTY_AUTO_REFUSED', resource: 'endpoint', resourceId: d.id, meta: { curatedId: cur.id, to: tp.version, attempt: claim.attempt, code: c.code, signerCode, underPolicy: live.id } });
      if (direct || c.code !== 'POLICY_REFUSED') {
        await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { code: c.code, message: c.message } });
        return 'refused';
      }
      try {
        const out = await this.software.curatedUpdate(author, d.id, cur, tp.version, { reason: null, windowHours: tp.hours, freshMethod: null, standing: AUTOMATIC });
        await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { jobId: out.job.id, code: 'REQUESTED', message: `The approval signer refused it under the policy (${signerCode ?? c.code}); plan ${out.job.id} waits for its approvers.` } });
        return 'fallback';
      } catch (e2) {
        const c2 = codeOf(e2);
        await this.prisma.thirdPartyAutoRequest.update({ where: { id: claim.id }, data: { code: c2.code, message: c2.message } });
        return 'refused';
      }
    }
  }
}

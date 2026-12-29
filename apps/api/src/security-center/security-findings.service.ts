import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { isWindows } from '../diagnostics-catalog/snapshot-schedule';
import { thirdPartyAntivirus } from '../diagnostics-catalog/interpret';
import {
  ASSESSED_KEYS, CONTROLS, CONTROLS_VERSION, DEFAULT_FRESHNESS_MS, INVENTORY_KEY, controlsForKey, controlsForPlatform, coverageOf, detectAuthority, deviceControlReport, effectiveAuthority, effectiveStatus,
  fingerprintOf, isStale, partialNote, providerOf, type Authority, type Control, type ControlStatus,
} from './controls';
import { assessedPlatform, parsePosixFacts } from './posix-facts';
import { notExceptableWhy } from './exceptions';
import { SecurityExceptionsService } from './security-exceptions.service';
import { SecurityRemediationRequestsService } from './security-remediation-requests.service';
import { NO_SIGNALS, signalNote, withSignals } from './authority-signals';
import { readManagementSignals } from './management-signals';

/** 0.128: the security_baseline result that says who manages each setting, and when it was read. */
interface AuthorityEvidence { result: unknown; at: Date }
/** The collector key whose result carries the authority readings (catalog.ts AUTHORITY_HINTS and the rest). */
const AUTHORITY_KEY = 'security_baseline';
const DEFENDER_KEY = 'defender_status';

/** The facts of a completed security run that assessment needs. */
export interface CompletedRun {
  id: string;
  endpointId: string;
  key: string;
  result: unknown;
  completedAt: Date;
  requestedById: string | null;
}

/**
 * Stored security findings (0.120, sec.assessment-windows, §114).
 *
 * The only writer of EndpointSecurityFinding and SecurityFindingEvent.
 * `assess` is called from one place — DiagnosticsCatalogService.report, when
 * a security check's result has been stored — and judges that result with
 * the controls that read its key. Writes are conditional on the evidence
 * being newer than what is stored, so two results arriving out of order
 * never put an older reading on top. Nothing is audited per finding: a
 * daily check on every device would bury the audit log, as automatic
 * snapshots would (§50); the run itself is the record.
 *
 * 0.126 (sec.assessment-posix, §119): `assessInventory` is the second way
 * in, for the read-only Linux and macOS agents, whose security facts arrive
 * with their inventory result. It is called from one place,
 * EndpointInventoryService.completeCommand, and writes through the same
 * `store` as `assess`.
 *
 * 0.128 (sec.policy-authority, §121): each finding also records who manages
 * its setting on the device (`authority`, controls.ts detectAuthority), read
 * from the newest security_baseline result: with the judgement when the run
 * is that result or another key's finding is written, and, when a baseline
 * arrives, on the other keys' findings whose reading is older (one
 * conditional update each). Authority is not part of the judgement or its
 * fingerprint, so nothing about a finding's status or exceptions moves.
 *
 * 0.153 (sec.remediation-request-act, §145): after a judgement is written,
 * the computer's open fix requests whose finding now reads a fresh pass are
 * closed by their one writer (SecurityRemediationRequestsService
 * .resolvePassed); a failure there is logged and never fails the
 * assessment.
 *
 * Reads (`forDevice`) go through the same scope and visibility rule as the
 * diagnostics reads (computers:view, assertEndpointInScope and
 * endpointVisibilityWhere), and compute staleness on read: a finding past
 * its control's freshness limit is unknown.
 */
@Injectable()
export class SecurityFindingsService {
  private readonly logger = new Logger(SecurityFindingsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly exceptions: SecurityExceptionsService,
    private readonly remediation: SecurityRemediationRequestsService,
  ) {}

  /** Judge one completed security run and store what changed. Never throws into the caller. */
  async assess(run: CompletedRun): Promise<{ written: number; events: number }> {
    if (!(ASSESSED_KEYS as readonly string[]).includes(run.key)) return { written: 0, events: 0 };
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: run.endpointId }, select: { tenantId: true, customerId: true, platform: true } });
      // A pooled computer has no business to keep findings for (§70), and only Windows is assessed here.
      if (!ep?.tenantId || !ep.customerId || !isWindows(ep.platform)) return { written: 0, events: 0 };
      const controls = controlsForKey(run.key);
      const auth = run.key === AUTHORITY_KEY ? { result: run.result, at: run.completedAt } : controls.some((c) => c.authority) ? await this.latestBaseline(run.endpointId) : null;
      const r = await this.store(run, controls, { tenantId: ep.tenantId, customerId: ep.customerId }, auth);
      if (run.key === AUTHORITY_KEY) await this.refreshAuthority(run.endpointId, { result: run.result, at: run.completedAt });
      return r;
    } catch (e) {
      // A finding that could not be stored is a missing finding (unknown), never a passing one.
      this.logger.warn(`Security assessment of run ${run.id} failed: ${String(e)}`);
      return { written: 0, events: 0 };
    }
  }

  /**
   * 0.126 (sec.assessment-posix, §119): judge the security facts a Linux or
   * macOS agent reported with an INVENTORY_REFRESH result. Called once, from
   * EndpointInventoryService.completeCommand, after the command's SUCCEEDED
   * write. Only that computer's own platform's controls are judged, from the
   * facts posix-facts.ts keeps; a report with none (an agent before 0.126)
   * writes nothing, and what is stored ages into unknown. Never throws.
   */
  async assessInventory(endpointId: string, commandId: string, raw: unknown, completedAt: Date): Promise<{ written: number; events: number }> {
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { tenantId: true, customerId: true, platform: true } });
      const platform = assessedPlatform(ep?.platform);
      // Pooled (§70), Windows (judged from its diagnostics, above) or unknown: nothing here.
      if (!ep?.tenantId || !ep.customerId || (platform !== 'macos' && platform !== 'linux')) return { written: 0, events: 0 };
      const facts = parsePosixFacts(platform, raw);
      if (!facts) return { written: 0, events: 0 };
      const run: CompletedRun = { id: commandId, endpointId, key: INVENTORY_KEY, result: facts, completedAt, requestedById: null };
      // 0.145 (sec.posix-authority, §137): the same facts carry the presence traces each control's authority is read from.
      return await this.store(run, controlsForPlatform(platform), { tenantId: ep.tenantId, customerId: ep.customerId }, { result: facts, at: completedAt });
    } catch (e) {
      this.logger.warn(`Security assessment of inventory ${commandId} failed: ${String(e)}`);
      return { written: 0, events: 0 };
    }
  }

  /** 0.128: the newest completed security_baseline result of a computer, for the authority of the other keys' findings. */
  private latestBaseline(endpointId: string): Promise<AuthorityEvidence | null> {
    return this.latestRun(endpointId, AUTHORITY_KEY);
  }

  private async latestRun(endpointId: string, key: string): Promise<AuthorityEvidence | null> {
    const r = await this.prisma.diagnosticRun.findFirst({
      where: { endpointId, key, status: 'COMPLETED', completedAt: { not: null } },
      orderBy: { completedAt: 'desc' }, select: { result: true, completedAt: true },
    });
    return r?.completedAt ? { result: r.result, at: r.completedAt } : null;
  }

  /**
   * 0.128: who manages one control's setting, and when that was read. A
   * control that declares how (`authority`) is read from the baseline
   * result, or left as it is when there is none; any other control records
   * what its own judge said (managedBy), or unknown — never none.
   */
  private authorityFor(c: Control, managedBy: Authority | null, completedAt: Date, auth: AuthorityEvidence | null): { authority: Authority; authorityCheckedAt: Date } | null {
    if (!c.authority) return { authority: managedBy ?? 'unknown', authorityCheckedAt: completedAt };
    return auth ? { authority: detectAuthority(c.authority, auth.result), authorityCheckedAt: auth.at } : null;
  }

  /** 0.128: a new baseline's authority on the other keys' findings of the computer, each only over an older reading. */
  private async refreshAuthority(endpointId: string, auth: AuthorityEvidence): Promise<void> {
    for (const c of CONTROLS) {
      if (!c.authority || c.platform !== 'windows' || c.key === AUTHORITY_KEY) continue;
      await this.prisma.endpointSecurityFinding.updateMany({
        where: { endpointId, controlId: c.id, OR: [{ authorityCheckedAt: null }, { authorityCheckedAt: { lt: auth.at } }] },
        data: { authority: detectAuthority(c.authority, auth.result), authorityCheckedAt: auth.at },
      });
    }
  }

  /** The one write path: each control's judgement of `run`, conditional on the evidence being newer than what is stored. */
  private async store(run: CompletedRun, controls: Control[], ep: { tenantId: string; customerId: string }, auth: AuthorityEvidence | null): Promise<{ written: number; events: number }> {
    const evidenceAt = run.completedAt.toISOString();
    let written = 0, events = 0;
    for (const c of controls) {
      const j = c.judge(run.result, evidenceAt);
      const fingerprint = fingerprintOf(c.id, j.status, j.basis);
      const evidence = j.evidence.slice(0, 500) || '—';
      const data = {
        category: c.category, severity: c.severity, status: j.status, evidence, basis: j.basis as Prisma.InputJsonValue,
        fingerprint, method: c.method, runId: run.id, managedBy: j.managedBy, checkedAt: run.completedAt, assessedAt: new Date(),
      };
      const who = this.authorityFor(c, j.managedBy, run.completedAt, auth);
      const r = await this.prisma.$transaction(async (tx) => {
        const prev = await tx.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: run.endpointId, controlId: c.id } }, select: { status: true, checkedAt: true, authorityCheckedAt: true } });
        if (prev && prev.checkedAt >= run.completedAt) return { wrote: false, event: false };
        // The authority goes with the judgement only over an older reading of it.
        const authority = who && (!prev?.authorityCheckedAt || prev.authorityCheckedAt <= who.authorityCheckedAt) ? who : {};
        if (!prev) {
          try {
            await tx.endpointSecurityFinding.create({ data: { ...data, ...authority, endpointId: run.endpointId, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, statusSince: run.completedAt } });
          } catch (e) {
            // Another result for this computer created it first; the next one will update it.
            if ((e as { code?: string })?.code === 'P2002') return { wrote: false, event: false };
            throw e;
          }
        } else {
          // Conditional: only over an older reading, as read above.
          const n = await tx.endpointSecurityFinding.updateMany({
            where: { endpointId: run.endpointId, controlId: c.id, checkedAt: prev.checkedAt },
            data: { ...data, ...authority, tenantId: ep.tenantId, customerId: ep.customerId, ...(prev.status !== j.status ? { statusSince: run.completedAt } : {}) },
          });
          if (!n.count) return { wrote: false, event: false };
        }
        const changed = !prev || prev.status !== j.status;
        if (changed) {
          await tx.securityFindingEvent.create({
            data: { endpointId: run.endpointId, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, fromStatus: prev?.status ?? null, toStatus: j.status, fingerprint, checkedAt: run.completedAt },
          });
        }
        return { wrote: true, event: changed };
      });
      if (r.wrote) written++;
      if (r.event) events++;
    }
    // 0.124: a one-computer exception whose evidence just moved ends now (evidence_changed), not at the next sweep.
    if (written) await this.exceptions.reconcileEndpoint(run.endpointId);
    // 0.153 (sec.remediation-request-act, §145): a PSA's fix request closes when its finding now reads a fresh pass.
    if (written) {
      try {
        await this.remediation.resolvePassed(run.endpointId);
      } catch (e) {
        // Left open: the next stored judgement asks again. Never fails the assessment.
        this.logger.warn(`Remediation request check after run ${run.id} failed: ${String(e)}`);
      }
    }
    return { written, events };
  }

  /**
   * One computer's findings: every control, its stored judgement or none,
   * the effective status (stale is unknown), coverage and freshness, and
   * the recent status changes.
   */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: { id: true, platform: true, customerId: true } });
    if (!ep) throw new NotFoundException('Computer not found');
    // 0.126: Windows, macOS and Linux are assessed, each against its own controls.
    const platform = assessedPlatform(ep.platform);
    const supported = platform !== null;
    const now = Date.now();
    const [rows, events, signalMap, baseline, defenderRun] = await Promise.all([
      this.prisma.endpointSecurityFinding.findMany({ where: { endpointId } }),
      this.prisma.securityFindingEvent.findMany({ where: { endpointId }, orderBy: { at: 'desc' }, take: 50 }),
      // 0.142 (sec.policy-authority, §134): an MDM or ConfigMgr on this device, from its stored Windows Update scan.
      readManagementSignals(this.prisma, [endpointId], now),
      // 0.243 (sec.device-control, §239): the newest baseline's device-control section, Windows only.
      platform === 'windows' ? this.latestBaseline(endpointId) : Promise.resolve(null),
      // 0.254 (sec.edr-integrations, §256): the newest Defender check's Security Center products, Windows only.
      platform === 'windows' ? this.latestRun(endpointId, DEFENDER_KEY) : Promise.resolve(null),
    ]);
    const signals = signalMap.get(endpointId) ?? NO_SIGNALS;
    const byId = new Map(rows.map((r) => [r.controlId, r]));
    const controls = platform ? controlsForPlatform(platform) : [];
    // 0.124: the exception that holds on each current failure (exceptions.ts), and whether this person may grant one here.
    const currentFails = rows.filter((r) => { const c = CONTROLS.find((x) => x.id === r.controlId); return !!c && c.platform === platform && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const [held, canConfigure] = await Promise.all([
      supported ? this.exceptions.holdingFor(currentFails, now) : Promise.resolve(new Map<string, { id: string; scopeKind: string; expiresAt: string }>()),
      this.exceptions.configurable(actor, [endpointId]).then((s) => s.has(endpointId)),
    ]);
    const findings = controls.map((c) => {
      const row = byId.get(c.id);
      const stale = row ? isStale(c, row.checkedAt, now) : false;
      const effective: ControlStatus = row ? effectiveStatus(c, row.status, row.checkedAt, now) : 'unknown';
      return {
        controlId: c.id, category: c.category, severity: c.severity, critical: c.critical,
        title: c.title, why: c.why, fix: c.fix, key: c.key, path: c.path, method: c.method, freshnessHours: Math.round(c.freshnessMs / 3_600_000),
        status: effective,
        exceptable: notExceptableWhy(c.id) === null,
        notExceptableWhy: notExceptableWhy(c.id),
        // An excepted finding keeps its real status; this only names the exception (never its reason).
        exception: row ? held.get(row.id) ?? null : null,
        stored: row ? { id: row.id, status: row.status, evidence: row.evidence, fingerprint: row.fingerprint, managedBy: row.managedBy, checkedAt: row.checkedAt, assessedAt: row.assessedAt, statusSince: row.statusSince, runId: row.runId } : null,
        // 0.128 (§121): who manages the setting on the device; a stale or missing reading is unknown, never none.
        // 0.142: a setting with no listed location on a device an MDM or ConfigMgr manages is not known, never none (authority-signals.ts).
        authority: row ? withSignals(effectiveAuthority(c, row.authority, row.authorityCheckedAt, now), signals) : 'unknown',
        authorityCheckedAt: row?.authorityCheckedAt ?? null,
        authorityUndetectable: c.authority?.undetectable ?? null,
        stale,
        // 0.170 (§160): when a stored finding stops counting (its control's freshness limit), the antivirus product it reads, and a partial count in words.
        staleAt: row ? new Date(row.checkedAt.getTime() + c.freshnessMs) : null,
        // 0.254 (§256): a third-party product the finding was judged on is named instead (providerOf).
        provider: providerOf(c, row),
        partial: row ? partialNote(c, row.basis) : null,
        reason: !row ? 'not_checked' : stale ? 'stale' : null,
      };
    });
    const cov = coverageOf(findings.map((f) => f.status));
    const decidedAt = findings.filter((f) => f.status === 'pass' || f.status === 'fail').map((f) => f.stored!.checkedAt.getTime());
    return {
      supported,
      platform,
      // Where the evidence comes from: the daily security checks (Windows) or the agent's inventory pass (macOS, Linux).
      source: platform === 'windows' ? 'diagnostics' : platform ? 'inventory' : null,
      controlsVersion: CONTROLS_VERSION,
      canConfigure,
      // A group or customer-wide exception needs whole-customer reach (the server checks it again).
      canWiden: canConfigure && this.exceptions.mayWiden(actor, ep.customerId),
      excepted: findings.filter((f) => f.exception).length,
      coverage: { ...cov, ratio: cov.applicable ? Math.round((cov.decided / cov.applicable) * 1000) / 1000 : null },
      // The oldest evidence that decided anything: how old the picture is.
      oldestDecidedAt: decidedAt.length ? new Date(Math.min(...decidedAt)).toISOString() : null,
      newestCheckedAt: rows.length ? new Date(Math.max(...rows.map((r) => r.checkedAt.getTime()))).toISOString() : null,
      findings,
      // 0.142 (sec.policy-authority): the device's management signals and what they change.
      managementSignals: { known: signals.known, signals: signals.signals, scannedAt: signals.scannedAt === null ? null : new Date(signals.scannedAt).toISOString(), note: signalNote(signals) },
      events: events.map((e) => ({ controlId: e.controlId, fromStatus: e.fromStatus, toStatus: e.toStatus, checkedAt: e.checkedAt, at: e.at })),
      deviceControl: deviceControlView(platform, baseline, now),
      antivirusProducts: antivirusProductsView(platform, defenderRun, now),
    };
  }
}

/**
 * 0.243 (sec.device-control, §239): the device-control report for the
 * device's Security tab, reported only. Windows: the newest completed
 * security_baseline result's section (controls.ts deviceControlReport), with
 * when it was read and whether that is older than the controls' freshness
 * limit. macOS and Linux: `not_collected`, said plainly; nothing is
 * simulated. Another platform, or Windows never checked: no report.
 */
export function deviceControlView(platform: string | null, baseline: AuthorityEvidence | null, now: number) {
  if (platform === 'macos' || platform === 'linux') {
    return { collected: false as const, reason: 'not_collected' as const, platform, report: null, checkedAt: null, stale: false };
  }
  if (platform !== 'windows') return { collected: false as const, reason: 'unsupported' as const, platform, report: null, checkedAt: null, stale: false };
  if (!baseline) return { collected: false as const, reason: 'not_checked' as const, platform, report: null, checkedAt: null, stale: false };
  const report = deviceControlReport(baseline.result);
  return {
    collected: report.reported, reason: report.reported ? null : ('agent_too_old' as const), platform, report,
    checkedAt: baseline.at.toISOString(), stale: now - baseline.at.getTime() > DEFAULT_FRESHNESS_MS,
  };
}

/**
 * 0.254 (sec.edr-integrations, §256): the antivirus, antispyware and
 * firewall products Windows Security Center lists, for the device's Security
 * tab, from the newest completed defender_status run, with which one (if
 * any) is judged to be protecting the device in Defender's place.
 *
 * Reported as Security Center says it: a product's own word, decoded by an
 * unofficial reading of productState (interpret.ts decodeProductState). It
 * is not a vendor API and not EDR telemetry. Windows Server has no Security
 * Center: `not_available`, never "none installed". macOS and Linux:
 * `not_collected`. Windows never checked: `not_checked`. A reading from an
 * agent before 0.254 that never said: `not_reported`.
 */
export function antivirusProductsView(platform: string | null, run: AuthorityEvidence | null, now: number) {
  const base = { platform, checkedAt: null as string | null, stale: false, defender: null as null | { supported: boolean; realTimeProtection: boolean | null; runningMode: string | null }, protectedBy: [] as string[] };
  if (platform === 'macos' || platform === 'linux') return { ...base, reason: 'not_collected' as const, securityCenter: null };
  if (platform !== 'windows') return { ...base, reason: 'unsupported' as const, securityCenter: null };
  if (!run) return { ...base, reason: 'not_checked' as const, securityCenter: null };
  const r = (run.result && typeof run.result === 'object' ? run.result : {}) as Record<string, unknown>;
  const third = thirdPartyAntivirus(r);
  const rtp = typeof r.realTimeProtectionEnabled === 'boolean' ? r.realTimeProtectionEnabled : null;
  return {
    ...base,
    reason: null,
    checkedAt: run.at.toISOString(),
    stale: now - run.at.getTime() > DEFAULT_FRESHNESS_MS,
    defender: { supported: r.supported === true, realTimeProtection: r.supported === true ? rtp : null, runningMode: typeof r.runningMode === 'string' ? r.runningMode : null },
    // The products judged to protect in Defender's place (the same rule as the findings): only when Defender's real-time protection is not on.
    protectedBy: r.supported === true && rtp === true ? [] : third.on.map((p) => p.name),
    securityCenter: third.reading,
  };
}

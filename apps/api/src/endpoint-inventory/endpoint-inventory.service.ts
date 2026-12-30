import { ActorResolverService } from '../rbac/actor-resolver.service';
import { AccessControlService } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AbuseGuardService } from '../security-controls/abuse-guard.service';
import { Injectable, Logger, BadRequestException, Optional, Inject, type OnApplicationBootstrap } from '@nestjs/common';
import { networkFactsOf } from './network-facts';
import { LinuxUpdatesService } from '../linux-updates/linux-updates.service';
import { Prisma, EndpointCommandType } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { Posture } from '../patching/posture';
import { KB_RE, cleanCves } from '../patching/references';
import { diffInventory, sanitizePrinters, sanitizeSoftware, type InvSnapshot } from '../monitoring/engine';
import { sanitizeProgramSigners } from './program-signers';
import { redactSecurityEvent } from '../event-log-collection/redact';
import { sanitizeUserPrinters } from './user-printers';
import { MetricsService } from '../metrics/metrics.service';
import { SecurityFindingsService } from '../security-center/security-findings.service';
import { MdmCorrelationService } from '../mdm-correlation/mdm-correlation.service';
import { SecurityKevExposureService } from '../security-center/security-kev-exposure.service';

/**
 * What a managed computer knows about itself, and the queue that asks it.
 *
 * Two rules shape everything in this file.
 *
 * **Nothing an endpoint sends is trusted as-is.** The heartbeat is a public
 * route called by a machine, so every field arriving from it goes through the
 * sanitisers below before it reaches a column: strings are clamped, numbers are
 * range-checked, arrays are truncated, and anything unrecognised is dropped
 * rather than stored. A managed computer that has been taken over must not be
 * able to fill a shared database with a 50 MB "hostname", or park megabytes of
 * log text in a JSONB column.
 *
 * **A command is a fixed collection, never a shell.** `EndpointCommandType` has
 * three values and each one maps to a specific read-only query on the agent
 * side. There is deliberately no "run this script" type: the whole point of
 * staging work for a SYSTEM-level agent through the database is that a
 * compromise of the console cannot become arbitrary execution across a fleet.
 * Adding such a type would undo every other protection in this repo.
 */

/** Windows event logs a technician may read. Anything else is rejected. */
export const ALLOWED_EVENT_LOGS = [
  'Application',
  'System',
  'Security',
  'Setup',
  'Windows PowerShell',
] as const;
export type AllowedEventLog = (typeof ALLOWED_EVENT_LOGS)[number];

/**
 * Windows event levels, by their `Get-WinEvent` numeric value.
 *
 * Level 0 is not a mistake and not a gap. It is `LogAlways`, and it is what
 * almost every entry in the **Security** log is: Event Viewer displays those
 * as Information, but they are not level 4. A filter of Critical/Error/Warning
 * — the obvious default for troubleshooting — returns literally nothing from
 * the Security log, which reads as a broken feature rather than a filter that
 * excluded everything.
 */
export const EVENT_LEVELS: Record<number, string> = {
  0: 'Information',
  1: 'Critical',
  2: 'Error',
  3: 'Warning',
  4: 'Information',
  5: 'Verbose',
};

const MAX_EVENTS = 200;
const MAX_SINCE_HOURS = 24 * 14;
// Event messages are truncated on the agent and again here. 200 events at
// 2000 characters is ~400 KB of JSON, which is what sets the API's 1 MB body
// limit in main.ts — raise one without the other and a full Security-log page
// comes back as a 413 that looks like the endpoint went offline.
const MAX_MESSAGE_CHARS = 2000;

/** How long a staged command is worth handing out before it is written off. */
const COMMAND_TTL_MINUTES = 30;

/**
 * How many heartbeats may be handed the same command. An agent that keeps
 * collecting a command and never reports back cannot run it — retrying forever
 * would mean a queue that never drains and an endpoint that spends every
 * heartbeat on work that fails.
 */
const MAX_DISPATCHES = 4;

/**
 * Commands handed out per heartbeat. Two, so an operator's event-log request is
 * not stuck behind an automatic inventory pass for another three minutes.
 */
const COMMANDS_PER_HEARTBEAT = 2;

/**
 * Automatic re-collection cadence. Inventory is a handful of CIM queries; an
 * update scan spins up the Windows Update agent and hits the network, so it
 * runs far less often.
 */
const INVENTORY_STALE_HOURS = 6;
const UPDATE_SCAN_STALE_HOURS = 12;
/** How long an automatic collection that came back failed waits before it is staged again. */
const FAILED_RETRY_HOURS = 1;

// Control characters have no legitimate use in any of these fields, and a
// stray carriage return in a hostname is the kind of thing that corrupts a log
// line somewhere far away from here. Stripping them is the point, so the lint
// rule against matching them is exactly backwards in this one place.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;

// --- Sanitisers -------------------------------------------------------------

function str(v: unknown, max: number): string | undefined {
  if (typeof v !== 'string') return undefined;
  const clean = v.replace(CONTROL_CHARS, ' ').trim();
  if (!clean) return undefined;
  return clean.slice(0, max);
}

function int(v: unknown, min: number, max: number): number | undefined {
  const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN;
  if (!Number.isFinite(n)) return undefined;
  const r = Math.round(n);
  if (r < min || r > max) return undefined;
  return r;
}

function bool(v: unknown): boolean | undefined {
  if (typeof v === 'boolean') return v;
  if (v === 'true') return true;
  if (v === 'false') return false;
  return undefined;
}

/**
 * A date the endpoint reported.
 *
 * Bounded on both sides. An endpoint with a wrong clock — a machine whose CMOS
 * battery is dead reports 1980, one with a bad NTP peer reports 2107 — would
 * otherwise put a timestamp in the database that every "how old is this?"
 * calculation downstream reads as absurd. Out of range is stored as nothing,
 * which the UI already renders as unknown.
 */
function date(v: unknown): Date | undefined {
  const s = typeof v === 'string' ? v : undefined;
  if (!s) return undefined;
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return undefined;
  const year = d.getUTCFullYear();
  if (year < 1990 || year > 2100) return undefined;
  return d;
}

function arr(v: unknown, max: number): unknown[] {
  return Array.isArray(v) ? v.slice(0, max) : [];
}

@Injectable()
export class EndpointInventoryService implements OnApplicationBootstrap {
  private readonly logger = new Logger(EndpointInventoryService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly actors: ActorResolverService,
    private readonly acl: AccessControlService,
    private readonly abuse: AbuseGuardService,
    private readonly metrics: MetricsService,
    private readonly findings: SecurityFindingsService,
    private readonly kevExposure: SecurityKevExposureService,
    // 0.258 (§260): the read-only agent's UPDATE_SCAN on Linux, mapped into the Linux update inventory (security unknown).
    // The token is named: a `LinuxUpdatesService | null` parameter is emitted as Object, which
    // Nest cannot resolve, so @Optional() alone injected null and nothing was ever mapped.
    @Optional() @Inject(LinuxUpdatesService) private readonly linux: LinuxUpdatesService | null = null,
    // 0.313 (mdm.endpoint-identity-macos-linux): a Mac's enrolment state from its inventory. Named, as above.
    @Optional() @Inject(MdmCorrelationService) private readonly mdmCorrelation: MdmCorrelationService | null = null,
  ) {}

  /**
   * Is the person who queued this command still allowed to have it run, now?
   * A command can sit for its whole TTL waiting for the machine to come
   * online; in that time the requester may have been demoted, had the
   * assignment revoked, or been paused. Automatic collections (no requester)
   * are the server's own and always pass.
   */
  private async requesterStillAllowed(cmd: { requestedById: string | null; type: EndpointCommandType; tenantId: string | null }, endpoint: { id: string; customerId: string | null; accessMode: string; tenantId: string | null }): Promise<string | null> {
    if (!cmd.requestedById) return null;
    if (await this.abuse.isPaused(`user:${cmd.requestedById}`)) return 'requester_paused';
    const tenantId = cmd.tenantId ?? endpoint.tenantId;
    if (!tenantId) return 'no_tenant';
    const actor = await this.actors.contextFor(cmd.requestedById, tenantId, endpoint.customerId);
    if (!actor) return 'requester_inactive';
    if (!actor.isPlatformAdmin && actor.businessId !== endpoint.customerId) return 'requester_out_of_business';
    const cap = cmd.type === 'EVENT_LOG_QUERY' ? CAP.COMPUTERS_EVENT_LOGS : CAP.COMPUTERS_VIEW;
    if (!actor.technician && !actor.capabilities.includes(cap)) return 'requester_lost_capability';
    return (await this.acl.canReachEndpoint(actor, endpoint as never, undefined, cap)) ? null : 'requester_lost_access';
  }

  // --- Ingest ---------------------------------------------------------------

  /**
   * The cheap fields, written on every heartbeat.
   *
   * Who is logged on and how long the machine has been up are the two things a
   * technician looks at before connecting, and both cost a single CIM query on
   * the agent — no reason to make them wait for an inventory pass.
   */
  async recordLiveState(
    endpointId: string,
    report: {
      loggedOnUser?: unknown; uptimeSeconds?: unknown; lastBootAt?: unknown;
      cpuLoadPercent?: unknown; memoryTotalMb?: unknown; memoryFreeMb?: unknown;
      systemDiskTotalMb?: unknown; systemDiskFreeMb?: unknown;
    },
  ): Promise<{
    cpuLoadPercent?: number; memoryTotalMb?: number; memoryFreeMb?: number;
    systemDiskTotalMb?: number; systemDiskFreeMb?: number;
  } | null> {
    // An empty string is meaningful: it is how the agent says "nobody is
    // logged on", and it has to clear a previous user rather than leave a name
    // on screen that signed out an hour ago. `str()` maps '' to undefined, so
    // that case is handled before it gets there.
    const signedOut =
      typeof report.loggedOnUser === 'string' && report.loggedOnUser.trim() === '';

    const data: Record<string, unknown> = {
      loggedOnUser: signedOut ? null : str(report.loggedOnUser, 128),
      uptimeSeconds: int(report.uptimeSeconds, 0, 60 * 60 * 24 * 3650),
      lastBootAt: date(report.lastBootAt),
      cpuLoadPercent: int(report.cpuLoadPercent, 0, 100),
      // Also written by the inventory pass. Whichever arrives last wins, which
      // is what we want: this one arrives every three minutes and that one
      // every six hours.
      memoryTotalMb: int(report.memoryTotalMb, 0, 64 * 1024 * 1024),
      memoryFreeMb: int(report.memoryFreeMb, 0, 64 * 1024 * 1024),
      systemDiskTotalMb: int(report.systemDiskTotalMb, 0, 1024 * 1024 * 1024),
      systemDiskFreeMb: int(report.systemDiskFreeMb, 0, 1024 * 1024 * 1024),
    };
    if (Object.values(data).every((v) => v === undefined)) return null;

    // Stamped only when something in the sample actually arrived, so the UI
    // can say how old the gauges are without ever overstating it.
    data.liveSampledAt = new Date();
    await this.upsert(endpointId, data);
    // The sanitised resource values, for metric history (0.33).
    return {
      cpuLoadPercent: data.cpuLoadPercent as number | undefined,
      memoryTotalMb: data.memoryTotalMb as number | undefined, memoryFreeMb: data.memoryFreeMb as number | undefined,
      systemDiskTotalMb: data.systemDiskTotalMb as number | undefined, systemDiskFreeMb: data.systemDiskFreeMb as number | undefined,
    };
  }

  /**
   * A full inventory pass, from an INVENTORY_REFRESH command result.
   *
   * v0.29: also the software list (agents from 0.29), and change history —
   * what differs from the previous pass is written to EndpointChange. The
   * first pass is the baseline and records nothing, and a list the agent did
   * not send this time is not compared (see diffInventory).
   */
  async recordInventory(endpointId: string, raw: unknown): Promise<void> {
    if (!raw || typeof raw !== 'object') return;
    const r = raw as Record<string, unknown>;
    const prev = await this.prisma.endpointInventory.findUnique({
      where: { endpointId },
      select: { collectedAt: true, manufacturer: true, model: true, serialNumber: true, biosVersion: true, cpuModel: true, cpuCores: true, memoryTotalMb: true, osCaption: true, osBuild: true, domain: true, disks: true, networks: true, software: true, softwareCount: true, printers: true },
    });
    const software = sanitizeSoftware(r.software);
    // 0.119: the Linux and macOS agents send how many they found before
    // their 500-entry cap. The count is that total when it is at least the
    // list; otherwise (and from every Windows agent) the list's length.
    const softwareCount = software ? (int(r.softwareTotal, software.length, 1_000_000) ?? software.length) : undefined;
    // 0.240 (dm.printer-inventory): print queues, from agents that send them.
    // An agent that sent none (older than 0.240, or its spooler did not
    // answer) leaves the stored list and its time as they were.
    const printers = sanitizePrinters(r.printers);
    // 0.311 (§315): installed programs' signers and hashes, from Windows agents that send them.
    const programSigners = sanitizeProgramSigners(r.programSigners);
    // 0.311 (§236): each signed-in account's own printer connections, from Windows agents that send them.
    const userPrinters = sanitizeUserPrinters(r.userPrinters);

    const data = {
      manufacturer: str(r.manufacturer, 128),
      model: str(r.model, 128),
      serialNumber: str(r.serialNumber, 128),
      chassisType: str(r.chassisType, 64),
      biosVersion: str(r.biosVersion, 128),
      biosDate: date(r.biosDate),

      osCaption: str(r.osCaption, 128),
      osBuild: str(r.osBuild, 64),
      // 0.143 (sec.vuln-msrc-builds): the Windows revision (UBR), from Windows agents 0.143+.
      osRevision: int(r.osRevision, 0, 999_999),
      osArch: str(r.osArch, 32),
      osInstalledAt: date(r.osInstalledAt),
      domain: str(r.domain, 128),
      timezone: str(r.timezone, 64),

      cpuModel: str(r.cpuModel, 128),
      cpuCores: int(r.cpuCores, 1, 1024),
      cpuThreads: int(r.cpuThreads, 1, 4096),
      cpuMhz: int(r.cpuMhz, 1, 100_000),

      memoryTotalMb: int(r.memoryTotalMb, 0, 64 * 1024 * 1024),
      memoryFreeMb: int(r.memoryFreeMb, 0, 64 * 1024 * 1024),

      disks: this.sanitizeDisks(r.disks),
      gpus: this.sanitizeGpus(r.gpus),
      networks: this.sanitizeNetworks(r.networks),

      ...(software ? { software: software as unknown as Prisma.InputJsonValue, softwareCount } : {}),
      ...(printers ? { printers: printers as unknown as Prisma.InputJsonValue, printersCollectedAt: new Date() } : {}),
      ...(userPrinters ? { userPrinters: userPrinters as unknown as Prisma.InputJsonValue } : {}),
      ...(programSigners ? { programSigners: programSigners as unknown as Prisma.InputJsonValue, programSignersCollectedAt: new Date() } : {}),
      collectedAt: new Date(),
    };
    await this.upsert(endpointId, data);

    // 0.286 (§293, dm.network-facts): the adapters as normalised facts. Best-effort, like the metric history.
    await this.refreshNetworkFacts(endpointId, data.networks)
      .catch((e) => this.logger.warn(`network facts for ${endpointId}: ${String(e)}`));

    // Metric history (0.33): each volume's used share, from the sanitised list.
    // Best-effort: history must never cost the inventory it came with.
    await this.metrics.recordDisks(endpointId, data.disks)
      .catch((e) => this.logger.warn(`disk history for ${endpointId}: ${String(e)}`));

    // Change history. Memory is compared in whole GB, so the live free-memory
    // writes to memoryTotalMb's neighbour never read as a hardware change.
    const snap = (x: Record<string, unknown>, sw: unknown, pr: unknown): InvSnapshot => ({
      manufacturer: x.manufacturer as string, model: x.model as string, serialNumber: x.serialNumber as string, biosVersion: x.biosVersion as string,
      cpuModel: x.cpuModel as string, cpuCores: x.cpuCores as number, memoryTotalGb: typeof x.memoryTotalMb === 'number' ? Math.round(x.memoryTotalMb / 1024) : null,
      osCaption: x.osCaption as string, osBuild: x.osBuild as string, domain: x.domain as string,
      disks: Array.isArray(x.disks) ? (x.disks as { drive: string; totalBytes: number | null }[]) : null,
      networks: Array.isArray(x.networks) ? (x.networks as InvSnapshot['networks']) : null,
      software: Array.isArray(sw) ? (sw as { name: string; version: string | null; publisher: string | null }[]) : null,
      printers: Array.isArray(pr) ? (pr as { name: string; driver: string | null; port: string | null }[]) : null,
    });
    if (!prev?.collectedAt) return;
    try {
      // A list the cap cut short is not compared: the cap keeps the first 500
      // by name, so one install early in the alphabet would push a program
      // off the end and read as its removal.
      const cut = (list: unknown, count: number | null | undefined) => Array.isArray(list) && count != null && count > list.length;
      const compare = !cut(prev.software, prev.softwareCount) && !cut(software, softwareCount);
      const changes = diffInventory(snap(prev as unknown as Record<string, unknown>, compare ? prev.software : null, prev.printers), snap(data, compare ? software ?? null : null, printers ?? null));
      if (changes.length) {
        const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true } });
        await this.prisma.endpointChange.createMany({ data: changes.map((c) => ({ endpointId, customerId: ep?.customerId ?? null, ...c, subject: c.subject.slice(0, 200), before: c.before?.slice(0, 200) ?? null, after: c.after?.slice(0, 200) ?? null })) });
      }
    } catch (e) {
      this.logger.warn(`change history for ${endpointId}: ${String(e)}`);
    }
  }

  /** The result of an UPDATE_SCAN command. */
  async recordUpdateScan(endpointId: string, raw: unknown): Promise<void> {
    if (!raw || typeof raw !== 'object') return;
    const r = raw as Record<string, unknown>;

    const pending = arr(r.pending, 100)
      .map((u) => {
        const o = (u ?? {}) as Record<string, unknown>;
        const title = str(o.title, 300);
        if (!title) return null;
        const kb = str(o.kb, 32);
        return {
          title,
          // 0.118: a KB that is not one (the search matches it exactly) is none.
          kb: kb && KB_RE.test(kb) ? kb : null,
          severity: str(o.severity, 32) ?? null,
          sizeBytes: int(o.sizeBytes, 0, Number.MAX_SAFE_INTEGER) ?? null,
          // 0.118: kept only as far as each id is well formed (references.ts).
          cves: cleanCves(o.cves),
        };
      })
      .filter((u): u is NonNullable<typeof u> => u !== null);

    await this.upsert(endpointId, {
      pendingUpdates: pending,
      // Counted from what survived sanitising, not from a number the endpoint
      // sent alongside the list. Those two disagreeing is how a badge ends up
      // reading "12 updates" over a list of three.
      pendingUpdateCount: pending.length,
      rebootRequired: bool(r.rebootRequired),
      updatesCheckedAt: new Date(),
    });
    // 0.137 (sec.kev-exposure-on-scan, §129): KEV exposure that began or ended with this scan, now rather than at the
    // next score-sweep visit. Never throws: a failure is counted and left to the sweep, and the scan stays stored.
    await this.kevExposure.afterScan(endpointId);
    // 0.258 (§260): on a Linux computer, the same scan as Linux update inventory rows, security unknown. Never throws.
    await this.linux?.recordReadonly(endpointId, raw, true, null);
  }

  /**
   * The signed agent's patch-scan (v0.27), from an authenticated heartbeat.
   * Stored whole for patching, and summarised into the fields the inventory
   * page already shows, so the two never disagree. Returns the scan time to
   * acknowledge, or null if the posture was refused.
   */
  async recordPatchPosture(endpointId: string, raw: unknown): Promise<string | null> {
    const p = Posture.safeParse(raw);
    if (!p.success) return null;
    const scannedAt = new Date(p.data.scannedAt);
    // A device clock far in the future would pin "newest scan" forever.
    if (scannedAt.getTime() > Date.now() + 10 * 60_000) return null;
    const cur = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchScannedAt: true } });
    if (cur?.patchScannedAt && cur.patchScannedAt.getTime() >= scannedAt.getTime()) return p.data.scannedAt; // already have it (or newer)
    await this.upsert(endpointId, {
      patchPosture: p.data as unknown as Prisma.InputJsonValue,
      patchScannedAt: scannedAt,
      ...(p.data.error ? {} : {
        pendingUpdates: p.data.updates.map((u) => ({ title: u.title, kb: u.kb ?? null, severity: u.severity || null, sizeBytes: u.sizeBytes, cves: u.cves ?? [] })),
        pendingUpdateCount: p.data.updates.length,
        rebootRequired: p.data.reboot.pending,
        updatesCheckedAt: scannedAt,
      }),
    });
    // 0.137 (§129): only a posture that carried a scan changes what the KEV history decides from. Never throws.
    if (!p.data.error) await this.kevExposure.afterScan(endpointId);
    return p.data.scannedAt;
  }

  /** Whether the heartbeat should ask the signed agent for a patch scan. */
  async patchScanDue(endpointId: string, staleHours = UPDATE_SCAN_STALE_HOURS): Promise<boolean> {
    const [inv, ep] = await Promise.all([
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchScannedAt: true } }),
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { patchScanRequestedAt: true } }),
    ]);
    const at = inv?.patchScannedAt;
    if (!at || Date.now() - at.getTime() > staleHours * 3_600_000) return true;
    // 0.34: a request may name a future time (a scan after a scheduled
    // restart); it falls due then, not before.
    return !!ep?.patchScanRequestedAt && ep.patchScanRequestedAt > at && ep.patchScanRequestedAt.getTime() <= Date.now();
  }

  private sanitizeDisks(v: unknown) {
    return arr(v, 32)
      .map((d) => {
        const o = (d ?? {}) as Record<string, unknown>;
        // 0.300 (mon.posix-mount-point-length): 64, the agents' own bound
        // (16 before, which made /mnt/backup-disk1 and /mnt/backup-disk2 one
        // volume). A mount of 16 characters or fewer is kept exactly as before.
        const drive = str(o.drive, 64);
        if (!drive) return null;
        return {
          drive,
          label: str(o.label, 64) ?? null,
          fsType: str(o.fsType, 32) ?? null,
          totalBytes: int(o.totalBytes, 0, Number.MAX_SAFE_INTEGER) ?? null,
          freeBytes: int(o.freeBytes, 0, Number.MAX_SAFE_INTEGER) ?? null,
          // 0.300 (mon.posix-volume-readonly-flag): the Linux and macOS agents'
          // read-only flag; absent (null) from a Windows or older agent.
          ...(typeof o.readOnly === 'boolean' ? { readOnly: o.readOnly } : {}),
        };
      })
      .filter((d): d is NonNullable<typeof d> => d !== null);
  }

  private sanitizeGpus(v: unknown) {
    return arr(v, 8)
      .map((g) => {
        const o = (g ?? {}) as Record<string, unknown>;
        const name = str(o.name, 128);
        if (!name) return null;
        return {
          name,
          driverVersion: str(o.driverVersion, 64) ?? null,
          resolution: str(o.resolution, 32) ?? null,
        };
      })
      .filter((g): g is NonNullable<typeof g> => g !== null);
  }

  /**
   * 0.286 (§293, dm.network-facts): replace a computer's EndpointNetworkFact
   * rows with what its newest inventory says (network-facts.ts). A row keeps
   * its id and firstSeenAt while its adapter (MAC, else name) stays; an
   * adapter no longer reported is removed. Reads the computer's own report
   * only: nothing is scanned or discovered.
   */
  async refreshNetworkFacts(endpointId: string, networks: unknown, now = new Date()) {
    const facts = networkFactsOf(networks);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true } });
    if (!ep) return;
    await this.prisma.$transaction(async (tx) => {
      await tx.endpointNetworkFact.deleteMany({ where: { endpointId, factKey: { notIn: facts.map((f) => f.factKey) } } });
      for (const f of facts) {
        await tx.endpointNetworkFact.upsert({
          where: { endpointId_factKey: { endpointId, factKey: f.factKey } },
          create: { ...f, endpointId, customerId: ep.customerId, firstSeenAt: now, lastSeenAt: now },
          update: { ...f, customerId: ep.customerId, lastSeenAt: now },
        });
      }
    });
  }

  /**
   * 0.286: computers whose inventory predates EndpointNetworkFact get their
   * facts from the inventory already stored, once, in pages of 200 by id
   * (no scheduler: it runs when the API starts and stops at the end). A
   * computer whose list yields no fact is passed over, not retried.
   */
  onApplicationBootstrap() {
    void this.backfillNetworkFacts().catch((e) => this.logger.warn(`network facts backfill: ${String(e)}`));
  }

  async backfillNetworkFacts(): Promise<number> {
    let after = '';
    let done = 0;
    for (let page = 0; page < 500; page++) {
      const rows = await this.prisma.$queryRaw<{ endpointId: string; networks: unknown }[]>(Prisma.sql`
        SELECT i."endpointId", i.networks FROM "EndpointInventory" i
        WHERE i."endpointId" > ${after} AND jsonb_typeof(i.networks) = 'array' AND jsonb_array_length(i.networks) > 0
          AND NOT EXISTS (SELECT 1 FROM "EndpointNetworkFact" f WHERE f."endpointId" = i."endpointId")
        ORDER BY i."endpointId" LIMIT 200`);
      if (!rows.length) break;
      for (const r of rows) { await this.refreshNetworkFacts(r.endpointId, r.networks); done++; }
      after = rows[rows.length - 1].endpointId;
    }
    return done;
  }

  private sanitizeNetworks(v: unknown) {
    return arr(v, 16)
      .map((n) => {
        const o = (n ?? {}) as Record<string, unknown>;
        const name = str(o.name, 128);
        if (!name) return null;
        return {
          name,
          mac: str(o.mac, 32) ?? null,
          ipv4: str(o.ipv4, 64) ?? null,
          // 0.313 (dm.network-facts-prefix): the Windows agent's prefix length for that address; only 1-32, else unknown.
          prefixLength: typeof o.prefixLength === 'number' && Number.isInteger(o.prefixLength) && o.prefixLength >= 1 && o.prefixLength <= 32 ? o.prefixLength : null,
          gateway: str(o.gateway, 64) ?? null,
          dhcp: bool(o.dhcp) ?? null,
        };
      })
      .filter((n): n is NonNullable<typeof n> => n !== null);
  }

  private async upsert(endpointId: string, data: Record<string, unknown>) {
    // Undefined keys are dropped, so a partial report updates only the fields
    // it actually carried. Nulls are kept — they are how a field is cleared.
    const clean = Object.fromEntries(
      Object.entries(data).filter(([, v]) => v !== undefined),
    );

    await this.prisma.endpointInventory.upsert({
      where: { endpointId },
      create: { endpointId, ...clean } as Prisma.EndpointInventoryUncheckedCreateInput,
      update: clean as Prisma.EndpointInventoryUncheckedUpdateInput,
    });
  }

  // --- Read -----------------------------------------------------------------

  async get(endpointId: string) {
    return this.prisma.endpointInventory.findUnique({ where: { endpointId } });
  }

  // --- Command queue --------------------------------------------------------

  /**
   * Validate the parameters for a command type and return the stored form.
   *
   * Every bound is enforced here rather than trusted from the request, because
   * this is what the agent is later told to do: an unbounded `maxEvents` is a
   * request for an endpoint to serialise its entire Security log into one HTTP
   * POST, and an arbitrary `logName` is a request for a log nobody authorised.
   */
  validateParams(type: EndpointCommandType, params: Record<string, unknown> | undefined) {
    if (type !== 'EVENT_LOG_QUERY') return undefined;

    const p = params ?? {};
    const logName = typeof p.logName === 'string' ? p.logName : '';
    if (!(ALLOWED_EVENT_LOGS as readonly string[]).includes(logName)) {
      throw new BadRequestException(
        `logName must be one of: ${ALLOWED_EVENT_LOGS.join(', ')}`,
      );
    }

    const levels = arr(p.levels, 8)
      .map((l) => int(l, 0, 5))
      .filter((l): l is number => l !== undefined);

    return {
      logName,
      // Empty means every level, which is what the agent does with an empty
      // filter — no need for a separate "all" sentinel.
      levels,
      maxEvents: int(p.maxEvents, 1, MAX_EVENTS) ?? 50,
      sinceHours: int(p.sinceHours, 1, MAX_SINCE_HOURS) ?? 24,
      providerName: str(p.providerName, 128) ?? null,
    };
  }

  /**
   * Stage a command for an endpoint.
   *
   * `requestedById` null means the server asked on its own — a stale-inventory
   * refresh, not a person. The UI distinguishes the two so an operator is not
   * shown a queue full of housekeeping they did not ask for.
   */
  async stage(args: {
    endpointId: string;
    tenantId?: string | null;
    customerId?: string | null;
    type: EndpointCommandType;
    params?: Record<string, unknown>;
    requestedById?: string | null;
  }) {
    const params = this.validateParams(args.type, args.params);

    // One outstanding automatic command of each type at a time. Without this
    // the stale-inventory check stages another row every three minutes for as
    // long as the endpoint is offline, and the machine comes back to a queue of
    // hundreds of identical refreshes.
    if (!args.requestedById) {
      const existing = await this.prisma.endpointCommand.findFirst({
        where: {
          endpointId: args.endpointId,
          type: args.type,
          status: { in: ['PENDING', 'DISPATCHED'] },
        },
        select: { id: true },
      });
      if (existing) return null;
    }

    return this.prisma.endpointCommand.create({
      data: {
        endpointId: args.endpointId,
        tenantId: args.tenantId ?? null,
        customerId: args.customerId ?? null,
        type: args.type,
        params: params as Prisma.InputJsonValue | undefined,
        requestedById: args.requestedById ?? null,
        expiresAt: new Date(Date.now() + COMMAND_TTL_MINUTES * 60_000),
      },
    });
  }

  /**
   * What this endpoint should do, decided at heartbeat time.
   *
   * Called only for a heartbeat that authenticated with the device secret. An
   * anonymous caller gets an empty list: handing work to something that cannot
   * prove it is the machine would let anyone who knows a RustDesk ID decide
   * what a customer's computer collects and when.
   */
  async collectForHeartbeat(endpointId: string) {
    await this.stageAutomaticCollections(endpointId);
    await this.expireStale(endpointId);

    const due = await this.prisma.endpointCommand.findMany({
      where: { endpointId, status: { in: ['PENDING', 'DISPATCHED'] } },
      // An operator waiting at a screen comes before housekeeping; oldest
      // first within each group, so nothing starves.
      //
      // `nulls: 'last'` is doing real work. Postgres orders DESC as NULLS
      // FIRST, and `requestedById` is null exactly for the automatic
      // collections — so the plain `desc` this started as put housekeeping
      // ahead of the person waiting, which is the opposite of the intent and
      // would be invisible until someone's event-log request sat behind two
      // inventory passes.
      orderBy: [
        { requestedById: { sort: 'desc', nulls: 'last' } },
        { createdAt: 'asc' },
      ],
      take: COMMANDS_PER_HEARTBEAT,
    });

    const endpointRow = due.length ? await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, accessMode: true, tenantId: true } }) : null;
    const handOut: { id: string; type: EndpointCommandType; params: unknown }[] = [];
    for (const cmd of due) {
      // Re-authorize at dispatch, not only when it was queued.
      const why = endpointRow ? await this.requesterStillAllowed(cmd, endpointRow) : 'endpoint_missing';
      if (why) {
        await this.prisma.endpointCommand.update({
          where: { id: cmd.id },
          data: { status: 'FAILED', error: `Not dispatched: the person who requested this is no longer allowed to (${why}).`, completedAt: new Date() },
        });
        continue;
      }
      if (cmd.dispatchCount >= MAX_DISPATCHES) {
        await this.prisma.endpointCommand.update({
          where: { id: cmd.id },
          data: {
            status: 'FAILED',
            error:
              `Handed to this computer ${cmd.dispatchCount} times without a result. ` +
              `Its agent cannot run this — re-run the installer on it.`,
            completedAt: new Date(),
          },
        });
        continue;
      }
      await this.prisma.endpointCommand.update({
        where: { id: cmd.id },
        data: {
          status: 'DISPATCHED',
          dispatchedAt: new Date(),
          dispatchCount: { increment: 1 },
        },
      });
      handOut.push({ id: cmd.id, type: cmd.type, params: cmd.params });
    }
    return handOut;
  }

  /** Queue an inventory pass or an update scan if the stored one has aged out. */
  private async stageAutomaticCollections(endpointId: string) {
    const inv = await this.prisma.endpointInventory.findUnique({
      where: { endpointId },
      select: { collectedAt: true, updatesCheckedAt: true },
    });

    const stale = (at: Date | null | undefined, hours: number) =>
      !at || Date.now() - at.getTime() > hours * 3_600_000;

    let invStale = stale(inv?.collectedAt, INVENTORY_STALE_HOURS);
    let updStale = stale(inv?.updatesCheckedAt, UPDATE_SCAN_STALE_HOURS);
    if (!invStale && !updStale) return;

    // An automatic collection the agent answered with a failure is not asked
    // again on the very next heartbeat. Without this, a computer that cannot
    // answer — a Linux distribution with none of apt, dnf or zypper reports
    // its pending updates as unknown, and a Windows Update agent can be
    // disabled — was handed a fresh UPDATE_SCAN every three minutes, leaving
    // ~480 failed rows a day and a scan hammering a broken service. An
    // operator's Refresh is not held back by this (it has a requester).
    const recentFailures = await this.prisma.endpointCommand.findMany({
      where: {
        endpointId, requestedById: null, status: 'FAILED',
        type: { in: ['INVENTORY_REFRESH', 'UPDATE_SCAN'] },
        completedAt: { gt: new Date(Date.now() - FAILED_RETRY_HOURS * 3_600_000) },
      },
      select: { type: true },
    });
    if (recentFailures.some((c) => c.type === 'INVENTORY_REFRESH')) invStale = false;
    if (recentFailures.some((c) => c.type === 'UPDATE_SCAN')) updStale = false;
    if (!invStale && !updStale) return;

    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { tenantId: true, customerId: true },
    });

    if (invStale) {
      await this.stage({
        endpointId, tenantId: ep?.tenantId, customerId: ep?.customerId,
        type: 'INVENTORY_REFRESH',
      });
    }
    if (updStale) {
      await this.stage({
        endpointId, tenantId: ep?.tenantId, customerId: ep?.customerId,
        type: 'UPDATE_SCAN',
      });
    }
  }

  private async expireStale(endpointId: string) {
    await this.prisma.endpointCommand.updateMany({
      where: {
        endpointId,
        status: { in: ['PENDING', 'DISPATCHED'] },
        expiresAt: { lt: new Date() },
      },
      data: { status: 'EXPIRED', completedAt: new Date() },
    });
  }

  /**
   * An endpoint reporting back on a command.
   *
   * Scoped by `endpointId` as well as command id, so a machine cannot close
   * out — or write a result into — a command staged for a different one.
   */
  async completeCommand(
    endpointId: string,
    commandId: string,
    payload: {
      ok?: unknown; error?: unknown;
      inventory?: unknown; updates?: unknown; events?: unknown;
    },
  ) {
    const cmd = await this.prisma.endpointCommand.findFirst({
      where: { id: commandId, endpointId },
    });
    if (!cmd) return { accepted: false, reason: 'unknown_command' };
    if (cmd.status === 'SUCCEEDED' || cmd.status === 'FAILED') {
      return { accepted: false, reason: 'already_complete' };
    }

    if (!(bool(payload.ok) ?? false)) {
      await this.prisma.endpointCommand.update({
        where: { id: cmd.id },
        data: {
          status: 'FAILED',
          error: str(payload.error, 1000) ?? 'The agent reported a failure with no detail.',
          completedAt: new Date(),
        },
      });
      // 0.258 (§260): a failed update scan on Linux makes the read-only inventory read as failed (never compliant). Never throws.
      if (cmd.type === 'UPDATE_SCAN') await this.linux?.recordReadonly(endpointId, null, false, str(payload.error, 500) ?? null);
      return { accepted: true };
    }

    let result: Prisma.InputJsonValue;
    switch (cmd.type) {
      case 'INVENTORY_REFRESH':
        await this.recordInventory(endpointId, payload.inventory);
        result = { collected: true };
        break;
      case 'UPDATE_SCAN':
        await this.recordUpdateScan(endpointId, payload.updates);
        result = { collected: true };
        break;
      case 'EVENT_LOG_QUERY':
        // 0.321 (mon.event-log-redaction-monitor-fetch, §337): the log the command asked for decides the Security redaction.
        result = { events: this.sanitizeEvents(payload.events, (cmd.params as { logName?: unknown } | null)?.logName) };
        break;
    }

    const completedAt = new Date();
    await this.prisma.endpointCommand.update({
      where: { id: cmd.id },
      data: { status: 'SUCCEEDED', result, error: null, completedAt },
    });
    // 0.126 (sec.assessment-posix, §119): the Linux and macOS agents report
    // their security facts with the inventory. Judged only after the result
    // is stored; assessInventory keeps only the computer's own platform's
    // listed facts, and does nothing for Windows (judged from its checks).
    if (cmd.type === 'INVENTORY_REFRESH') {
      const inv = payload.inventory;
      const security = inv && typeof inv === 'object' && !Array.isArray(inv) ? (inv as Record<string, unknown>).security : undefined;
      if (security !== undefined) await this.findings.assessInventory(endpointId, cmd.id, security, completedAt);
      // 0.313 (mdm.endpoint-identity-macos-linux): a Mac's MDM enrolment state, for the correlation. Never throws.
      if (security !== undefined) await this.mdmCorrelation?.recordMacosEnrolment(endpointId, security, completedAt);
    }
    return { accepted: true };
  }

  /**
   * Event records, clamped hard.
   *
   * These are stored in a shared database and rendered in a browser, and every
   * field in one is attacker-influenced on a compromised machine: an event
   * message is whatever the process that logged it wrote. The length limits
   * here are why a single request cannot park megabytes of log text in a JSONB
   * column, and the console renders these as text, never as markup.
   */
  private sanitizeEvents(v: unknown, logName: unknown) {
    return sanitizeEventLogPage(v, logName);
  }

  /**
   * Recent commands for one endpoint, newest first — status only.
   *
   * `result` and `params` are deliberately NOT selected. An EVENT_LOG_QUERY
   * row carries the log contents in `result`, and this list is served with the
   * inventory payload behind `computers:view` — returning the whole row would
   * hand anyone who can see a computer the event logs that
   * `computers:event_logs` exists to gate. Results are read one at a time
   * through `getCommand`, which re-checks the capability against the command's
   * own type.
   */
  async listCommands(endpointId: string, limit = 20) {
    await this.expireStale(endpointId);
    return this.prisma.endpointCommand.findMany({
      where: { endpointId },
      orderBy: { createdAt: 'desc' },
      take: Math.min(limit, 100),
      select: {
        id: true, type: true, status: true, error: true,
        requestedById: true, createdAt: true, completedAt: true,
      },
    });
  }

  /**
   * The most recent event-log query for an endpoint, results included.
   *
   * Without this the Event Log tab could only ever show a result fetched in
   * the current browser session: the command id lived in component state, so
   * navigating away and back presented an empty form as though nothing had
   * ever been asked, and the page gave no way to see a colleague's query from
   * an hour ago either. Returned only through a route that checks
   * `computers:event_logs`, because this carries log contents.
   */
  async latestEventLog(endpointId: string) {
    await this.expireStale(endpointId);
    return this.prisma.endpointCommand.findFirst({
      where: { endpointId, type: 'EVENT_LOG_QUERY' },
      orderBy: { createdAt: 'desc' },
    });
  }

  async getCommand(endpointId: string, commandId: string) {
    await this.expireStale(endpointId);
    return this.prisma.endpointCommand.findFirst({ where: { id: commandId, endpointId } });
  }
}

/**
 * Event records of an Event logs tab fetch (EVENT_LOG_QUERY), clamped hard.
 *
 * These are stored in a shared database and rendered in a browser, and every
 * field in one is attacker-influenced on a compromised machine: an event
 * message is whatever the process that logged it wrote. The length limits
 * here are why a single request cannot park megabytes of log text in a JSONB
 * column, and the console renders these as text, never as markup.
 *
 * 0.321 (mon.event-log-redaction-monitor-fetch, §337; the owner's decision of
 * 2026-12-29): a page of the Security log is redacted here with 0.316's
 * table (redactSecurityEvent), before the clamp, whatever the device did; a
 * 0.321 agent has already redacted it once. `logName` is the command's own
 * parameter, never the device's word.
 */
export function sanitizeEventLogPage(v: unknown, logName: unknown) {
  const security = logName === 'Security';
  return arr(v, MAX_EVENTS)
    .map((e) => {
      const o = (e ?? {}) as Record<string, unknown>;
      const timeCreated = date(o.timeCreated);
      const level = int(o.level, 0, 5) ?? null;
      return {
        timeCreated: timeCreated ? timeCreated.toISOString() : null,
        eventId: int(o.eventId, 0, 4_294_967_295) ?? null,
        level,
        // Named here rather than trusting the agent's label, so the table
        // cannot be made to show "Information" over a Critical event.
        levelName: level !== null ? (EVENT_LEVELS[level] ?? null) : null,
        provider: str(o.provider, 128) ?? null,
        message: str(security && typeof o.message === 'string' ? redactSecurityEvent(o.message) : o.message, MAX_MESSAGE_CHARS) ?? null,
      };
    })
    .filter((e) => e.eventId !== null || e.message !== null);
}

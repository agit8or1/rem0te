import { z } from 'zod';

/**
 * 0.281 (mon.alert-evidence, §288): structured evidence on every alert.
 *
 * Each monitor writes, beside the free-form `detail` it always wrote (and
 * every existing reader keeps reading), one `detail.evidence`: the reading
 * that raised the alert, the line it crossed, what it was about, when it was
 * observed, where the observation came from and whether it was fresh. A
 * resolve adds `detail.recovery`: when the monitor saw it normal again (and
 * the reading, when there was one), or that a person resolved it.
 *
 * The field names follow proposal P26 (INTEGRATION_COORDINATION.md §12H,
 * schema `proposed/alert-r5`), so that sending them to ClientSt0r at a
 * revision both sides agree is a pure mapping:
 *
 *   P26 evidence    = { metric, value, threshold, unit, subject } of this
 *   P26 observed_at = evidence.observed_at
 *   P26 freshness   = evidence.freshness (as recorded)
 *   P26 recovery    = { observed_at, value, by } of recovery
 *
 * `source`, `stale_after` and `basis` are local and stay local. Nothing here
 * is sent anywhere in 0.281: CONTRACT_REVISION and the revision 3 Alert are
 * unchanged.
 *
 * Pure: no database, no Nest.
 */

/** P26's units, exactly (`AlertR5.evidence.unit`). */
export const EVIDENCE_UNITS = ['percent', 'bytes', 'gigabytes', 'days', 'hours', 'minutes', 'count', 'ms', 'state'] as const;
export type EvidenceUnit = (typeof EVIDENCE_UNITS)[number];

/**
 * Where an observation came from, and how long it describes the present.
 * A sweep that derives a condition from stored rows (offline, warranty,
 * rotation) observes it when it looks; a reading the device or a provider
 * sent is observed when it was taken.
 */
export const EVIDENCE_SOURCES = {
  /** The heartbeat's live sample (disk, processor, memory, boot time). */
  heartbeat: 15 * 60_000,
  /** The agent's monitor report (services, events). */
  monitor_report: 30 * 60_000,
  /** The server noticing silence: offline, agent silent, a site outage. It only grows until the computer reports. */
  server_sweep: 24 * 3_600_000,
  /** The inventory pass (drives, the restart flag): six-hourly. */
  inventory: 48 * 3_600_000,
  /** The signed agent's patch scan. */
  patch_scan: 7 * 86_400_000,
  /** Rem0te's own update-install results. */
  deployment_results: 7 * 86_400_000,
  /** The stored warranty end date (typed or looked up). */
  warranty_record: 30 * 86_400_000,
  /** A backup provider's latest report. */
  backup_provider: 48 * 3_600_000,
  /** The security score sweep's drift history. */
  security_score: 24 * 3_600_000,
  /** The server's own record of a password rotation. */
  rotation_record: 24 * 3_600_000,
  /** The stored volume history a forecast is drawn through. */
  disk_history: 7 * 86_400_000,
  /** A network check the server or one agent made. */
  network_check: 60 * 60_000,
} as const;
export type EvidenceSource = keyof typeof EVIDENCE_SOURCES;
const SOURCE_NAMES = Object.keys(EVIDENCE_SOURCES) as [EvidenceSource, ...EvidenceSource[]];

/** An ISO-8601 instant as this module writes it (Date#toISOString). */
const Iso = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);

/** `detail.evidence`. The first five fields are P26's `evidence`, unchanged. */
export const AlertEvidence = z.object({
  metric: z.string().max(64).regex(/^[a-z0-9_.]+$/),
  value: z.number().finite().nullable(),
  threshold: z.number().finite().nullable(),
  unit: z.enum(EVIDENCE_UNITS),
  /** A volume such as `C:`, a service name from the monitor's own allowlisted configuration, a log; text, never markup. */
  subject: z.string().max(128).nullable(),
  observed_at: Iso,
  source: z.enum(SOURCE_NAMES),
  /** Fresh when it was recorded: observed within its source's window of the time it was written. */
  freshness: z.enum(['fresh', 'stale']),
  /** observed_at plus its source's window: after this, the reading no longer describes the present. */
  stale_after: Iso,
}).strict();
export type AlertEvidence = z.infer<typeof AlertEvidence>;

/**
 * `detail.recovery`. `observed_at`, `value` and `by` are P26's `recovery`.
 * `basis` says what ended it: a `reading` the monitor took, the condition
 * gone with no reading (`condition_gone`: the drive removed, the monitor
 * deleted, the computer retired, a quality rule), or a `person`.
 */
export const AlertRecovery = z.object({
  observed_at: Iso,
  value: z.number().finite().nullable(),
  by: z.enum(['monitor', 'person']),
  basis: z.enum(['reading', 'condition_gone', 'person']),
}).strict();
export type AlertRecovery = z.infer<typeof AlertRecovery>;

const ms = (t: Date | number | string | null | undefined): number => {
  if (t === null || t === undefined) return NaN;
  if (t instanceof Date) return t.getTime();
  return typeof t === 'number' ? t : Date.parse(t);
};
const round = (v: number | null | undefined, dp = 1): number | null => {
  if (typeof v !== 'number' || !Number.isFinite(v)) return null;
  const f = 10 ** dp;
  return Math.round(v * f) / f;
};
/** Never more than 5 minutes ahead of the server (a device clock running fast cannot pin an alert's evidence in the future). */
export const FUTURE_SKEW_MS = 5 * 60_000;

/**
 * One observation, as a monitor records it. `observedAt` is when the reading
 * was taken (clamped to `now`: an observation is never later than the moment
 * it is recorded); missing or unreadable, it is `now`.
 */
export function evidence(i: {
  metric: string; value: number | null | undefined; threshold: number | null | undefined; unit: EvidenceUnit;
  subject?: string | null; observedAt?: Date | number | string | null; source: EvidenceSource; now: Date | number;
}): AlertEvidence {
  const now = ms(i.now);
  let at = ms(i.observedAt);
  if (!Number.isFinite(at) || at > now) at = now;
  const window = EVIDENCE_SOURCES[i.source];
  const subject = typeof i.subject === 'string' ? i.subject.replace(/\p{Cc}/gu, '').slice(0, 128) || null : null;
  return {
    metric: i.metric, value: round(i.value, 2), threshold: round(i.threshold, 2), unit: i.unit, subject,
    observed_at: new Date(at).toISOString(), source: i.source,
    freshness: now - at <= window ? 'fresh' : 'stale',
    stale_after: new Date(at + window).toISOString(),
  };
}

/** The recovery a resolve records. A person's resolve carries no reading. */
export function recovery(i: { by: 'monitor' | 'person'; now: Date | number; observedAt?: Date | number | string | null; value?: number | null; basis?: AlertRecovery['basis'] }): AlertRecovery {
  const now = ms(i.now);
  let at = ms(i.observedAt);
  if (!Number.isFinite(at) || at > now) at = now;
  const basis: AlertRecovery['basis'] = i.by === 'person' ? 'person'
    : i.basis && i.basis !== 'person' ? i.basis
      : typeof i.value === 'number' ? 'reading' : 'condition_gone';
  return { observed_at: new Date(at).toISOString(), value: i.by === 'person' ? null : round(i.value ?? null, 2), by: i.by, basis };
}

/** A reading's recovery: the evidence of the clearing observation, if the monitor had one. */
export function recoveryFrom(e: AlertEvidence | null | undefined, now: Date | number): AlertRecovery {
  return e ? recovery({ by: 'monitor', now, observedAt: e.observed_at, value: e.value, basis: 'reading' }) : recovery({ by: 'monitor', now, basis: 'condition_gone' });
}

/** The evidence a stored detail carries, or null (an alert raised before 0.281, or anything that does not parse). */
export function evidenceOf(detail: unknown): AlertEvidence | null {
  const e = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as { evidence?: unknown }).evidence : undefined;
  const p = AlertEvidence.safeParse(e);
  return p.success ? p.data : null;
}
export function recoveryOf(detail: unknown): AlertRecovery | null {
  const e = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as { recovery?: unknown }).recovery : undefined;
  const p = AlertRecovery.safeParse(e);
  return p.success ? p.data : null;
}

/** Freshness now, for display: a recorded reading past its window is stale, whatever it was when written. */
export function freshnessNow(e: AlertEvidence, now: Date | number): 'fresh' | 'stale' {
  return e.freshness === 'fresh' && ms(now) <= ms(e.stale_after) ? 'fresh' : 'stale';
}

/**
 * The out-of-order guard. An open alert is bumped by a new observation only
 * when it is not older than what the alert already holds: neither its
 * `lastSeenAt` (when the monitor last saw the problem) nor its evidence's
 * `observed_at`. An older one (a delayed report, a sweep that started before
 * a heartbeat it lost the race to, an agent resending a queued report)
 * changes nothing. A tie applies: it is the same moment seen again.
 */
export function observationOrder(cur: { lastSeenAt: Date; detail: unknown }, next: { at: Date; detail: unknown }): 'apply' | 'older' {
  if (next.at.getTime() < cur.lastSeenAt.getTime()) return 'older';
  const a = evidenceOf(cur.detail), b = evidenceOf(next.detail);
  if (a && b && ms(b.observed_at) < ms(a.observed_at)) return 'older';
  return 'apply';
}

/**
 * Every alert kind and the evidence its monitor writes: the metric, its unit
 * and its source. unit-alert-evidence.mjs raises each kind through its own
 * evaluator and checks the evidence it wrote against this; §288 checks that
 * every MonitorKind, SITE_OUTAGE, the drift group and NETWORK_MONITOR are
 * listed.
 */
export const EVIDENCE_BY_KIND: Readonly<Record<string, { metric: string; unit: EvidenceUnit; source: EvidenceSource | readonly EvidenceSource[] }>> = Object.freeze({
  OFFLINE: { metric: 'offline.minutes', unit: 'minutes', source: 'server_sweep' },
  DISK_FREE: { metric: 'disk.free_percent', unit: 'percent', source: 'heartbeat' },
  CPU_HIGH: { metric: 'cpu.load_percent', unit: 'percent', source: 'heartbeat' },
  MEMORY_HIGH: { metric: 'memory.used_percent', unit: 'percent', source: 'heartbeat' },
  SERVICE_STOPPED: { metric: 'service.running', unit: 'state', source: 'monitor_report' },
  EVENT_MATCH: { metric: 'events.matched', unit: 'count', source: 'monitor_report' },
  REBOOT_PENDING: { metric: 'restart.pending_hours', unit: 'hours', source: 'inventory' },
  AGENT_SILENT: { metric: 'agent.silent_minutes', unit: 'minutes', source: 'server_sweep' },
  DRIVE_FREE: { metric: 'volume.free_percent', unit: 'percent', source: 'inventory' },
  UPTIME_LONG: { metric: 'uptime.days', unit: 'days', source: 'heartbeat' },
  UPDATES_MISSING: { metric: 'updates.oldest_outstanding_days', unit: 'days', source: 'patch_scan' },
  UPDATE_FAILED: { metric: 'updates.failed', unit: 'count', source: ['patch_scan', 'deployment_results'] },
  WARRANTY_EXPIRING: { metric: 'warranty.days_left', unit: 'days', source: 'warranty_record' },
  BACKUP_STALE: { metric: 'backup.hours_since_success', unit: 'hours', source: 'backup_provider' },
  BACKUP_FAILED: { metric: 'backup.failed_in_a_row', unit: 'count', source: 'backup_provider' },
  DRILL_FAILED: { metric: 'restore_drill.passed', unit: 'state', source: 'backup_provider' },
  RPO_EXCEEDED: { metric: 'backup.recovery_point_age_minutes', unit: 'minutes', source: 'backup_provider' },
  SECURITY_POLICY_DRIFT: { metric: 'security_policy.compliant', unit: 'state', source: 'security_score' },
  SECURITY_POLICY_DRIFT_GROUP: { metric: 'security_policy.computers_not_compliant', unit: 'count', source: 'security_score' },
  CREDENTIAL_ROTATION: { metric: 'rotation.hours_since_staged', unit: 'hours', source: 'rotation_record' },
  DISK_FORECAST: { metric: 'volume.days_to_full', unit: 'days', source: 'disk_history' },
  // 0.326 (§352): subject 'end of support' (days left, negative once ended) or 'monthly update' (days since the missed update was released).
  WINDOWS_SUPPORT: { metric: 'windows.servicing_days', unit: 'days', source: 'inventory' },
  SITE_OUTAGE: { metric: 'site.offline_percent', unit: 'percent', source: 'server_sweep' },
  NETWORK_MONITOR: { metric: 'network.check_failures', unit: 'count', source: 'network_check' },
});

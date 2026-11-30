/**
 * Endpoint health (0.106, UX P1-15; directive §23, benchmark B10). Pure: no
 * import, no clock. `ReportsService.endpointHealth` reads the facts the
 * server already stores for each visible device and hands them here.
 *
 * A device's health is the worst of what it shows:
 *
 *   unhealthy  an open critical alert; the system disk under 5% free; not
 *              heard from for the report's silent period (default 7 days)
 *   attention  not reporting now (no heartbeat in 30 minutes); updates
 *              missing, or a Windows Update scan older than its window; a
 *              restart pending; an open warning alert; the system disk under
 *              10% free (the recommended monitor's threshold); no agent
 *   unknown    nothing above, but a fact is missing: never reported, a
 *              Windows device with no scan, no disk reported, or alerts not
 *              visible to the reader
 *   healthy    every fact present, and none of the above
 *
 * Rules:
 * - **Healthy only from facts.** A missing fact is never healthy: the device
 *   is unknown, and says which fact is missing.
 * - **Alerts only for a reader who may read them.** Without
 *   `monitoring:alerts` the alert fact is missing, never "no alerts".
 * - **Not Windows is not a missing scan.** Linux and macOS devices have no
 *   Windows Update scan to have; their patch fact is "not applicable".
 */

export const HEALTH_STATES = ['unhealthy', 'attention', 'unknown', 'healthy'] as const;
export type HealthState = (typeof HEALTH_STATES)[number];

/** The recommended `disk-free` monitor's threshold (monitoring/engine.ts RECOMMENDED). */
export const LOW_DISK_PERCENT = 10;
export const CRITICAL_DISK_PERCENT = 5;

export type PatchState = 'up_to_date' | 'needs_updates' | 'stale_scan' | 'no_scan';

export interface HealthFacts {
  /** Milliseconds since the last heartbeat; null when it never reported. */
  sinceSeenMs: number | null;
  agent: 'signed' | 'standard' | 'none';
  windows: boolean;
  patch: PatchState;
  pendingCount: number;
  rebootRequired: boolean | null;
  /** System disk free, percent; null when not reported. */
  diskFreePercent: number | null;
  /** Open (open or acknowledged) alerts by severity; null when the reader may not read alerts. */
  alerts: { critical: number; warning: number; info: number } | null;
}

export interface HealthLimits {
  /** HEARTBEAT_STALE_MS (common/connectivity.ts). */
  reportingMs: number;
  /** The report's silent period, in days. */
  silentDays: number;
}

export type ReasonCode =
  | 'critical_alert' | 'disk_critical' | 'silent'
  | 'not_reporting' | 'updates_missing' | 'scan_stale' | 'restart_pending' | 'warning_alert' | 'disk_low' | 'no_agent'
  | 'never_reported' | 'no_scan' | 'disk_unknown' | 'alerts_hidden';

export interface HealthReason { code: ReasonCode; level: Exclude<HealthState, 'healthy'>; text: string }
export interface Health { state: HealthState; reasons: HealthReason[] }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function endpointHealth(f: HealthFacts, lim: HealthLimits): Health {
  const r: HealthReason[] = [];
  const add = (level: HealthReason['level'], code: ReasonCode, text: string) => r.push({ code, level, text });

  // Reporting
  if (f.sinceSeenMs === null) add('unknown', 'never_reported', 'Has never reported.');
  else if (f.sinceSeenMs > lim.silentDays * 86_400_000) add('unhealthy', 'silent', `Not heard from in more than ${plural(lim.silentDays, 'day')}.`);
  else if (f.sinceSeenMs > lim.reportingMs) add('attention', 'not_reporting', 'Not reporting now (no heartbeat in the last 30 minutes).');

  if (f.agent === 'none') add('attention', 'no_agent', 'No agent has reported; only remote access is available.');

  // Patches (Windows only)
  if (f.windows) {
    if (f.patch === 'no_scan') add('unknown', 'no_scan', 'No Windows Update scan has been received.');
    else if (f.patch === 'stale_scan') add('attention', 'scan_stale', 'The last Windows Update scan is out of date.');
    else if (f.patch === 'needs_updates') add('attention', 'updates_missing', `${plural(f.pendingCount, 'update')} waiting to install.`);
    if (f.rebootRequired === true && f.patch !== 'no_scan') add('attention', 'restart_pending', 'A restart is pending to finish updates.');
  }

  // Disk
  if (f.diskFreePercent === null) add('unknown', 'disk_unknown', 'System disk space has not been reported.');
  else if (f.diskFreePercent < CRITICAL_DISK_PERCENT) add('unhealthy', 'disk_critical', `System disk ${f.diskFreePercent.toFixed(1)}% free.`);
  else if (f.diskFreePercent < LOW_DISK_PERCENT) add('attention', 'disk_low', `System disk ${f.diskFreePercent.toFixed(1)}% free.`);

  // Alerts
  if (f.alerts === null) add('unknown', 'alerts_hidden', 'Alerts are not visible to you.');
  else {
    if (f.alerts.critical > 0) add('unhealthy', 'critical_alert', `${plural(f.alerts.critical, 'open critical alert')}.`);
    if (f.alerts.warning > 0) add('attention', 'warning_alert', `${plural(f.alerts.warning, 'open warning alert')}.`);
  }

  const has = (l: HealthReason['level']) => r.some((x) => x.level === l);
  const state: HealthState = has('unhealthy') ? 'unhealthy' : has('attention') ? 'attention' : has('unknown') ? 'unknown' : 'healthy';
  const order: Record<HealthReason['level'], number> = { unhealthy: 0, attention: 1, unknown: 2 };
  r.sort((a, b) => order[a.level] - order[b.level]);
  return { state, reasons: r };
}

export const HEALTH_DEFINITION =
  'Healthy: reporting now, an agent, a current Windows Update scan with nothing waiting and no restart pending (Windows), the system disk at least '
  + `${LOW_DISK_PERCENT}% free, and no open warning or critical alert. Needs attention: any of those not met. Unhealthy: an open critical alert, `
  + `the system disk under ${CRITICAL_DISK_PERCENT}% free, or not heard from for the silent period. Unknown: nothing wrong found, but a fact is missing `
  + '(never reported, no scan, no disk reported, or alerts you may not read). A missing fact is never counted as healthy.';

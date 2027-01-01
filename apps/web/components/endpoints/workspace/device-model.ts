/**
 * What the device workspace derives from data the page already loads.
 *
 * Nothing here fetches. The queries live in use-device-data.ts and share their
 * keys with the tabs, so the header, the Overview and a tab never disagree and
 * never fetch the same thing twice.
 */

import type { AlertRow } from '@/components/monitoring/alerts';
import { connectivityFrom, connectivityHint, connectivityLabel, HEARTBEAT_STALE_MS } from '@/lib/connectivity';

export type WorkspaceTab =
  | 'overview' | 'performance' | 'monitoring' | 'security' | 'software' | 'processes' | 'services' | 'network' | 'patches' | 'events' | 'diagnostics' | 'actions' | 'terminal' | 'files' | 'chat' | 'history' | 'handoff';

export const TAB_LABEL: Record<WorkspaceTab, string> = {
  overview: 'Overview',
  performance: 'Performance',
  monitoring: 'Monitoring',
  security: 'Security',
  software: 'Software',
  processes: 'Processes',
  services: 'Services',
  network: 'Network',
  patches: 'Patches',
  events: 'Event logs',
  diagnostics: 'Diagnostics',
  actions: 'Actions',
  terminal: 'Terminal',
  files: 'Files',
  chat: 'Chat',
  history: 'History',
  // 0.278 (§285): the device's handoff notes, beside its history.
  handoff: 'Handoff notes',
};

/**
 * The tabs in groups (0.87, UX_AUDIT.md F-7): fifteen tabs in one row
 * scrolled sideways at every width below 1,920 px. The first row names the
 * group and the second holds its tabs. Every tab keeps its id, its `?tab=`
 * and its `tab-<id>` test id; a group button carries its tabs in `data-tabs`.
 */
export type TabGroup = 'overview' | 'health' | 'security' | 'software' | 'system' | 'tools' | 'remote' | 'history';
export const TAB_GROUPS: { id: TabGroup; label: string; tabs: WorkspaceTab[] }[] = [
  { id: 'overview', label: 'Overview', tabs: ['overview', 'performance'] },
  { id: 'health', label: 'Health', tabs: ['monitoring', 'events'] },
  // 0.122 (sec.scores): the Security & Compliance Center's device group, after Health (design §3.12).
  { id: 'security', label: 'Security', tabs: ['security'] },
  { id: 'software', label: 'Software & updates', tabs: ['software', 'patches'] },
  { id: 'system', label: 'System', tabs: ['processes', 'services', 'network'] },
  { id: 'tools', label: 'Tools', tabs: ['diagnostics', 'actions'] },
  { id: 'remote', label: 'Remote', tabs: ['terminal', 'files', 'chat'] },
  { id: 'history', label: 'History', tabs: ['history', 'handoff'] },
];
export function groupOf(t: WorkspaceTab): TabGroup {
  return TAB_GROUPS.find((g) => g.tabs.includes(t))?.id ?? 'overview';
}

/**
 * Old `?tab=` values, from before the tabs were regrouped (0.31). Alert links,
 * bookmarks and the docs screenshots used them, so they still land somewhere.
 */
const LEGACY_TAB: Record<string, WorkspaceTab> = {
  notes: 'history',
  timeline: 'history',
  'access-review': 'history',
  sessions: 'history',
  'event-log': 'events',
  'test-connection': 'diagnostics',
};

export function parseTab(raw: string | null | undefined): WorkspaceTab | null {
  if (!raw) return null;
  if (raw in TAB_LABEL) return raw as WorkspaceTab;
  return LEGACY_TAB[raw] ?? null;
}

/**
 * How long without a heartbeat before the server sweeps a computer offline
 * (markStaleEndpointsOffline). One constant since 0.35, in lib/connectivity.ts,
 * mirroring the API's: it is 30 minutes, the window the sweep has always run
 * with — this used to say 10, the method's unused default.
 */
export { HEARTBEAT_STALE_MS };

/** "4m ago", "3h ago", "12d ago" — for values whose age is the point. */
export function ago(at: string | Date | null | undefined): string {
  if (!at) return 'never';
  const ms = Date.now() - new Date(at).getTime();
  if (!Number.isFinite(ms)) return 'unknown';
  if (ms < 60_000) return 'just now';
  const m = Math.floor(ms / 60_000);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function isStale(at: string | null | undefined, maxAgeMs: number): boolean {
  if (!at) return true;
  return Date.now() - new Date(at).getTime() > maxAgeMs;
}

// ── Agent type (docs/capabilities.md) ──────────────────────────────────────

export type AgentKind = 'signed' | 'standard' | 'rustdesk-only' | 'unknown';

export interface AgentType {
  kind: AgentKind;
  label: string;
  /** One line on what this means for the technician. */
  explanation: string;
  /**
   * The read-only POSIX agent — Linux (0.32) or macOS (0.33): it reports
   * heartbeat, inventory, pending updates and (0.119) installed software, and
   * acts on nothing the server sends, so there is no event log, no uninstall
   * and nothing to queue on the computer.
   */
  readOnlyOs?: 'Linux' | 'macOS';
}

const isLinux = (platform: string) => platform.startsWith('linux');
const isMac = (platform: string) => /^(macos|mac|darwin|osx|os x)\b/.test(platform);

/**
 * Which agent the computer runs, from what its heartbeats report.
 *
 * `updateChannel` is self-reported: it decides what the portal withholds, never
 * what it sends, and the signed agent verifies every plan itself — so this is
 * a description, not a permission.
 */
export function agentType(ep: Record<string, unknown>): AgentType {
  const platform = String(ep.platform ?? '').toLowerCase().trim();
  // A Linux computer installed from 0.32 on, or a Mac installed with sudo from
  // 0.33 on, runs the read-only agent; one installed before has RustDesk only
  // and never sends an agent version.
  const os = isLinux(platform) ? 'Linux' : isMac(platform) ? 'macOS' : null;
  if (os && ep.agentVersion) {
    return {
      kind: 'standard',
      label: `Standard (${os})`,
      explanation: os === 'Linux'
        ? 'Reports inventory, installed packages and pending package updates (read-only). No event logs, and it runs nothing the console sends.'
        : 'Reports inventory, installed applications and the updates macOS last found (read-only). No event logs, and it runs nothing the console sends.',
      readOnlyOs: os,
    };
  }
  if (os) {
    return {
      kind: 'rustdesk-only',
      label: 'RustDesk only',
      explanation: os === 'Linux'
        ? 'Remote access only: installed before the Linux agent existed. Re-run the Linux installer from an enrolment link to add inventory and pending updates.'
        : 'Remote access only: installed before the macOS agent existed, or without sudo. Re-run the macOS installer with sudo from an enrolment link to add inventory and pending updates.',
    };
  }
  if (ep.updateChannel === 'signed') {
    return {
      kind: 'signed',
      label: 'Signed agent',
      explanation: 'Reports inventory, monitoring and patch status, and can run approved actions and patch deployments.',
    };
  }
  if (platform === 'windows' || ep.agentVersion) {
    return {
      kind: 'standard',
      label: 'Standard agent (read-only)',
      // 0.208 (§202): a reduced-security endpoint, said as such: the standard agent cannot verify what the portal sends.
      explanation: 'Reduced security: the standard (legacy) agent cannot verify anything the portal sends, so it is read-only until migrated to the signed agent. It reports inventory, monitoring and pending updates; approved actions, scripts, patch deployment and password rotation need the signed agent.',
    };
  }
  return { kind: 'unknown', label: 'Agent unknown', explanation: 'This device has not reported which agent it runs.' };
}

export const reportsInventory = (a: AgentType) => a.kind === 'signed' || a.kind === 'standard' || a.kind === 'unknown';
/** Event logs, processes, services and network: the Windows agents only (installed software is every reporting agent's from 0.119). */
export const reportsWindowsDetail = (a: AgentType) => reportsInventory(a) && !a.readOnlyOs;
/** Something the console can queue on the computer (reinstall): not the read-only Linux or macOS agent. */
export const acceptsQueuedWork = (a: AgentType) => reportsInventory(a) && !a.readOnlyOs;

// ── Connection status ──────────────────────────────────────────────────────

export interface DeviceStatus {
  tone: 'online' | 'degraded' | 'offline' | 'inactive';
  label: string;
  detail: string | null;
}

/**
 * Online / offline, said the way it is known.
 *
 * `isOnline` is true either from a recent heartbeat or because the RustDesk
 * server can reach the machine while its agent is silent. The second is still
 * "online" for connecting, but every agent-reported value on the page is then
 * as old as the last check-in, and the header says so.
 */
export function deviceStatus(ep: Record<string, unknown>): DeviceStatus {
  const lastSeen = (ep.lastSeenAt as string | null) ?? null;
  if (ep.status === 'ARCHIVED') return { tone: 'inactive', label: 'Archived', detail: 'Nobody can connect until it is restored.' };
  if (ep.status === 'PENDING_ENROLLMENT') return { tone: 'inactive', label: 'Not enrolled yet', detail: 'Its installer has not checked in.' };
  // 0.35: the three states of lib/connectivity.ts. Reachable through RustDesk
  // with a silent agent is amber, never "Online" — and a computer that never
  // sent a heartbeat but is reachable is that too, not green.
  const c = connectivityFrom(ep);
  if (c === 'agent_silent') {
    return { tone: 'degraded', label: connectivityLabel(c, lastSeen), detail: connectivityHint(c) };
  }
  if (c === 'online') return { tone: 'online', label: 'Online', detail: null };
  return { tone: 'offline', label: lastSeen ? `Offline since ${ago(lastSeen)}` : 'Offline', detail: lastSeen ? null : 'Never checked in.' };
}

export const STATUS_DOT: Record<DeviceStatus['tone'], string> = {
  online: 'bg-status-success-base',
  degraded: 'bg-status-warning-base',
  offline: 'bg-gray-400',
  inactive: 'bg-gray-400',
};

// ── Alerts ─────────────────────────────────────────────────────────────────

const SEVERITY_RANK: Record<AlertRow['severity'], number> = { CRITICAL: 3, WARNING: 2, INFO: 1 };

/** The computer's open agent-silent alert (0.36), if a monitor raised one. The Agent card and the header link to it. */
export function agentSilentAlert(alerts: AlertRow[] | null | undefined): AlertRow | null {
  return (alerts ?? []).find((a) => a.kind === 'AGENT_SILENT' && a.state !== 'RESOLVED') ?? null;
}
export const alertHref = (a: Pick<AlertRow, 'id'>) => `/alerts?alert=${encodeURIComponent(a.id)}`;

export function openAlerts(alerts: AlertRow[] | null | undefined): AlertRow[] {
  return (alerts ?? [])
    .filter((a) => a.state !== 'RESOLVED')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || +new Date(b.lastSeenAt) - +new Date(a.lastSeenAt));
}

export function worstSeverity(alerts: AlertRow[]): AlertRow['severity'] | null {
  return alerts.reduce<AlertRow['severity'] | null>((w, a) => (!w || SEVERITY_RANK[a.severity] > SEVERITY_RANK[w] ? a.severity : w), null);
}

// ── Monitors, in words ─────────────────────────────────────────────────────

export const MONITOR_KIND_LABEL: Record<string, string> = {
  OFFLINE: 'Offline',
  DISK_FREE: 'Disk space',
  CPU_HIGH: 'Processor load',
  MEMORY_HIGH: 'Memory use',
  SERVICE_STOPPED: 'Windows service',
  EVENT_MATCH: 'Event log',
  REBOOT_PENDING: 'Restart pending',
  AGENT_SILENT: 'Agent silent',
  DRIVE_FREE: 'Drive space',
  UPTIME_LONG: 'Not restarted',
  UPDATES_MISSING: 'Updates outstanding',
  UPDATE_FAILED: 'Update failed',
  WARRANTY_EXPIRING: 'Warranty ending',
  BACKUP_STALE: 'Backup stale',
  BACKUP_FAILED: 'Backup failed',
  DRILL_FAILED: 'Restore drill failed',
  RPO_EXCEEDED: 'RPO exceeded',
  SECURITY_POLICY_DRIFT: 'Security policy drift',
  CREDENTIAL_ROTATION: 'Credential rotation',
  DISK_FORECAST: 'Disk forecast',
  WINDOWS_SUPPORT: 'Windows support',
};

const EVENT_LEVEL: Record<number, string> = { 0: 'any', 1: 'Critical', 2: 'Error', 3: 'Warning', 4: 'Information', 5: 'Verbose' };

/** What a monitor watches for, as a sentence fragment. Parameters as engine.ts validates them. */
export function describeMonitor(kind: string, p: Record<string, unknown>): string {
  const n = (k: string) => (typeof p[k] === 'number' ? (p[k] as number) : null);
  switch (kind) {
    case 'OFFLINE': return `no check-in for ${n('minutes') ?? 15} minutes`;
    case 'DISK_FREE': return `system disk under ${n('minFreePercent') ?? 10}% free${n('minFreeMb') ? ` or under ${Math.round((n('minFreeMb') as number) / 1024)} GB` : ''}`;
    case 'CPU_HIGH': return `processor above ${n('percent') ?? 95}% for ${n('samples') ?? 5} check-ins in a row`;
    case 'MEMORY_HIGH': return `memory above ${n('percent') ?? 95}% for ${n('samples') ?? 5} check-ins in a row`;
    case 'SERVICE_STOPPED': return `${String(p.service ?? '?')} not running${p.alertIfMissing ? ' or missing' : ''}`;
    case 'REBOOT_PENDING': return `a restart pending for over ${n('hours') ?? 72} hours`;
    case 'AGENT_SILENT': return `RustDesk reachable but no agent check-in for ${n('minutes') ?? 60} minutes`;
    case 'DRIVE_FREE': {
      // 0.246 (§243): mount points too; the API defaults exceptMounts to `/`.
      const named = [...(Array.isArray(p.drives) ? (p.drives as string[]) : []), ...(Array.isArray(p.mounts) ? (p.mounts as string[]) : [])];
      const only = named.length ? ` (${named.join(', ')})` : '';
      const exceptList = [...(Array.isArray(p.exceptDrives) ? (p.exceptDrives as string[]) : []), ...(Array.isArray(p.exceptMounts) ? (p.exceptMounts as string[]) : ['/'])];
      const except = exceptList.length ? `, except ${exceptList.join(', ')}` : '';
      return `any fixed drive or mount point${only} under ${n('minFreePercent') ?? 10}% free${n('minFreeMb') ? ` or under ${Math.round((n('minFreeMb') as number) / 1024)} GB` : ''}${except}`;
    }
    case 'UPTIME_LONG': return `not restarted for ${n('days') ?? 30} days`;
    case 'UPDATES_MISSING': return `${Array.isArray(p.classes) ? (p.classes as string[]).join(' or ') : 'security or critical'} updates outstanding for ${n('days') ?? 30} days`;
    case 'UPDATE_FAILED': return `an update install failed in the last ${n('days') ?? 7} days`;
    case 'WARRANTY_EXPIRING': return `hardware warranty ends within ${n('daysBefore') ?? 30} days, or has ended`;
    case 'BACKUP_STALE': return `no successful backup for ${n('hours') ?? 26} hours (or the RPO target)`;
    case 'BACKUP_FAILED': return `${n('consecutive') ?? 1} failed backup job${(n('consecutive') ?? 1) === 1 ? '' : 's'} in a row`;
    case 'DRILL_FAILED': return `a restore drill failed in the last ${n('days') ?? 30} days`;
    case 'RPO_EXCEEDED': return `the newest recovery point older than the RPO target${n('fallbackHours') ? ` (or ${n('fallbackHours')} hours)` : ''}`;
    case 'SECURITY_POLICY_DRIFT': return `out of a security policy's compliance for ${n('hours') ?? 24} hours${p.conflicts === false ? '' : ', or its assignments in conflict'}${(n('group') ?? 0) >= 2 ? `; grouped from ${n('group')} devices` : ''}`;
    case 'CREDENTIAL_ROTATION': return `a password rotation not acknowledged by the device for ${n('hours') ?? 24} hours${p.failed === false ? '' : ', or an automatic rotation given up'}${p.refused === false ? '' : ', or a confirmation refused'}${p.notStaged === false ? '' : ', or a rotation after a revocation not staged'}`;
    case 'DISK_FORECAST': return `a fixed drive or mount point forecast to be full within ${n('days') ?? 14} days, from the last ${n('windowDays') ?? 14} days of its history`;
    case 'WINDOWS_SUPPORT': return `Windows out of support${(n('daysBefore') ?? 90) > 0 ? `, or ending within ${n('daysBefore') ?? 90} days` : ''}${(n('behindDays') ?? 45) > 0 ? `, or missing a monthly update released over ${n('behindDays') ?? 45} days ago` : ''}`;
    case 'EVENT_MATCH': {
      const ids = Array.isArray(p.ids) && p.ids.length ? `event ID ${(p.ids as number[]).join(', ')}` : null;
      const levels = Array.isArray(p.levels) && p.levels.length ? (p.levels as number[]).map((l) => EVENT_LEVEL[l] ?? l).join(' / ') : null;
      const provider = typeof p.provider === 'string' ? `from ${p.provider}` : null;
      const threshold = n('threshold');
      return [`${String(p.log ?? '?')} log`, ids, levels, provider, threshold && threshold > 1 ? `${threshold} or more` : null].filter(Boolean).join(', ');
    }
    default: return '';
  }
}

export const SCOPE_LABEL = (k: string) =>
  k === 'global' ? 'all devices' : ({ b: 'this customer', s: 'this site', g: 'a device group', e: 'this device' } as Record<string, string>)[k[0]] ?? k;

/**
 * Where a monitor came from and what it beat, in words (0.35): "group Kiosks
 * (priority 2) — ahead of group Tills (priority 5) on priority; replacing
 * site HQ, business Acme". Names come from the API's scopeNames.
 */
export function monitorSource(
  r: { inheritedFrom: string; priority?: number | null; overrides?: string[]; outranked?: { scopeKey: string; priority: number | null; reason: string }[] },
  names: Record<string, string> = {},
): string {
  const name = (k: string) => names[k] ?? SCOPE_LABEL(k);
  const head = `set for ${name(r.inheritedFrom)}${r.inheritedFrom.startsWith('g:') && r.priority != null ? ` (priority ${r.priority})` : ''}`;
  const out = r.outranked ?? (r.overrides ?? []).map((k) => ({ scopeKey: k, priority: null, reason: 'more_specific' }));
  const byPriority = out.filter((o) => o.reason !== 'more_specific').map((o) => `${name(o.scopeKey)}${o.priority != null ? ` (priority ${o.priority})` : ''}`);
  const broader = out.filter((o) => o.reason === 'more_specific').map((o) => name(o.scopeKey));
  return [head, byPriority.length ? `ahead of ${byPriority.join(', ')} on priority` : '', broader.length ? `replacing ${broader.join(', ')}` : ''].filter(Boolean).join(' — ');
}

export const CHANGE_LABEL: Record<string, string> = {
  hardware: 'Hardware', os: 'Operating system', disk: 'Disk', network: 'Network', software: 'Software', printer: 'Printer',
  // 0.283 (§290): re-enrolment and replacement (dm.reenrol-lineage).
  agent: 'Agent',
};

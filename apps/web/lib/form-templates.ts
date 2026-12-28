/**
 * Form templates (0.114, UX P1-14; directive templates): starting points for
 * four forms that had none — rule device groups, restart windows, maintenance
 * windows and notification policies.
 *
 * Pure: no import, no fetch, no clock. A template only FILLS IN a form. It
 * never saves, proposes or approves anything, and the form's own button (with
 * its own confirmation and approval) still does that. Each kind names what a
 * template may fill (`*_FIELDS`) and what it never touches (`*_NEVER`);
 * unit-form-templates.mjs holds every template to both.
 *
 *   device groups        the rule's filters and a name (other rule filters on
 *                        the list are cleared, the site kept); never the
 *                        customer, and never a search or "mine" (a rule
 *                        refuses both).
 *   restart windows      the rule ("if required" only) and the window; never
 *                        the RustDesk exception, the priority or "no automatic
 *                        restarts", and never "always restart".
 *   maintenance windows  a reason, a length and the monitors it holds; never
 *                        the start (blank is now) or the scope.
 *   notifications        levels (minutes and severity) with an EMPTY
 *                        destination each; never a destination, never
 *                        tickets. Nobody is notified until a person names
 *                        who.
 *   software bundles     (0.115) winget package ids to TICK in the catalog
 *                        browser; never a version, hash, installer or
 *                        catalog. Each id is looked up in the server's copy
 *                        of the winget index, and only "Add N selected"
 *                        adds anything, through the ordinary bulk path.
 */

// ── Device groups ───────────────────────────────────────────────────────────

/** The rule filters a template may set: a subset of the device list's RULE_KEYS. */
export const GROUP_FIELDS = ['online', 'alerts', 'restartPending', 'agent', 'platform', 'patches', 'notSeenDays', 'warranty', 'windowsRole', 'deviceClass'] as const;
export const GROUP_NEVER = ['businessId', 'siteId', 'search', 'groupId', 'status', 'mine', 'tag', 'os'] as const;
export type GroupRuleKey = (typeof GROUP_FIELDS)[number];

export interface GroupTemplate {
  id: string;
  label: string;
  why: string;
  name: string;
  rule: Partial<Record<GroupRuleKey, string | boolean>>;
}

export const GROUP_TEMPLATES: readonly GroupTemplate[] = [
  { id: 'servers', label: 'Servers', name: 'Servers', rule: { windowsRole: 'server' },
    why: 'Every Windows Server the agent reports, for server monitors, patch policies and restart windows.' },
  { id: 'workstations', label: 'Workstations', name: 'Workstations', rule: { windowsRole: 'workstation' },
    why: 'Every Windows desktop and laptop, for workstation monitors and lunchtime patching.' },
  { id: 'not-seen-week', label: 'Not seen for a week', name: 'Not seen for a week', rule: { notSeenDays: '7' },
    why: 'Devices that have not checked in for seven days: lost, retired, or off the network.' },
  { id: 'updates-pending', label: 'Updates pending', name: 'Updates pending', rule: { patches: 'pending' },
    why: 'Devices whose last scan lists updates not yet installed.' },
  { id: 'restart-pending', label: 'Restart pending', name: 'Restart pending', rule: { restartPending: true },
    why: 'Devices waiting for a restart to finish installing updates.' },
  { id: 'agent-outdated', label: 'Agent out of date', name: 'Agent out of date', rule: { agent: 'outdated' },
    why: 'Devices running an older agent than this server offers.' },
  { id: 'warranty-90', label: 'Warranty ends within 90 days', name: 'Warranty ending soon', rule: { warranty: 'd90' },
    why: 'Hardware whose warranty ends in the next 90 days, from the stored end dates.' },
];

// ── Restart windows ─────────────────────────────────────────────────────────

export const RESTART_FIELDS = ['rule', 'window'] as const;
export const RESTART_NEVER = ['ignoreRemoteSession', 'priority', 'mode', 'timezone'] as const;

export type TemplateWindow =
  | { kind: 'weekly'; days: string[]; start: string; end: string }
  | { kind: 'monthly'; week: 'first' | 'second' | 'third' | 'fourth' | 'last'; weekday: string; offsetDays: number; start: string; end: string };

export interface RestartTemplate {
  id: string;
  label: string;
  why: string;
  /** Only "if required": a template never makes a device restart when Windows does not ask. */
  rule: 'if_required';
  window: TemplateWindow;
}

const EVERY_DAY = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

export const RESTART_TEMPLATES: readonly RestartTemplate[] = [
  { id: 'nightly', label: 'Workstations: nightly', rule: 'if_required',
    window: { kind: 'weekly', days: EVERY_DAY, start: '02:00', end: '04:00' },
    why: 'Restarts a device only when Windows says it needs one, any night between 02:00 and 04:00.' },
  { id: 'weekend', label: 'Weekend', rule: 'if_required',
    window: { kind: 'weekly', days: ['sat', 'sun'], start: '01:00', end: '05:00' },
    why: 'Restarts only when needed, early on Saturday or Sunday, for devices in use every weeknight.' },
  { id: 'servers-monthly', label: 'Servers: Sunday after Patch Tuesday', rule: 'if_required',
    window: { kind: 'monthly', week: 'second', weekday: 'tue', offsetDays: 5, start: '03:00', end: '05:00' },
    why: 'Restarts only when needed, early on the Sunday after Patch Tuesday, the same day the Servers patch template installs.' },
];

// ── Maintenance windows ─────────────────────────────────────────────────────

export const MAINTENANCE_FIELDS = ['reason', 'hours', 'ruleKeys'] as const;
export const MAINTENANCE_NEVER = ['startsAt', 'scope', 'businessId'] as const;

export interface MaintenanceTemplate {
  id: string;
  label: string;
  why: string;
  reason: string;
  hours: number;
  /** Monitor keys it holds; empty is every monitor. */
  ruleKeys: string[];
}

export const MAINTENANCE_TEMPLATES: readonly MaintenanceTemplate[] = [
  { id: 'server-work', label: 'Planned server work', reason: 'Planned server work', hours: 4, ruleKeys: [],
    why: 'Holds every notification for four hours while servers are worked on.' },
  { id: 'patch-night', label: 'Patch night', reason: 'Patch night: restarts expected', hours: 6, ruleKeys: ['offline', 'agent-silent', 'reboot-pending'],
    why: 'Holds only the offline, agent-silent and restart-pending notifications for six hours, so other problems still notify.' },
  { id: 'network-change', label: 'Network change', reason: 'Network change', hours: 2, ruleKeys: ['offline', 'agent-silent'],
    why: 'Holds the offline and agent-silent notifications for two hours while the network is changed.' },
];

// ── Notifications ───────────────────────────────────────────────────────────

export const NOTIFY_FIELDS = ['levels.afterMinutes', 'levels.minSeverity'] as const;
export const NOTIFY_NEVER = ['destinations', 'ticketing'] as const;
export type NotifySeverity = 'INFO' | 'WARNING' | 'CRITICAL';

export interface NotifyTemplate {
  id: string;
  label: string;
  why: string;
  levels: { afterMinutes: number; minSeverity: NotifySeverity }[];
}

export const NOTIFY_TEMPLATES: readonly NotifyTemplate[] = [
  { id: 'critical-then-all', label: 'Critical at once, then everything', levels: [{ afterMinutes: 0, minSeverity: 'CRITICAL' }, { afterMinutes: 30, minSeverity: 'WARNING' }],
    why: 'A critical alert notifies at once; a warning still open and unacknowledged after 30 minutes notifies too.' },
  { id: 'escalate', label: 'Escalate if nobody acknowledges', levels: [{ afterMinutes: 0, minSeverity: 'WARNING' }, { afterMinutes: 60, minSeverity: 'WARNING' }],
    why: 'Warnings and above notify the first destination at once, and a second one if nobody has acknowledged after an hour.' },
  { id: 'quiet', label: 'Critical only', levels: [{ afterMinutes: 15, minSeverity: 'CRITICAL' }],
    why: 'Only critical alerts still open after 15 minutes notify; everything else stays on the Alerts page.' },
];

// ── Software bundles (0.115) ────────────────────────────────────────────────

export const SOFTWARE_FIELDS = ['packageIds'] as const;
export const SOFTWARE_NEVER = ['version', 'sha256', 'installerUrl', 'scope', 'businessId', 'architecture'] as const;
/** The bulk add's own cap (BULK_MAX in winget-browser.tsx and the API's TOO_MANY_PACKAGES). */
export const SOFTWARE_BUNDLE_MAX = 25;

export interface SoftwareBundle {
  id: string;
  label: string;
  why: string;
  /** winget package ids, exactly as winget-pkgs names them. */
  packageIds: string[];
}

export const SOFTWARE_BUNDLES: readonly SoftwareBundle[] = [
  { id: 'workstation-basics', label: 'Workstation basics',
    packageIds: ['Google.Chrome', 'Mozilla.Firefox', '7zip.7zip', 'Adobe.Acrobat.Reader.64-bit', 'VideoLAN.VLC'],
    why: 'Two browsers, an archive tool, a PDF reader and a media player: what most office desktops are asked for first.' },
  { id: 'meetings', label: 'Meetings and chat',
    packageIds: ['Zoom.Zoom', 'Microsoft.Teams', 'SlackTechnologies.Slack'],
    why: 'The common meeting and chat clients, for customers who use more than one.' },
  { id: 'runtimes', label: 'Runtimes',
    packageIds: ['Microsoft.VCRedist.2015+.x64', 'Microsoft.DotNet.DesktopRuntime.8', 'Microsoft.DotNet.DesktopRuntime.9'],
    why: 'The Visual C++ and .NET desktop runtimes that line-of-business applications most often need.' },
  { id: 'technician', label: 'Technician tools',
    packageIds: ['Notepad++.Notepad++', 'Microsoft.PowerShell', 'WinSCP.WinSCP', 'PuTTY.PuTTY', 'WiresharkFoundation.Wireshark'],
    why: 'An editor, PowerShell 7, file transfer, SSH and a packet capture tool, for the devices technicians work from.' },
];

// ── Previews ────────────────────────────────────────────────────────────────

const DAY: Record<string, string> = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
const WEEKDAY: Record<string, string> = { mon: 'Monday', tue: 'Tuesday', wed: 'Wednesday', thu: 'Thursday', fri: 'Friday', sat: 'Saturday', sun: 'Sunday' };

export function windowText(w: TemplateWindow): string {
  if (w.kind === 'weekly') {
    const days = w.days.length === 7 ? 'Every day' : w.days.map((d) => DAY[d] ?? d).join(', ');
    return `${days} ${w.start}–${w.end}`;
  }
  return `${w.offsetDays ? `${w.offsetDays} days after ` : ''}the ${w.week} ${WEEKDAY[w.weekday] ?? w.weekday} of each month, ${w.start}–${w.end}`;
}

export function restartPreview(t: RestartTemplate): string[] {
  return [
    'When: only if Windows says a restart is needed',
    `Window: ${windowText(t.window)}, in the time zone the form shows`,
    'Restarting while a technician is connected through RustDesk: not set (it waits)',
  ];
}

export function maintenancePreview(t: MaintenanceTemplate): string[] {
  return [
    `Reason: ${t.reason}`,
    `Length: ${t.hours} hours, starting when you choose (blank is now)`,
    `Holds: ${t.ruleKeys.length ? t.ruleKeys.join(', ') : 'every monitor'}`,
  ];
}

export function notifyPreview(t: NotifyTemplate): string[] {
  return [
    ...t.levels.map((l, i) => `Level ${i + 1}: ${l.minSeverity.toLowerCase()} and above, after ${l.afterMinutes} minute${l.afterMinutes === 1 ? '' : 's'}`),
    'Destinations: not set by the template. Each level gets an empty one for you to fill in',
    'Tickets: unchanged',
  ];
}

export function softwarePreview(t: SoftwareBundle): string[] {
  return [
    `Packages: ${t.packageIds.join(', ')}`,
    'Ticked in the list below if this server\'s copy of the winget index has them; one already in the catalog is not ticked',
    'Version, installer and hash: read from winget-pkgs when you add them, as for any package',
    'Catalog: the one chosen above (the template never picks one)',
  ];
}

/** What looking a bundle up found: ticked, already there, not installable, or not in the index. */
export function bundleOutcome(t: SoftwareBundle, found: { packageId: string; installable: boolean; there: boolean }[]): { tick: string[]; there: string[]; notInstallable: string[]; missing: string[] } {
  const by = new Map(found.map((f) => [f.packageId.toLowerCase(), f]));
  const out = { tick: [] as string[], there: [] as string[], notInstallable: [] as string[], missing: [] as string[] };
  for (const id of t.packageIds) {
    const f = by.get(id.toLowerCase());
    if (!f) out.missing.push(id);
    else if (f.there) out.there.push(f.packageId);
    else if (!f.installable) out.notInstallable.push(f.packageId);
    else out.tick.push(f.packageId);
  }
  return out;
}

export function bundleSummary(o: ReturnType<typeof bundleOutcome>): string {
  const parts = [`${o.tick.length} ticked`];
  if (o.there.length) parts.push(`Already in the catalog: ${o.there.join(', ')}`);
  if (o.notInstallable.length) parts.push(`No installable version in the index: ${o.notInstallable.join(', ')}`);
  if (o.missing.length) parts.push(`Not in this server's copy of the winget index: ${o.missing.join(', ')}`);
  return `${parts.join('. ')}.`;
}

const RULE_WORDS: Record<string, (v: string | boolean) => string> = {
  windowsRole: (v) => (v === 'server' ? 'Windows Server' : 'Windows desktops and laptops'),
  deviceClass: (v) => `device type ${String(v).replace(/_/g, ' ')}`,
  notSeenDays: (v) => `not seen for at least ${v} days`,
  patches: (v) => (v === 'pending' ? 'updates pending' : v === 'critical' ? 'critical updates pending' : `updates: ${v}`),
  restartPending: () => 'restart pending',
  agent: (v) => (v === 'outdated' ? 'agent out of date' : `agent: ${v}`),
  warranty: (v) => (v === 'd90' ? 'warranty ends within 90 days' : `warranty: ${v}`),
  online: (v) => `connectivity: ${v}`,
  alerts: (v) => `alerts: ${v}`,
  platform: (v) => `platform: ${v}`,
};

export function groupPreview(t: GroupTemplate): string[] {
  return [
    `Name: ${t.name}`,
    `Rule: ${Object.entries(t.rule).map(([k, v]) => (RULE_WORDS[k] ?? ((x: string | boolean) => `${k}: ${x}`))(v)).join(' and ')}`,
    'Other rule filters on the list are cleared; the customer and site filters stay',
    'Customer: the one the list is filtered to (the template never picks one)',
  ];
}

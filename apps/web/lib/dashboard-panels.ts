/**
 * The dashboard's panels and tiles, what each one counts, and who sees
 * which panels by default (0.101, UX P0-6; directive §8; audit F-6;
 * acceptance U-3, U-6).
 *
 * Pure: no import, no clock, no fetch. unit-dashboard.mjs tests it, and §96
 * holds DASHBOARD_PANELS and DASHBOARD_LAYOUTS against the API's model.ts and
 * migration 0108, word for word and in order.
 *
 * Which panels show is a presentation preference, stored per person
 * (UserNavPreference.dashboardLayout / dashboardPanels). It grants nothing:
 * a panel the server sends as null (no permission) is never drawn, whatever
 * the preference says, and hiding a panel hides nothing anywhere else.
 */

/** Every panel, in reading order. The ids are stored; never rename one. */
export const DASHBOARD_PANELS = ['queue', 'attention', 'customers', 'in-progress', 'patch', 'recent-alerts', 'activity', 'recent-devices', 'map'] as const;
export type PanelId = (typeof DASHBOARD_PANELS)[number];

/**
 * `role`: the defaults for the person's role (the stored default);
 * `technician` / `owner`: one of those sets, chosen; `custom`: exactly
 * `dashboardPanels`.
 */
export const DASHBOARD_LAYOUTS = ['role', 'technician', 'owner', 'custom'] as const;
export type DashboardLayout = (typeof DASHBOARD_LAYOUTS)[number];

/** A technician works the queue: everything. */
export const TECHNICIAN_PANELS: readonly PanelId[] = DASHBOARD_PANELS;
/**
 * A business owner reads how things stand: who and what is affected,
 * patches, alerts and what happened, not the technician's work queue,
 * work in hand or their own recent sessions.
 */
export const OWNER_PANELS: readonly PanelId[] = ['attention', 'customers', 'patch', 'recent-alerts', 'activity', 'map'];

export interface DefinitionEntry {
  title: string;
  /** What is counted, from what, and what is left out. One or two sentences. */
  counts: string;
  /** The records behind it, when a page lists them. */
  href?: string;
  hrefLabel?: string;
}

export const PANEL_DEFINITIONS: Record<PanelId, DefinitionEntry> = {
  queue: {
    title: 'Work on next',
    counts: 'One row per device (or site outage), most urgent first: site outages, open alerts, failed or uncertain actions, failed client update rollouts, approval requests, offline devices, silent agents and pending restarts you can see, and (0.165) known-exploited vulnerabilities, policy drift, expiring exceptions, overdue rotations and reboots, unknown critical checks and blocked patch rings you can act on; each issue with its own reason, owner, evidence and age. Several of one cause at one site are one row. Acknowledged alerts (under Being worked on) and alerts in a maintenance window are left out.',
    href: '/alerts?state=open', hrefLabel: 'Open alerts',
  },
  attention: {
    title: 'Devices needing attention',
    counts: 'From 0.129 part of Work on next: devices you can see that are offline, have a silent agent, a pending restart, an open alert or a failed action, each one row with all of its issues. A device that has never checked in is listed as offline, never as fine.',
    href: '/endpoints?sort=health&dir=desc', hrefLabel: 'Devices by health',
  },
  customers: {
    title: 'Customers affected',
    counts: 'From 0.129 part of Work on next: every row names its customer, and the line above the rows lists the customers in the queue, the worst first.',
    href: '/businesses', hrefLabel: 'Customers',
  },
  'in-progress': {
    title: 'Being worked on',
    counts: 'Approved actions not yet finished, patch deployments in progress, live remote sessions and acknowledged alerts, one compact row each: what, which device, and its state.',
    href: '/automation/tasks?state=in_flight', hrefLabel: 'Tasks in progress',
  },
  patch: {
    title: 'Patch status',
    counts: 'Every device you can see by its last Windows Update scan: up to date, updates pending, a scan too old to count, or never scanned. Old and missing scans are never counted as up to date.',
    href: '/reports/patch-compliance', hrefLabel: 'Patch compliance report',
  },
  'recent-alerts': {
    title: 'Alerts',
    counts: 'The newest open and acknowledged alerts you can see. With no monitor configured nothing can alert, and the panel says so instead of showing an empty list as healthy.',
    href: '/alerts', hrefLabel: 'All alerts',
  },
  activity: {
    title: 'Activity',
    counts: 'Alert, action, patch, session and device events from the last 7 days, from the audit log, newest first.',
    href: '/audit', hrefLabel: 'Audit log',
  },
  'recent-devices': {
    title: 'Recent devices',
    counts: 'Devices you opened a remote session to, newest first, that you can still see.',
    href: '/endpoints?mine=recent', hrefLabel: 'Recently opened devices',
  },
  map: {
    title: 'Locations',
    counts: 'Roughly where devices are: the city (or only the country) of the public address each one last reported from, looked up in this server\'s own GeoIP database. A device whose address cannot be placed is not drawn, and the map fits itself to the devices in the customer scope.',
  },
};

export const TILE_IDS = ['devices', 'critical-alerts', 'restart', 'patch-compliance', 'warranty', 'failed-actions', 'approval', 'sessions'] as const;
export type TileId = (typeof TILE_IDS)[number];

export const TILE_DEFINITIONS: Record<TileId, DefinitionEntry> = {
  devices: {
    title: 'Devices',
    counts: 'Enrolled devices you can see. Online means the agent checked in within 30 minutes; agent silent means reachable through RustDesk but the agent has not checked in; offline is neither.',
    href: '/endpoints', hrefLabel: 'All devices',
  },
  'critical-alerts': {
    title: 'Critical alerts',
    counts: 'Open critical alerts you can see, not counting those in a maintenance window; the line under it counts open alerts at any severity. With no monitor configured this is "No monitors", not zero.',
    href: '/alerts?state=open&severity=critical', hrefLabel: 'Open critical alerts',
  },
  restart: {
    title: 'Restart pending',
    counts: 'Devices whose last update scan, or an open alert, says Windows needs a restart. A device that was never scanned cannot say, and is counted under "never scanned" instead.',
    href: '/endpoints?restartPending=true', hrefLabel: 'Devices needing a restart',
  },
  'patch-compliance': {
    title: 'Patch compliance',
    counts: 'The share of recently scanned devices with no update pending. Devices with an old or missing scan are left out of the percentage and shown as coverage, so a fleet that never scanned is "No data", not 100%.',
    href: '/reports/patch-compliance', hrefLabel: 'Patch compliance report',
  },
  warranty: {
    title: 'Warranty',
    counts: 'Devices whose hardware warranty has ended or ends within 30 days. Devices with no stored date are counted apart; the report says why each has none.',
    href: '/reports/warranty', hrefLabel: 'Warranty report',
  },
  'failed-actions': {
    title: 'Failed actions',
    counts: 'Approved actions in the last 7 days that failed on a device, or whose outcome the agent could not confirm.',
    href: '/automation/tasks?state=problem', hrefLabel: 'Failed or overdue tasks',
  },
  approval: {
    title: 'Pending approval',
    counts: 'Requested actions waiting for approvers on the approval signer. They are approved there, never in this console.',
    href: '/automation/tasks?state=approval', hrefLabel: 'Tasks pending approval',
  },
  sessions: {
    title: 'Active sessions',
    counts: 'Remote sessions the device\'s agent reports as connected now. A session confirmed earlier but not seen since, and one not yet connected, are counted apart.',
    href: '/sessions', hrefLabel: 'Remote support',
  },
};

/** The role's default: an owner who is neither a technician nor a Platform Admin reads; everyone else works. */
export function roleLayout(r: { isPlatformAdmin: boolean; isBusinessOwner: boolean; technician: boolean }): 'technician' | 'owner' {
  return r.isBusinessOwner && !r.isPlatformAdmin && !r.technician ? 'owner' : 'technician';
}

/** The panels to draw, in reading order. Unknown ids in a stored list are ignored. */
export function panelsFor(layout: string, panels: readonly string[], role: 'technician' | 'owner'): PanelId[] {
  const pick = layout === 'custom' ? panels : (layout === 'owner' || (layout !== 'technician' && role === 'owner')) ? OWNER_PANELS : TECHNICIAN_PANELS;
  const set = new Set(pick);
  return DASHBOARD_PANELS.filter((p) => set.has(p));
}

/** A stored panel list in canonical order with nothing unknown (what PUT sends). */
export function canonicalPanels(ids: readonly string[]): PanelId[] {
  const set = new Set(ids);
  return DASHBOARD_PANELS.filter((p) => set.has(p));
}

// ── Where each panel sits (0.129) ───────────────────────────────────────────

/**
 * The panels as the page draws them from 0.129. The stored ids are unchanged
 * (§96, 0108): "Work on next" is drawn when the queue, the attention list or
 * the customers list is chosen, since it now holds all three; the four bottom
 * panels are tabs. The picker offers one entry per place.
 */
export const WORK_PANELS: readonly PanelId[] = ['queue', 'attention', 'customers'];
export const SIDE_PANELS: readonly PanelId[] = ['patch', 'in-progress'];
export const TAB_PANELS: readonly PanelId[] = ['activity', 'recent-alerts', 'recent-devices', 'map'];
export const PICKER_ENTRIES: readonly { id: PanelId; title: string; panels: readonly PanelId[] }[] = [
  { id: 'queue', title: 'Work on next', panels: WORK_PANELS },
  { id: 'patch', title: 'Patch status', panels: ['patch'] },
  { id: 'in-progress', title: 'Being worked on', panels: ['in-progress'] },
  { id: 'activity', title: 'Activity tab', panels: ['activity'] },
  { id: 'recent-alerts', title: 'Alerts tab', panels: ['recent-alerts'] },
  { id: 'recent-devices', title: 'Recent devices tab', panels: ['recent-devices'] },
  { id: 'map', title: 'Locations tab', panels: ['map'] },
];

/** Work on next is drawn when any of the panels it absorbed is chosen. */
export function workQueueShown(shown: readonly PanelId[]): boolean {
  return WORK_PANELS.some((p) => shown.includes(p));
}

/** A picker entry is ticked when any of its panels is; ticking adds them all, unticking removes them all. */
export function togglePicker(shown: readonly PanelId[], entry: PanelId, on: boolean): PanelId[] {
  const e = PICKER_ENTRIES.find((x) => x.id === entry);
  const ids = e ? e.panels : [entry];
  return canonicalPanels(on ? [...shown, ...ids] : shown.filter((p) => !ids.includes(p)));
}

/** The work queue's title: "Work on next" for someone who works it; an owner's set calls it what it shows them. */
export function workQueueTitle(shown: readonly PanelId[]): string {
  return shown.includes('queue') ? 'Work on next' : 'Devices needing attention';
}

// ── Unknown is not healthy (U-3) ────────────────────────────────────────────

/**
 * The critical-alerts figure. With no monitor anywhere in view nothing can
 * alert, so zero would claim a health nobody measured. `monitors` is null when
 * the server did not say (alerts not visible): then the count stands as sent.
 */
export function alertsFigure(criticalOpen: number, monitors: number | null): { value: number | string; unknown: boolean } {
  if (monitors === 0) return { value: 'No monitors', unknown: true };
  return { value: criticalOpen, unknown: false };
}

/** The restart tile's line: a never-scanned device cannot report a pending restart. */
export function restartLine(anyStale: boolean, noScan: number | null): string {
  const parts = [anyStale ? 'some from old scans' : 'from scans and alerts'];
  if (noScan) parts.push(`${noScan} never scanned`);
  return parts.join(' · ');
}

/**
 * The work queue's empty state. "Nothing needs you" only when every source
 * that could have put something there was read and found nothing.
 */
export function queueEmptyText(o: { alertsVisible: boolean; monitors: number | null; devices: number | null }): string {
  if (!o.alertsVisible) return 'Nothing in this list needs you, but alerts are not visible to you, so they are not part of it.';
  if (o.monitors === 0) return 'Nothing in this list needs you, but no monitor is configured, so nothing can raise an alert yet.';
  if (o.devices === 0) return 'There are no devices yet, so there is nothing to work on.';
  return 'Nothing needs you right now.';
}

/** The attention panel's empty state: no devices is not "every device is fine". */
export function attentionEmptyText(devices: number): string {
  return devices === 0
    ? 'There are no devices you can see yet.'
    : 'Every device you can see is online, reporting, and has no open alert or failed action.';
}

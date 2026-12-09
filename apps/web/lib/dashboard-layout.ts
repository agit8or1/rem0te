/**
 * The dashboard's work queue and its fit-to-window arithmetic (0.129,
 * *Lookout*, roadmap ux.dashboard-work-queue).
 *
 * Pure: no import, no clock, no fetch, no DOM. The page measures; this
 * decides. unit-dashboard-layout.mjs tests it.
 *
 *   groupWork      folds the server's ranked queue and its "devices needing
 *                  attention" into one row per device, every issue kept with
 *                  its own title, reason, link and age;
 *   rowsThatFit    how many whole rows a measured box holds (never a half
 *                  row);
 *   pageOf         one page of a list, clamped, with "Showing x–y of N";
 *   planLayout     whether the window is tall and wide enough to fit, and
 *                  what gives way first when it is short.
 *
 * Nothing here decides what a person may see: every record comes from
 * GET /dashboard/overview, which scopes it server side.
 */

export type Severity = 'critical' | 'warning' | 'info';

/** 0.165 (§156): a row's extra facts, as the server sent them. Optional, so an older answer still groups. */
export interface RowFacts {
  site?: { id: string; name: string } | null;
  /** Devices the item covers (a grouped row, an outage); 1 for one device; 0 when it is not about devices. */
  affected?: number;
  /** The rank in words: Urgent, High, Normal, Low. */
  priority?: string;
  evidence?: { at: string | null; state: 'fresh' | 'stale' | 'unknown'; text: string };
  owner?: { kind: 'person' | 'role' | 'unassigned'; name: string };
  /** Only when this person may take it; never drawn otherwise. */
  next?: { label: string; href: string } | null;
}
/** The fields of a GET /dashboard/overview queue item this module reads. */
export interface QueueInput extends RowFacts {
  key: string; kind: string; severity: Severity; title: string; reason: string;
  business: { id: string; name: string } | null; device: { id: string; name: string } | null;
  since: string; href: string; rank: number;
}
/** The fields of a "devices needing attention" entry this module reads. */
export interface AttentionInput {
  device: { id: string; name: string }; business: { id: string; name: string } | null;
  reasons: string[]; connectivity?: string; isOnline?: boolean; lastSeenAt: string | null;
}

export interface Issue extends RowFacts {
  key: string; kind: string; severity: Severity; title: string; reason: string; href: string; since: string; rank: number;
}
export interface WorkRow {
  /** `device:<id>`, or the queue item's own key when it names no device (a site outage, a client rollout). */
  key: string;
  device: { id: string; name: string } | null;
  business: { id: string; name: string } | null;
  /** 0.165: the first site any issue names (a device has one). */
  site?: { id: string; name: string } | null;
  /** 0.165: devices the row covers: the most any one issue covers (a device row is 1). */
  affected?: number;
  /** Most urgent first; every one keeps its own details and link. */
  issues: Issue[];
  severity: Severity;
  rank: number;
  /** The oldest issue's start: the row's age. */
  since: string;
}

/**
 * Where a device's connectivity sits on the server's ladder (apps/api/src/
 * dashboard/queue.ts RANK): offline under a warning alert (60) and above a
 * failed client rollout (50); a silent agent under an approval request (40)
 * and above a pending restart (30). Neither is a queue item on the server,
 * which lists them only under "devices needing attention".
 */
export const OFFLINE_RANK = 55;
export const AGENT_SILENT_RANK = 35;

const SEV_ORDER: Record<Severity, number> = { critical: 3, warning: 2, info: 1 };
const t = (iso: string) => { const n = Date.parse(iso); return Number.isFinite(n) ? n : Number.MAX_SAFE_INTEGER; };

/** A queue title often repeats the device's name ("PC-1: restart pending"); in a device's own row it need not. */
export function issueTitle(title: string, deviceName: string | null | undefined): string {
  if (deviceName && title.startsWith(`${deviceName}: `)) {
    const rest = title.slice(deviceName.length + 2);
    return rest.charAt(0).toUpperCase() + rest.slice(1);
  }
  return title;
}

/**
 * One row per device, most urgent first. A device with a failed update and a
 * pending restart is one row with both issues. Ordered by the most urgent
 * issue's rank, then severity, then the number of issues, then the oldest
 * first, then the name — never by anything the server did not send.
 *
 * Offline and agent-silent devices from the attention list join as issues of
 * their own (`now` is not needed: the server's own reason carries the age).
 * Other attention reasons (alerts, failed actions, restarts) are already
 * queue items, and a restart from a stale scan is not a reason to act, so
 * they are not repeated.
 */
export function groupWork(queue: readonly QueueInput[], attention: readonly AttentionInput[]): WorkRow[] {
  const rows = new Map<string, WorkRow>();
  const add = (rowKey: string, device: WorkRow['device'], business: WorkRow['business'], issue: Issue) => {
    let r = rows.get(rowKey);
    if (!r) { r = { key: rowKey, device, business, site: issue.site ?? null, affected: issue.affected ?? (device ? 1 : 0), issues: [], severity: issue.severity, rank: issue.rank, since: issue.since }; rows.set(rowKey, r); }
    if (r.issues.some((i) => i.key === issue.key)) return;
    r.issues.push(issue);
    if (!r.business && business) r.business = business;
    if (!r.site && issue.site) r.site = issue.site;
    if ((issue.affected ?? 0) > (r.affected ?? 0)) r.affected = issue.affected;
  };
  for (const q of queue) {
    const issue: Issue = {
      key: q.key, kind: q.kind, severity: q.severity, title: issueTitle(q.title, q.device?.name), reason: q.reason, href: q.href, since: q.since, rank: q.rank,
      site: q.site, affected: q.affected, priority: q.priority, evidence: q.evidence, owner: q.owner, next: q.next ?? null,
    };
    add(q.device ? `device:${q.device.id}` : q.key, q.device, q.business, issue);
  }
  for (const a of attention) {
    const c = a.connectivity ?? (a.isOnline ? 'online' : 'offline');
    if (c !== 'offline' && c !== 'agent_silent') continue;
    const reason = a.reasons.find((x) => (c === 'offline' ? /^Offline/ : /^Agent silent/).test(x)) ?? (c === 'offline' ? 'Offline' : 'Agent silent');
    add(`device:${a.device.id}`, a.device, a.business, {
      key: `${c}:${a.device.id}`, kind: c, severity: c === 'offline' ? 'warning' : 'info',
      title: c === 'offline' ? 'Offline' : 'Agent silent', reason,
      href: `/endpoints/${a.device.id}`, since: a.lastSeenAt ?? '', rank: c === 'offline' ? OFFLINE_RANK : AGENT_SILENT_RANK,
      // 0.167: an offline or silent device's own facts are, by definition, not current: its last report is the evidence.
      owner: { kind: 'unassigned', name: 'Unassigned' },
      // The server's priorityOf on the same ranks: offline 55 is High, agent silent 35 Normal.
      priority: c === 'offline' ? 'High' : 'Normal',
      evidence: a.lastSeenAt
        ? { at: a.lastSeenAt, state: 'stale', text: 'Stale: nothing reported since its last check-in' }
        : { at: null, state: 'unknown', text: 'Unknown: it has never reported' },
    });
  }
  const out = [...rows.values()];
  for (const r of out) {
    r.issues.sort((x, y) => y.rank - x.rank || SEV_ORDER[y.severity] - SEV_ORDER[x.severity] || t(x.since) - t(y.since) || x.key.localeCompare(y.key));
    r.rank = r.issues[0].rank;
    r.severity = r.issues.reduce<Severity>((s, i) => (SEV_ORDER[i.severity] > SEV_ORDER[s] ? i.severity : s), 'info');
    const dated = r.issues.filter((i) => Number.isFinite(Date.parse(i.since)));
    r.since = dated.length ? dated.reduce((m, i) => (Date.parse(i.since) < Date.parse(m) ? i.since : m), dated[0].since) : '';
  }
  return out.sort((a, b) => b.rank - a.rank || SEV_ORDER[b.severity] - SEV_ORDER[a.severity] || b.issues.length - a.issues.length
    || t(a.since) - t(b.since) || (a.device?.name ?? a.key).localeCompare(b.device?.name ?? b.key));
}

/** Customers in the queue, worst first: the old "Customers affected", now a line above the rows. */
export function customersIn(rows: readonly WorkRow[]): { id: string; name: string; critical: number; rows: number }[] {
  const m = new Map<string, { id: string; name: string; critical: number; rows: number }>();
  for (const r of rows) {
    if (!r.business) continue;
    const c = m.get(r.business.id) ?? { ...r.business, critical: 0, rows: 0 };
    c.rows++; if (r.severity === 'critical') c.critical++;
    m.set(r.business.id, c);
  }
  return [...m.values()].sort((a, b) => b.critical - a.critical || b.rows - a.rows || a.name.localeCompare(b.name));
}

/**
 * How many whole rows of `rowHeight` fit in `available` pixels, `gap` apart.
 * Never a partial row: 2.9 rows' room is two rows. Never negative.
 */
export function rowsThatFit(available: number, rowHeight: number, gap = 0): number {
  if (!(available > 0) || !(rowHeight > 0)) return 0;
  // Half a pixel of slack: layout boxes are fractional, and 3 × 44 in a 131.6 box is still three rows.
  return Math.max(0, Math.floor((available + gap + 0.5) / (rowHeight + gap)));
}

export interface Page { page: number; pages: number; start: number; end: number; total: number; label: string }

/** Page `page` (0-based) of `total` records, `perPage` at a time, clamped so a shrinking list never shows an empty page. */
export function pageOf(total: number, perPage: number, page: number): Page {
  const per = Math.max(1, Math.floor(perPage));
  const pages = Math.max(1, Math.ceil(Math.max(0, total) / per));
  const p = Math.min(Math.max(0, Math.floor(page) || 0), pages - 1);
  const start = total === 0 ? 0 : p * per;
  const end = Math.min(total, start + per);
  return { page: p, pages, start, end, total, label: total === 0 ? 'None' : `Showing ${start + 1}–${end} of ${total}` };
}

export type PagingControl = 'prev' | 'next';

/**
 * Where keyboard focus goes after a page change (0.132). `focused` is the
 * paging control that had focus, or null. If that control is still enabled
 * on page `page` of `pages`, focus stays (null). If it became disabled
 * (Previous on the first page, Next on the last), it moves to the other
 * control when that one is enabled, else to the list's region, so focus never
 * drops to the page body. 0.129 left it on the disabled button, and the
 * browser dropped it to <body>.
 */
export function focusAfterPage(focused: PagingControl | null, page: number, pages: number): PagingControl | 'region' | null {
  if (focused === null) return null;
  const many = pages > 1;
  const prevOn = many && page > 0;
  const nextOn = many && page < pages - 1;
  if (focused === 'prev') return prevOn ? null : nextOn ? 'next' : 'region';
  return nextOn ? null : prevOn ? 'prev' : 'region';
}

export interface LayoutPlan {
  /** fit: the dashboard is exactly the space under the shell and nothing scrolls; flow: the page scrolls as normal. */
  mode: 'fit' | 'flow';
  /** Padding and gaps tighten before any row count does. */
  compact: boolean;
  /** The bottom panel: tabs with lists, or (too short) one button per tab that opens its page. */
  bottom: 'tabs' | 'links';
  /** Height for the bottom panel in pixels when it is `tabs`. */
  bottomHeight: number;
}

/** Below these the overview does not try to fit: the page scrolls, as it does on a phone or at high zoom. */
export const FIT_MIN_WIDTH = 1024;
export const FIT_MIN_HEIGHT = 520;
/** Under this the bottom panel turns into links, so the queue keeps its rows. */
export const BOTTOM_MIN_HEIGHT = 620;
/** Under this the page tightens its padding first. */
export const COMPACT_BELOW = 800;

/**
 * What the measured space allows. `width` is the viewport's, `height` the
 * space the shell leaves the dashboard (the window less the top bar, any
 * containment banner and the section tabs, measured, not assumed).
 */
export function planLayout(width: number, height: number, above = 0): LayoutPlan {
  if (!(width >= FIT_MIN_WIDTH) || !(height >= FIT_MIN_HEIGHT)) return { mode: 'flow', compact: false, bottom: 'tabs', bottomHeight: 300 };
  const compact = height < COMPACT_BELOW;
  if (height < BOTTOM_MIN_HEIGHT) return { mode: 'fit', compact, bottom: 'links', bottomHeight: 0 };
  // About a third of the window, between 196 (a tab row and four short rows) and 300.
  let bottomHeight = Math.round(Math.min(300, Math.max(196, height * 0.3)));
  // 0.167 (§158, ux.home-layout): the queue comes before the tabs and the map.
  // With what sits above the grid measured (`above`: the header, any outage
  // line and the figures), the tabs give up height until Work on next has room
  // for QUEUE_MIN_ROWS whole rows; under BOTTOM_TABS_MIN they become links.
  if (above > 0) {
    const room = queueRoomBelow(height, above, compact);
    if (room < bottomHeight) bottomHeight = Math.floor(room);
    if (bottomHeight < BOTTOM_TABS_MIN) return { mode: 'fit', compact, bottom: 'links', bottomHeight: 0 };
  }
  return { mode: 'fit', compact, bottom: 'tabs', bottomHeight };
}

/** 0.167: a Work on next row, in pixels (two lines), and the rows it must show at 1366 × 768 and up when there are that many. */
export const QUEUE_ROW = 50;
export const QUEUE_MIN_ROWS = 5;
/** The queue card's own chrome: its title bar (33), the column headings (20), the paging footer (30), padding and border (11). */
export const QUEUE_CHROME = 94;
/** The least a tabbed bottom panel is drawn at: its tab row and three short rows. Under it, the tabs become links. */
export const BOTTOM_TABS_MIN = 144;
/** A phone's Work on next row: four short lines stacked (0.167), so nothing is cut to fit five columns. */
export const QUEUE_ROW_MOBILE = 104;

/**
 * 0.167: the most the bottom panel may take and still leave Work on next
 * QUEUE_MIN_ROWS whole rows: the height, less what sits above the grid, the
 * page's bottom padding, the gap above the bottom panel, and the queue's
 * rows and chrome. Pure arithmetic over measured numbers.
 */
export function queueRoomBelow(height: number, above: number, compact: boolean): number {
  const pad = compact ? 8 : 16, gap = compact ? 8 : 12;
  return height - above - pad - gap - QUEUE_MIN_ROWS * QUEUE_ROW - QUEUE_CHROME;
}

/** The queue list's column headings and its paging footer, in pixels (paged-list.tsx's FOOTER_H). */
export const QUEUE_HEADER = 20;
export const QUEUE_FOOTER = 30;

/**
 * 0.167 (§158, ux.home-layout): the plan, corrected by what the page measured.
 * `extra` is the queue card's height plus the bottom panel's (the one gives
 * up exactly what the other takes, so the sum does not move when the bottom
 * is resized); `chrome` is the card's own title bar, padding and border (its
 * height less its list's). The bottom keeps only what leaves the queue
 * `want` whole rows (five, or every row when there are fewer, with the
 * paging footer only when there are more), and becomes links under
 * BOTTOM_TABS_MIN. It only ever lowers the bottom. Pure.
 */
export function fitQueue(plan: LayoutPlan, m: { extra: number; chrome: number } | null, rows: number): LayoutPlan {
  if (plan.mode !== 'fit' || plan.bottom !== 'tabs' || !m || !(m.extra > 0)) return plan;
  const want = Math.min(QUEUE_MIN_ROWS, Math.max(0, rows));
  if (want === 0) return plan;
  const need = m.chrome + QUEUE_HEADER + want * QUEUE_ROW + (rows > want ? QUEUE_FOOTER : 0);
  const max = Math.floor(m.extra - need);
  if (max >= plan.bottomHeight) return plan;
  if (max < BOTTOM_TABS_MIN) return { ...plan, bottom: 'links', bottomHeight: 0 };
  return { ...plan, bottomHeight: max };
}

/**
 * 0.167 (ux.home-selection): the selected row after a refresh. The same key
 * while the row is still in the queue; null once it has gone (dealt with, or
 * no longer this person's), never a different row in its place.
 */
export function keepSelection(rows: readonly { key: string }[], selected: string | null): string | null {
  return selected && rows.some((r) => r.key === selected) ? selected : null;
}

export interface Preview {
  title: string;
  /** "Customer · Site", or what the row covers when it names no device. */
  where: string;
  device: { id: string; name: string } | null;
  /** Connectivity in words, from the attention list the overview already sent; null when it said nothing. */
  connectivity: string | null;
  affected: number;
  issues: { key: string; title: string; reason: string; priority: string; owner: string; evidence: string | null; next: { label: string; href: string } | null; href: string }[];
}

/**
 * 0.167 (ux.home-preview): a compact preview of one row, built only from what
 * GET /dashboard/overview already sent (the row's issues, and the device's
 * entry in "devices needing attention"); it asks the server nothing. A fact
 * the overview did not send is left out, never filled in.
 */
export function previewOf(row: WorkRow, attention: readonly AttentionInput[]): Preview {
  const a = row.device ? attention.find((x) => x.device.id === row.device!.id) : undefined;
  const c = a ? (a.connectivity ?? (a.isOnline ? 'online' : 'offline')) : null;
  const connectivity = !a ? null
    : c === 'online' ? 'Online: the agent is checking in'
      : c === 'agent_silent' ? 'Agent silent: reachable, but nothing it reports is current'
        : 'Offline';
  const count = row.affected ?? (row.device ? 1 : 0);
  return {
    title: row.device?.name ?? row.issues[0].title,
    where: [row.business?.name, row.site?.name].filter(Boolean).join(' · ') || (count > 0 ? `${count} device${count === 1 ? '' : 's'}` : 'Every customer you can see'),
    device: row.device, connectivity, affected: count,
    issues: row.issues.map((i) => ({
      key: i.key, title: i.title, reason: i.reason, priority: i.priority ?? (i.severity === 'critical' ? 'Urgent' : i.severity === 'warning' ? 'High' : 'Normal'),
      owner: i.owner?.name ?? 'Unassigned', evidence: i.evidence?.text ?? null, next: i.next ?? null, href: i.href,
    })),
  };
}

/** The bottom panel's tabs, in order; Activity is the default on first use. */
export const BOTTOM_TABS = ['activity', 'alerts', 'devices', 'locations'] as const;
export type BottomTab = (typeof BOTTOM_TABS)[number];
export const DEFAULT_TAB: BottomTab = 'activity';

/** A stored tab, if it is one this person can still see; otherwise the first available, Activity first. */
export function chooseTab(stored: string | null | undefined, available: readonly BottomTab[]): BottomTab | null {
  if (stored && (available as readonly string[]).includes(stored)) return stored as BottomTab;
  if (available.includes(DEFAULT_TAB)) return DEFAULT_TAB;
  return available[0] ?? null;
}

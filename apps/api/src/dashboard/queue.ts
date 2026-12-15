/**
 * The dashboard's "work on next" queue (0.31) — pure, so the ranking can be
 * read and tested without Nest or Prisma.
 *
 * 0.165 (§156, ux.queue-*): still pure. It imports nothing and reads no
 * clock, environment or database: every time is passed in (`now`), and the
 * service hands it items it has already read through each cause's own
 * scoping. This module only ranks, groups and words them.
 *
 * Every item carries the reason it is on the list. The order is a fixed
 * ladder of kinds (below), then oldest first within a kind: the queue never
 * invents an urgency score from things it cannot see (a customer's contract,
 * a VIP), and a technician who disagrees with the order can see exactly why
 * an item sits where it does.
 *
 * What is deliberately NOT in the queue:
 *   - acknowledged alerts: someone already has them (they are under "Being
 *     worked on");
 *   - alerts in a maintenance window: silenced on purpose;
 *   - offline alerts grouped under a site outage: the outage is the item;
 *   - (0.165) anything the viewer may see but has no next step for, on the
 *     new causes: an item is there only for someone who can act on it;
 *   - (0.165) a held fact: a KEV exposure while the feed is off or not fresh
 *     or the device's scan is stale is not a row (absence is not safety, and
 *     a hold is not exposure either).
 */

export const QUEUE_KINDS = [
  'site_outage',
  'alert',
  'action_uncertain',
  'action_failed',
  'rollout_failed',
  'approval_waiting',
  'restart_pending',
  // 0.165
  'kev_exposure',
  'ring_blocked',
  'policy_drift',
  'rotation_overdue',
  'exception_expiring',
  'reboot_overdue',
  'coverage_stale',
] as const;
export type QueueKind = (typeof QUEUE_KINDS)[number];

export type QueueSeverity = 'critical' | 'warning' | 'info';

/** 0.165: how current the fact behind an item is, in words as well as a state. */
export const EVIDENCE_STATES = ['fresh', 'stale', 'unknown'] as const;
export type EvidenceState = (typeof EVIDENCE_STATES)[number];
export interface Evidence {
  /** When the underlying fact was last observed (a scan, a report, a check), or null when never. */
  at: string | null;
  state: EvidenceState;
  /** "Observed 3 h ago", "Stale: last observed 5 d ago", "Unknown: never observed". */
  text: string;
}

/** 0.165: who is expected to act. A person when the data names one, a role when the step belongs to one, else Unassigned. */
export const OWNER_KINDS = ['person', 'role', 'unassigned'] as const;
export type OwnerKind = (typeof OWNER_KINDS)[number];
export interface Owner { kind: OwnerKind; name: string }
export const UNASSIGNED: Owner = { kind: 'unassigned', name: 'Unassigned' };

/** 0.165: the next step, as a link to the existing flow. Only set when the viewer may take it. */
export interface NextAction { label: string; href: string }

export interface QueueItem {
  key: string;
  kind: QueueKind;
  severity: QueueSeverity;
  title: string;
  /** Plain words: why this is on the list, and why at this position. */
  reason: string;
  business: { id: string; name: string } | null;
  /** 0.165: the device's (or the outage's) site, when known. */
  site: { id: string; name: string } | null;
  device: { id: string; name: string } | null;
  /** 0.165: how many devices this row concerns (1 for one device; 0 when it is not about devices). */
  affected: number;
  /** When the problem started (or the request was made). */
  since: string;
  /** 0.165 */
  evidence: Evidence;
  /** 0.165 */
  owner: Owner;
  /** 0.165: null when the viewer has no permitted next step from here. */
  next: NextAction | null;
  href: string;
  /**
   * 0.165: items with the same group key and at least GROUP_MIN members are
   * shown as one row (groupQueue). Unset: never grouped.
   */
  group?: string;
  /** 0.165: the grouped row's link and next step (a filtered list, not one device). */
  groupHref?: string;
  groupNext?: NextAction | null;
}

/**
 * The ladder. Higher first. A critical alert outranks an uncertain action
 * because the alert is a live problem; an uncertain action outranks a warning
 * because it blocks any new request for that action on that computer until a
 * person records what they found.
 *
 * 0.165: a known-exploited vulnerability is being used against real
 * computers, so it sits just under an uncertain action; a blocked pilot ring
 * holds every later ring; drift and overdue rotations are standing security
 * gaps; an expiring exception will turn a failure back on; an overdue reboot
 * outranks a merely pending one; stale critical coverage is a gap in what is
 * known, not a known problem. The web's own ranks (apps/web/lib/
 * dashboard-layout.ts: offline 55, agent silent 35) sit between these.
 */
export const RANK: Record<string, number> = {
  site_outage: 100,
  'alert:critical': 90,
  action_uncertain: 80,
  kev_exposure: 75,
  action_failed: 70,
  ring_blocked: 65,
  'alert:warning': 60,
  policy_drift: 57,
  rotation_overdue: 52,
  rollout_failed: 50,
  exception_expiring: 45,
  approval_waiting: 40,
  reboot_overdue: 38,
  coverage_stale: 33,
  restart_pending: 30,
  'alert:info': 20,
};

export function rankOf(i: Pick<QueueItem, 'kind' | 'severity'>): number {
  return RANK[i.kind === 'alert' ? `alert:${i.severity}` : i.kind] ?? 0;
}

/** 0.165: the rank in words. Never a number a person has to decode. */
export const PRIORITIES = ['Urgent', 'High', 'Normal', 'Low'] as const;
export type Priority = (typeof PRIORITIES)[number];
export function priorityOf(rank: number): Priority {
  if (rank >= 80) return 'Urgent';
  if (rank >= 55) return 'High';
  if (rank >= 35) return 'Normal';
  return 'Low';
}

/** "3 h", "2 d", "12 min" — the age a reason quotes. */
export function age(since: Date | string, now: Date): string {
  const ms = Math.max(0, now.getTime() - new Date(since).getTime());
  const min = Math.floor(ms / 60_000);
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  if (h < 48) return `${h} h`;
  return `${Math.floor(h / 24)} d`;
}

/**
 * 0.165: evidence freshness. `at` is when the fact was last observed, and
 * `staleAfterMs` the cause's own window (the patch scan's 36 hours, a
 * finding's four days, the agent's heartbeat). Never fresh without a time:
 * a missing or unparsable time is Unknown, and older than the window is Stale.
 */
export function evidenceOf(at: Date | string | null | undefined, staleAfterMs: number, now: Date): Evidence {
  const t = at ? new Date(at).getTime() : NaN;
  if (!Number.isFinite(t)) return { at: null, state: 'unknown', text: 'Unknown: never observed' };
  const iso = new Date(t).toISOString();
  if (now.getTime() - t > staleAfterMs) return { at: iso, state: 'stale', text: `Stale: last observed ${age(iso, now)} ago` };
  return { at: iso, state: 'fresh', text: `Observed ${age(iso, now)} ago` };
}

/** A request recorded by the server itself (an approval, a ring): the fact is the record, observed when it was written. */
export function recordedAt(at: Date | string, now: Date): Evidence {
  const iso = new Date(at).toISOString();
  return { at: iso, state: 'fresh', text: `Recorded ${age(iso, now)} ago` };
}

/** Grouping starts at this many items with one group key; one alone keeps its own row and device. */
export const GROUP_MIN = 2;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * The words of a grouped row, per kind. `n` is the devices it covers and
 * `where` the site or customer they share (null when they share none).
 */
export function groupText(kind: QueueKind, n: number, where: string | null, sample: Pick<QueueItem, 'title'>): { title: string; reason: string } {
  const at = where ? ` at ${where}` : '';
  switch (kind) {
    case 'kev_exposure':
      return { title: `Known-exploited vulnerabilities: ${plural(n, 'device')}${at}`, reason: `${plural(n, 'device')}${at} are offered updates that fix vulnerabilities on CISA's Known Exploited Vulnerabilities list, from current scans. Install those updates.` };
    case 'policy_drift':
      return { title: `Security policy drift: ${plural(n, 'device')}${at}`, reason: `${plural(n, 'device')}${at} have been out of compliance with a security policy past its grace period, from current evidence.` };
    case 'rotation_overdue':
      return { title: `Password rotation overdue: ${plural(n, 'device')}${at}`, reason: `${plural(n, 'device')}${at} have a staged RustDesk password rotation their endpoint has not acknowledged in time. The old password may still work.` };
    case 'reboot_overdue':
      return { title: `Restart overdue: ${plural(n, 'device')}${at}`, reason: `${plural(n, 'device')}${at} report a pending restart and have not restarted for a week or more; installed updates do not finish until they do.` };
    case 'restart_pending':
      return { title: `Restart pending: ${plural(n, 'device')}${at}`, reason: `The last update scans of ${plural(n, 'device')}${at} say a restart is needed; updates do not finish until it happens.` };
    case 'coverage_stale':
      return { title: `Critical security checks unknown: ${plural(n, 'device')}${at}`, reason: `On ${plural(n, 'device')}${at}, a critical security control has no current result (stale or unknown). Unknown is never a pass.` };
    case 'action_failed':
      return { title: `${sample.title.replace(/:.*$/, '')}: failed on ${plural(n, 'device')}`, reason: `One approved plan failed, was refused or did not run on ${plural(n, 'device')}${at}.` };
    case 'action_uncertain':
      return { title: `${sample.title.replace(/:.*$/, '')}: outcome unknown on ${plural(n, 'device')}`, reason: `${plural(n, 'device')}${at} have not said whether one approved plan ran. New requests for it are blocked until someone records what they found.` };
    default:
      return { title: `${sample.title} (${plural(n, 'device')})`, reason: `${plural(n, 'device')}${at}.` };
  }
}

const SEV: Record<QueueSeverity, number> = { critical: 3, warning: 2, info: 1 };
const EVIDENCE_WORST: Record<EvidenceState, number> = { unknown: 3, stale: 2, fresh: 1 };
const sameRef = <T extends { id: string } | null>(xs: T[]): T | null => {
  const first = xs[0];
  return first && xs.every((x) => x && x.id === first.id) ? first : null;
};

/**
 * 0.165: one row per group. Items that share a group key, when there are at
 * least GROUP_MIN of them, become one row with the number of devices they
 * cover: one site's 30 pending restarts are one row, not 30. The row keeps
 * the worst severity, the oldest start, the least current evidence (the
 * row is only as current as its oldest fact), the customer and site when all
 * share one, and the owner when all share one (else Unassigned). Its link
 * and next step are the group's own (a filtered list). An item without a
 * group key, or alone in its group, is unchanged.
 */
export function groupQueue(items: readonly QueueItem[]): QueueItem[] {
  const groups = new Map<string, QueueItem[]>();
  // 0.199 (perf.dashboard-large): appended in place. Copying the group's list
  // for every item was quadratic in a group's size: one site's 16,000 rows.
  for (const i of items) if (i.group) { const g = groups.get(i.group); if (g) g.push(i); else groups.set(i.group, [i]); }
  const out: QueueItem[] = [];
  const done = new Set<string>();
  for (const i of items) {
    const g = i.group ? groups.get(i.group)! : null;
    if (!g || g.length < GROUP_MIN) { out.push(i); continue; }
    if (done.has(i.group!)) continue;
    done.add(i.group!);
    const devices = new Set(g.filter((x) => x.device).map((x) => x.device!.id));
    const affected = devices.size + g.filter((x) => !x.device).reduce((n, x) => n + x.affected, 0);
    const site = sameRef(g.map((x) => x.site));
    const business = sameRef(g.map((x) => x.business));
    const severity = g.reduce<QueueSeverity>((s, x) => (SEV[x.severity] > SEV[s] ? x.severity : s), 'info');
    const since = g.reduce((m, x) => (Date.parse(x.since) < Date.parse(m) ? x.since : m), g[0].since);
    const evidence = g.reduce((w, x) => {
      const a = EVIDENCE_WORST[x.evidence.state], b = EVIDENCE_WORST[w.state];
      if (a !== b) return a > b ? x.evidence : w;
      return (Date.parse(x.evidence.at ?? '') || Infinity) < (Date.parse(w.at ?? '') || Infinity) ? x.evidence : w;
    }, g[0].evidence);
    const owners = new Set(g.map((x) => `${x.owner.kind}:${x.owner.name}`));
    const owner = owners.size === 1 ? g[0].owner : UNASSIGNED;
    const words = groupText(i.kind, affected, site?.name ?? business?.name ?? null, g[0]);
    out.push({
      key: `group:${i.group}`, kind: i.kind, severity, title: words.title, reason: words.reason,
      business, site, device: null, affected, since, evidence, owner,
      next: i.groupNext === undefined ? null : i.groupNext, href: i.groupHref ?? i.href,
    });
  }
  return out;
}

export type RankedItem = Omit<QueueItem, 'group' | 'groupHref' | 'groupNext'> & { rank: number; priority: Priority };

/** Group, then rank: the ladder, then oldest first, then key. */
export function rankQueue(items: QueueItem[], limit = 12): { items: RankedItem[]; total: number } {
  const ranked = groupQueue(items)
    .map(({ group: _g, groupHref: _h, groupNext: _n, ...i }) => { const rank = rankOf(i); return { ...i, rank, priority: priorityOf(rank) }; })
    .sort((a, b) => b.rank - a.rank || Date.parse(a.since) - Date.parse(b.since) || a.key.localeCompare(b.key));
  return { items: ranked.slice(0, limit), total: ranked.length };
}

/**
 * 0.165: a link that keeps the dashboard's customer scope. The target pages
 * read `businessId` and pass it to their own API, which applies its own
 * permissions (resolveScope), so the link never widens anything.
 */
export function scopedHref(path: string, scope: string | null, extra: Record<string, string | null | undefined> = {}): string {
  const [base, qs = ''] = path.split('?');
  const q = new URLSearchParams(qs);
  for (const [k, v] of Object.entries(extra)) if (v !== null && v !== undefined && v !== '') q.set(k, v);
  if (scope) q.set('businessId', scope);
  const s = q.toString();
  return s ? `${base}?${s}` : base;
}

/**
 * 0.167 (§158, ux.home-views): the dashboard's views. `all` is every customer
 * and site this person may see (the customer scope still narrows it to one);
 * `mine` is the devices on their own favourites list, the device list's
 * `mine=favorite` (navigation/my-device-items.ts). A view and the site filter
 * only narrow: both are AND-ed with the visibility the server already applies.
 */
export const DASHBOARD_VIEWS = ['all', 'mine'] as const;
export type DashboardView = (typeof DASHBOARD_VIEWS)[number];

/**
 * 0.167: the queue narrowed to a site and/or a set of devices (the visible
 * devices left once the site filter and My devices are applied). With no
 * narrowing, every item. Narrowed:
 *   - an item about a device is kept only when that device is in the set;
 *   - an approval is kept in every view: it is a decision waiting for this
 *     person, not a fact about a device, and its own page says which;
 *   - any other item about no single device (a site outage, a blocked ring,
 *     a customer-wide exception, a client rollout) is kept only when the
 *     site filter is on and the item names that site.
 * Pure: the caller decides the set; this only filters.
 */
export function narrowQueue<T extends Pick<QueueItem, 'kind' | 'device' | 'site'>>(
  items: readonly T[], n: { siteId: string | null; deviceIds: ReadonlySet<string> | null },
): T[] {
  if (!n.siteId && !n.deviceIds) return [...items];
  return items.filter((i) => {
    if (i.device) return !n.deviceIds || n.deviceIds.has(i.device.id);
    if (i.kind === 'approval_waiting') return true;
    return !!n.siteId && i.site?.id === n.siteId;
  });
}

/**
 * 0.167: the query parameters a narrowed view adds to every link whose target
 * page reads them (the device list, alerts and tasks read `siteId`; the
 * device list and tasks read `mine`). Empty when nothing is narrowed.
 */
export function narrowParams(n: { siteId: string | null; view: DashboardView }): Record<string, string> {
  const out: Record<string, string> = {};
  if (n.siteId) out.siteId = n.siteId;
  if (n.view === 'mine') out.mine = 'favorite';
  return out;
}

/**
 * 0.296 (§303): the peer forms of PROPOSED P32 and P33 (INTEGRATION_COORDINATION.md
 * §12N, §12O; NOT AGREED). Pure: no Nest, no Prisma, no clock. Each function
 * turns something rem0te already computes into the proposed (strict) shape,
 * and computes nothing a second time:
 *
 *   peerFigure            one of the period summary's figures (reports/period-summary.ts,
 *                         0.284) without its two local fields;
 *   snapshotCountsFigure  P32's device_counts, from the business's newest
 *                         inventory snapshot in the period (§292's stored counts);
 *   peerChangeOf          one EndpointChange row, its text through redactForPeer,
 *                         with the values that name the computer withheld;
 *   hardwareGroup, warrantyGroup, backupGroup, protectionGroup
 *                         P33's four groups, from the inventory row, the
 *                         warranty columns and §293's protection read model.
 *
 * What none of them can carry: a hostname or computer name, a serial number,
 * a domain, an address, a user, a RustDesk id, a credential, a price, an
 * eligibility verdict, or a restore verification read from a backup job.
 */
import { canonicalCounts } from '../inventory/inventory-snapshot';
import type { Figure } from '../reports/period-summary';
import { redactForPeer } from './timeline';

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

/** Device-reported or person-typed text on its way to a peer: redacted, no control characters, cut. */
export function peerText(v: string | null | undefined, max: number): string | null {
  if (typeof v !== 'string' || v.length === 0) return null;
  return redactForPeer(v).text.replace(CONTROL, ' ').slice(0, max);
}

const clip = (v: string | null | undefined, max: number) => (typeof v === 'string' && v.trim() ? v.replace(CONTROL, ' ').trim().slice(0, max) : null);
const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);

// ── P32: figures ─────────────────────────────────────────────────────────────

export interface PeerFigure { source: string; observed_at: string | null; completeness_percent: number; unknown: number; values: Record<string, number> }

/**
 * A figure of the local period summary in P32's shape. A figure the delegated
 * technician may not see (`included: false`) carries no number at all: no
 * values, nothing observed, 0% complete. It is never a zero that reads as a
 * measurement.
 */
export function peerFigure(f: Figure): PeerFigure {
  if (!f.included) return { source: f.source, observed_at: null, completeness_percent: 0, unknown: 0, values: {} };
  return { source: f.source, observed_at: f.observed_at, completeness_percent: f.completeness_percent, unknown: f.unknown, values: { ...f.values } };
}

/** The snapshot fields P32's device counts are read from. */
export interface SnapshotCountsInput { takenAt: Date; memberCount: number; counts: unknown }

/**
 * P32's device_counts, "from P24 snapshots": the business's newest inventory
 * snapshot taken in the period, as stored (§292). Values are member counts by
 * inventory state, device class and platform, and how many carry an
 * exclusion; `unknown` is the members whose platform is not known. No
 * snapshot in the period: nothing observed, 0% complete, never a zero count.
 */
export function snapshotCountsFigure(s: SnapshotCountsInput | null): PeerFigure {
  if (!s) return { source: 'inventory_snapshots', observed_at: null, completeness_percent: 0, unknown: 0, values: {} };
  const v: Record<string, number> = { members: s.memberCount, excluded: 0 };
  let unknown = 0;
  const add = (k: string, n: number) => { v[k] = (v[k] ?? 0) + n; };
  for (const c of canonicalCounts(s.counts)) {
    if (!Number.isFinite(c.count) || c.count < 0) continue;
    add(`state:${c.inventory_state}`, c.count);
    add(`class:${c.device_class}`, c.count);
    add(`platform:${c.platform}`, c.count);
    if (c.excluded) v.excluded += c.count;
    if (c.platform === 'unknown') unknown += c.count;
  }
  for (const k of Object.keys(v)) if (!/^[a-z0-9_.:-]{1,64}$/.test(k)) delete v[k];
  return { source: 'inventory_snapshots', observed_at: s.takenAt.toISOString(), completeness_percent: 100, unknown, values: v };
}

// ── P32: change history ──────────────────────────────────────────────────────

export const PEER_CHANGE_CATEGORIES = ['hardware', 'software', 'os', 'network', 'identity', 'agent', 'warranty', 'lifecycle'] as const;
export type PeerChangeCategory = (typeof PEER_CHANGE_CATEGORIES)[number];

/** rem0te's stored categories → P32's closed ones. A category not listed is never sent. */
const CATEGORY: Record<string, PeerChangeCategory> = {
  hardware: 'hardware', disk: 'hardware', printer: 'hardware', os: 'os', software: 'software', network: 'network',
  identity: 'identity', agent: 'agent', warranty: 'warranty',
};
/** Subjects whose before and after name the computer or its owner: the subject is sent, the values never. */
const WITHHELD_SUBJECTS = new Set(['Hostname', 'Name', 'Serial number', 'Domain']);
const SIGNED_AGENT_SUBJECT = 'Agent replaced by the signed agent';

export interface ChangeRow { id: string; category: string; change: string; subject: string; before: string | null; after: string | null; detectedAt: Date }
export interface PeerChange { change_id: string; category: PeerChangeCategory; change: 'added' | 'removed' | 'changed'; subject: string; before: string | null; after: string | null; detected_at: string }

/**
 * One change-history row in P32's form, or null when it has no P32 form.
 *
 *   - a re-enrolment (`agent`/`reenrolled`) is `lifecycle`/`changed`, its
 *     values (hostnames) withheld;
 *   - a confirmed duplicate's two rows (`replaced`, `replaces`, whose subject
 *     is the other computer's name) are `lifecycle`/`changed` with a fixed
 *     subject, values withheld; the signed-agent migration's `replaced` is
 *     `agent`/`changed` with its subject and values;
 *   - an identity row (hostname, console name), a serial number or a domain
 *     keeps its subject and loses its values;
 *   - everything else passes subject, before and after through redactForPeer
 *     (addresses become [ip] and [mac]); disk and printer rows are `hardware`.
 */
export function peerChangeOf(r: ChangeRow): PeerChange | null {
  const base = { change_id: r.id, detected_at: r.detectedAt.toISOString() };
  if (r.change === 'reenrolled') return { ...base, category: 'lifecycle', change: 'changed', subject: 'Re-enrolled on the same id', before: null, after: null };
  if (r.change === 'replaces') return { ...base, category: 'lifecycle', change: 'changed', subject: 'Replaces a retired computer', before: null, after: null };
  if (r.change === 'replaced') {
    if (r.category === 'agent' && r.subject === SIGNED_AGENT_SUBJECT) {
      return { ...base, category: 'agent', change: 'changed', subject: SIGNED_AGENT_SUBJECT, before: peerText(r.before, 500), after: peerText(r.after, 500) };
    }
    return { ...base, category: 'lifecycle', change: 'changed', subject: 'Retired as replaced by another computer', before: null, after: null };
  }
  const category = CATEGORY[r.category];
  if (!category || (r.change !== 'added' && r.change !== 'removed' && r.change !== 'changed')) return null;
  const withhold = category === 'identity' || WITHHELD_SUBJECTS.has(r.subject);
  return {
    ...base, category, change: r.change,
    subject: peerText(r.subject, 200) ?? '',
    before: withhold ? null : peerText(r.before, 500),
    after: withhold ? null : peerText(r.after, 500),
  };
}

// ── P33: the summary's groups ────────────────────────────────────────────────

export interface HardwareInput {
  manufacturer: string | null; model: string | null; cpuModel: string | null; memoryTotalMb: number | null;
  disks: unknown; chassisType: string | null; biosDate: Date | null; collectedAt: Date | null;
}

/** P33's hardware group from the inventory row as the agent last reported it. No serial (that is P29's), no name. */
export function hardwareGroup(i: HardwareInput | null) {
  let total: number | null = null;
  if (Array.isArray(i?.disks)) {
    for (const d of i.disks as { totalBytes?: unknown }[]) {
      const n = typeof d?.totalBytes === 'number' && Number.isFinite(d.totalBytes) && d.totalBytes >= 0 ? Math.floor(d.totalBytes) : null;
      if (n !== null) total = (total ?? 0) + n;
    }
  }
  const mem = typeof i?.memoryTotalMb === 'number' && Number.isInteger(i.memoryTotalMb) && i.memoryTotalMb >= 0 ? i.memoryTotalMb : null;
  return {
    manufacturer: clip(i?.manufacturer, 128),
    model: clip(i?.model, 128),
    cpu_model: clip(i?.cpuModel, 128),
    memory_mb: mem,
    disks_total_bytes: total,
    chassis: clip(i?.chassisType, 64),
    bios_date: i?.biosDate ? i.biosDate.toISOString().slice(0, 10) : null,
    observed_at: iso(i?.collectedAt),
  };
}

const WARRANTY_SOURCES = ['dell', 'lenovo', 'hp', 'hpe', 'apple', 'manual'] as const;

/** P33's warranty group from the computer's warranty columns. A source P33 does not name is `none`. */
export function warrantyGroup(e: { warrantyStartsAt: Date | null; warrantyEndsAt: Date | null; warrantySource: string | null; warrantyCheckedAt: Date | null }) {
  const source = (WARRANTY_SOURCES as readonly string[]).includes(e.warrantySource ?? '') ? (e.warrantySource as (typeof WARRANTY_SOURCES)[number]) : 'none';
  return { starts_at: iso(e.warrantyStartsAt), ends_at: iso(e.warrantyEndsAt), source, checked_at: iso(e.warrantyCheckedAt) };
}

const BACKUP_VERDICTS = ['never', 'ok', 'stale', 'failing', 'running', 'unknown'] as const;

/**
 * P33's backup group from §293's backupSummary: the verdict, the newest
 * success, the provider kind and when the provider last reported. Never its
 * `restore` or `restore_verified_at`: a backup verdict is not a restore, and
 * P33 sends no restore claim at all. Several provider kinds are `multiple`.
 */
export function backupGroup(b: { verdict: string; last_success_at: string | null; provider_kind: string | null; observed_at: string | null }) {
  const kind = b.provider_kind === null ? null : /^[a-z0-9_-]{1,32}$/.test(b.provider_kind) ? b.provider_kind : 'multiple';
  return {
    verdict: (BACKUP_VERDICTS as readonly string[]).includes(b.verdict) ? (b.verdict as (typeof BACKUP_VERDICTS)[number]) : 'unknown',
    last_success_at: b.last_success_at, provider_kind: kind, observed_at: b.observed_at,
  };
}

const P17 = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
const p17 = (s: string) => ((P17 as readonly string[]).includes(s) ? (s as (typeof P17)[number]) : 'unknown');

/** P33's protection reference from §293's protectionSummary: three closed values and the oldest evidence. Nothing else of it. */
export function protectionGroup(p: { av: string; encryption: string; firewall: string; observed_at: string | null }) {
  return { av: p17(p.av), encryption: p17(p.encryption), firewall: p17(p.firewall), observed_at: p.observed_at };
}

/**
 * The Security & Compliance Center's words and shapes (0.123, §116). Pure:
 * no import, no fetch, no clock. Every figure is the server's
 * (GET /security/compliance/…, computed by apps/api/src/security-center/
 * rollups.ts); nothing here computes a score, fills one in or averages one.
 * A null is "Not enough evidence", never 0.
 */

export type Band = 'excellent' | 'good' | 'needs_attention' | 'poor' | 'critical';
export type Confidence = 'high' | 'medium' | 'low';
export type StatusTone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';
export interface Ref { id: string; name: string }

export interface Rollup {
  devices: number; scored: number; notEnoughEvidence: number; noSnapshot: number; notApplicable: number;
  /** Controls an exception held, summed over the devices (0.124). Counted apart, never as passing. */
  excepted: number;
  score: number | null; band: Band | null; label: string;
  bands: Record<Band, number>;
  coverage: number | null; oldestAt: string | null;
  confidence: Confidence; confidenceCounts: Record<Confidence, number>; confidenceReason: string; reason: string;
}
export interface TrendPoint { day: string; score: number | null; rows: number; scored: number; coverage: number | null; gap: 'no_rows' | 'no_score' | 'low_coverage' | null }
export interface Child { kind: 'tenant' | 'customer' | 'site'; ref: Ref | null; devices: number; posture: Rollup; health: Rollup }
/** 0.141 (sec.score-weights): which weights a level's figures were computed with. */
export interface WeightsAtLevel {
  level: 'many' | 'customer'; customers: number; customised: number; otherWeights: number;
  current: { source: 'default' | 'customer'; revision: number | null; digest: string; isDefault: boolean; categories: Record<string, number> | null; criticalCap: number | null; setAt: string | null } | null;
}
export interface Summary {
  computedAt: string; level: 'organisation' | 'tenant' | 'customer' | 'site';
  /** 0.141 (sec.rollup-tenant-level): a Platform Admin's tenant, when one was named. */
  tenant?: Ref | null;
  customer: Ref | null; site: Ref | null; devices: number;
  posture: Rollup; health: Rollup;
  trend: { days: number; from: string; to: string; posture: TrendPoint[]; health: TrendPoint[] };
  children: Child[];
  /** 0.141: one roll-up per tenant, for a Platform Admin whose view spans more than one; empty otherwise. */
  tenants?: Child[];
  weights?: WeightsAtLevel;
  statement: string;
}
/** 0.141 (sec.score-weights): GET /security/score-weights. */
export interface WeightsView {
  customer: Ref;
  current: { source: 'default' | 'customer'; revision: number | null; digest: string; isDefault: boolean; categories: Record<string, number>; criticalCap: number; setAt: string | null };
  defaults: { categories: Record<string, number>; criticalCap: number };
  rules: { categories: string[]; min: number; max: number; sum: number; capMin: number; capMax: number };
  history: { revision: number; isDefault: boolean; criticalCap: number; setAt: string }[];
  canConfigure: boolean;
}
/** The sum of a form's weights, and whether every weight is a whole number in bounds (the server decides; this only guides the form). */
export function weightsCheck(w: Record<string, number | ''>, rules: WeightsView['rules']): { sum: number; inBounds: boolean } {
  let sum = 0, inBounds = true;
  for (const k of rules.categories) {
    const v = w[k];
    if (v === '' || v === undefined || !Number.isInteger(v) || v < rules.min || v > rules.max) inBounds = false;
    else sum += v;
  }
  return { sum, inBounds };
}
export type DeviceState = 'scored' | 'not_enough_evidence' | 'no_snapshot' | 'not_applicable';
export interface DeviceScore { state: DeviceState; stateLabel: string; score: number | null; coverage: number | null; confidence: Confidence | null; excepted?: number }
export interface DeviceRow { device: Ref; customer: Ref | null; site: Ref | null; platform: string | null; posture: DeviceScore; health: DeviceScore; snapshotDay: string | null; computedAt: string | null }
/** 0.146 (sec.rollup-tenant-views): `tenant` is the Platform Admin's tenant the list was scoped to, when one was named. */
export interface DevicesPage { total: number; page: number; pageSize: number; devices: DeviceRow[]; tenant?: Ref | null }

export type FindingFilter = 'fail' | 'pass' | 'unknown' | 'not_applicable' | 'stale' | 'excepted';
export interface FindingRow {
  id: string; controlId: string; title: string; category: string; severity: 'low' | 'medium' | 'high' | 'critical'; critical: boolean;
  status: 'pass' | 'fail' | 'unknown' | 'not_applicable'; stored: string; stale: boolean;
  evidence: string; managedBy: string | null; checkedAt: string; statusSince: string;
  device: Ref; customer: Ref | null; site: Ref | null;
  /** 0.124: the exception that holds (the status above is still the real one), and what this person may do. */
  exception: { id: string; scopeKind: 'endpoint' | 'group' | 'customer'; expiresAt: string } | null;
  exceptable: boolean; canExcept?: boolean; canWiden?: boolean;
  /** 0.170 (§160): when it stops counting, who manages the setting and when that was read, the antivirus product, and a partial count. */
  staleAt?: string | null;
  authority?: 'none' | 'group_policy' | 'mdm' | 'configmgr' | 'defender_portal' | 'unknown';
  authorityCheckedAt?: string | null;
  provider?: string | null;
  partial?: string | null;
}
export interface FindingsPage {
  total: number; page: number; pageSize: number;
  /** 0.146: the tenant the list was scoped to, when one was named. */
  tenant?: Ref | null;
  counts: Record<FindingFilter, number>;
  canConfigure?: boolean;
  findings: FindingRow[];
  facets: { controls: { id: string; title: string; category: string }[]; severities: string[]; categories: string[]; statuses: FindingFilter[] };
  statement: string;
}

export const CATEGORY_LABEL: Readonly<Record<string, string>> = {
  identity: 'Identity and accounts', endpoint_protection: 'Antivirus and protection', patching: 'Patching', network: 'Network',
  encryption: 'Encryption', hardening: 'Hardening', logging: 'Logging', application: 'Applications', configuration: 'Configuration',
};
export const SEVERITY_LABEL: Readonly<Record<string, string>> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
export const FILTER_LABEL: Readonly<Record<FindingFilter, string>> = { fail: 'Fail', pass: 'Pass', unknown: 'Unknown', not_applicable: 'Not applicable', stale: 'Stale', excepted: 'Excepted' };
export const BAND_TONE: Readonly<Record<Band, StatusTone>> = { excellent: 'success', good: 'success', needs_attention: 'warning', poor: 'warning', critical: 'critical' };
export const CONFIDENCE_LABEL: Readonly<Record<Confidence, string>> = { high: 'High confidence', medium: 'Medium confidence', low: 'Low confidence' };
export const CONFIDENCE_TONE: Readonly<Record<Confidence, StatusTone>> = { high: 'success', medium: 'info', low: 'unknown' };
export const LEVEL_LABEL: Readonly<Record<Summary['level'], string>> = { organisation: 'All customers', tenant: 'Tenant', customer: 'Customer', site: 'Site' };

export const pct = (x: number | null | undefined) => (x === null || x === undefined ? '—' : `${Math.round(x * 100)}%`);

/** A finding's badge: a stale one is "Stale" in the unknown tone, never what it said. */
export function findingBadge(f: Pick<FindingRow, 'status' | 'stale' | 'critical' | 'severity'>): { tone: StatusTone; label: string } {
  if (f.stale) return { tone: 'unknown', label: 'Stale' };
  if (f.status === 'pass') return { tone: 'success', label: 'Pass' };
  if (f.status === 'fail') return { tone: f.critical || f.severity === 'critical' ? 'critical' : 'warning', label: 'Fail' };
  if (f.status === 'not_applicable') return { tone: 'neutral', label: 'Not applicable' };
  return { tone: 'unknown', label: 'Unknown' };
}

/** A device's score cell: a number, or the state in words (never 0). */
export function deviceScoreText(s: DeviceScore): string {
  return s.state === 'scored' && s.score !== null ? String(s.score) : s.stateLabel;
}

export interface Series { t: number[]; v: (number | null)[]; gaps: { from: string; to: string }[]; from: number; to: number; bucketMs: number; maxGapMs: number }

/** Trend points as a chart series: a day with no stored row is a gap; a day without a figure breaks the line. */
export function trendSeries(points: readonly TrendPoint[], from: string, to: string): Series {
  const DAY = 86_400_000;
  const t: number[] = [], v: (number | null)[] = [];
  const gaps: { from: string; to: string }[] = [];
  let gapFrom: number | null = null;
  for (const p of points) {
    const d = Date.parse(`${p.day}T00:00:00Z`);
    if (p.gap === 'no_rows') { if (gapFrom === null) gapFrom = d; continue; }
    if (gapFrom !== null) { gaps.push({ from: new Date(gapFrom).toISOString(), to: new Date(d).toISOString() }); gapFrom = null; }
    t.push(d); v.push(p.score);
  }
  const end = Date.parse(to);
  if (gapFrom !== null) gaps.push({ from: new Date(gapFrom).toISOString(), to: new Date(end).toISOString() });
  return { t, v, gaps, from: Date.parse(from), to: end, bucketMs: DAY, maxGapMs: DAY };
}

/** The query string for a Center read, keeping only what is set. */
export function centerParams(p: Record<string, string | number | null | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(p)) if (v !== null && v !== undefined && v !== '') out[k] = String(v);
  return out;
}

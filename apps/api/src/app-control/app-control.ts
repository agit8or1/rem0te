/**
 * Application control (0.269, sec.application-control, §272): what the
 * console says about AppLocker on a device and a customer, from facts
 * already read. Pure: no clock of its own, no database. The unit test
 * (scripts/unit-app-control.mjs) runs exactly what the API runs.
 *
 *   - who sets AppLocker on a device: Rem0te, a domain Group Policy, an MDM,
 *     someone at the device (local), nobody, not read since Rem0te's last
 *     change, or unknown — from the newest app_control_audit read and the
 *     newest run of windows.applocker.apply / .enforce that read back;
 *   - the device's would-have-been-blocked events, grouped, each with the
 *     rule it could become;
 *   - enforcement readiness: the audit period, the events read after it, a
 *     recorded review, and nothing managed elsewhere. Unknown is never ready
 *     and never compliant.
 */
import { createHash } from 'node:crypto';
import {
  AL_COLLECTIONS, AL_FILENAME_RE, AL_NAME_RE, EVENT_COLLECTION, composePolicy, parseFqbn, ruleContent, versionCompare,
  type AlCollection, type RuleRow,
} from '../actions/applocker-policy';

export const DAY_MS = 86_400_000;
/** How long a device stays in audit mode before enforcement may be asked for: the closed choices. */
export const AUDIT_DAYS = [7, 14, 30] as const;
export type AuditDays = (typeof AUDIT_DAYS)[number];
/** An events read older than this is stale: the page says so, and a review needs a fresh one. */
export const EVENTS_FRESH_MS = 2 * DAY_MS;

// ── The device's facts ──────────────────────────────────────────────────────

export interface AlPolicyFacts { read: boolean; collections: { type: string | null; mode: string | null; rules: number | null; rem0teRules: number | null }[]; error: string | null }
export interface AuditRead {
  runId: string;
  at: number;
  appLockerAvailable: boolean;
  local: AlPolicyFacts;
  effective: AlPolicyFacts;
  appIdService: { read: boolean; status: string | null; startType: string | null };
  mdm: { read: boolean; groupings: number | null };
  domainGpo: { read: boolean; domain: number | null };
  events: { read: boolean; sinceDays: number; scanned: number | null; capped: boolean; groups: EventGroup[] };
}
export interface EventGroup { eventId: number | null; collection: string | null; filePath: string | null; fqbn: string | null; fileHash: string | null; count: number | null; firstAt: string | null; lastAt: string | null }

const obj = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;

/** A stored app_control_audit result (already sanitised by the diagnostics catalog) as facts. */
export function auditRead(runId: string, at: number, result: unknown): AuditRead {
  const r = obj(result);
  const pol = (v: unknown): AlPolicyFacts => {
    const p = obj(v);
    return {
      read: p.read === true,
      collections: (Array.isArray(p.collections) ? p.collections : []).map((c) => obj(c)).map((c) => ({
        type: typeof c.type === 'string' ? c.type : null, mode: typeof c.mode === 'string' ? c.mode : null,
        rules: typeof c.rules === 'number' ? c.rules : null, rem0teRules: typeof c.rem0teRules === 'number' ? c.rem0teRules : null,
      })),
      error: typeof p.error === 'string' ? p.error : null,
    };
  };
  const s = obj(r.appIdService), m = obj(r.mdm), g = obj(r.domainGpo), e = obj(r.events);
  return {
    runId, at,
    appLockerAvailable: r.appLockerAvailable === true,
    local: pol(r.local), effective: pol(r.effective),
    appIdService: { read: s.read === true, status: typeof s.status === 'string' ? s.status : null, startType: typeof s.startType === 'string' ? s.startType : null },
    mdm: { read: m.read === true, groupings: typeof m.groupings === 'number' ? m.groupings : null },
    domainGpo: { read: g.read === true, domain: typeof g.domain === 'number' ? g.domain : null },
    events: {
      read: e.read === true, sinceDays: typeof e.sinceDays === 'number' ? e.sinceDays : 30, scanned: typeof e.scanned === 'number' ? e.scanned : null, capped: e.capped === true,
      groups: (Array.isArray(e.groups) ? e.groups : []).map((x) => obj(x)).map((x) => ({
        eventId: typeof x.eventId === 'number' ? x.eventId : null, collection: typeof x.collection === 'string' ? x.collection : null,
        filePath: typeof x.filePath === 'string' ? x.filePath : null, fqbn: typeof x.fqbn === 'string' ? x.fqbn : null,
        fileHash: typeof x.fileHash === 'string' ? x.fileHash : null, count: typeof x.count === 'number' ? x.count : null,
        firstAt: typeof x.firstAt === 'string' ? x.firstAt : null, lastAt: typeof x.lastAt === 'string' ? x.lastAt : null,
      })),
    },
  };
}

/** A succeeded run of windows.applocker.apply or .enforce that read its policy back. */
export interface AppliedRun {
  jobId: string;
  at: number;
  action: 'apply' | 'enforce';
  collections: AlCollection[];
  rules: RuleRow[];
  enforce: AlCollection[];
  policySha256: string;
  /** The audit-only policy's hash: the apply's own, or the one an enforce was based on. */
  auditedSha256: string;
}

/** A run's facts from its stored params and result, or null when it is not a complete, succeeded, read-back run. */
export function appliedRun(jobId: string, at: number, actionId: string, params: unknown, result: unknown): AppliedRun | null {
  const p = obj(params), r = obj(result), o = obj(r.observed);
  if (r.outcome !== 'succeeded' || o.effective !== 'true') return null;
  if (actionId !== 'windows.applocker.apply' && actionId !== 'windows.applocker.enforce') return null;
  const collections = Array.isArray(p.collections) ? p.collections : [];
  const rules = Array.isArray(p.rules) ? p.rules : [];
  const enforce = actionId === 'windows.applocker.enforce' && Array.isArray(p.enforce) ? p.enforce : [];
  const c = composePolicy(collections as string[], rules, enforce as string[]);
  if (!c.ok || c.sha256 !== p.policySha256) return null;
  const audited = actionId === 'windows.applocker.enforce' ? p.auditedSha256 : p.policySha256;
  if (typeof audited !== 'string') return null;
  return { jobId, at, action: actionId === 'windows.applocker.enforce' ? 'enforce' : 'apply', collections: collections as AlCollection[], rules: rules as RuleRow[], enforce: enforce as AlCollection[], policySha256: c.sha256, auditedSha256: audited };
}

// ── Who sets it ─────────────────────────────────────────────────────────────

export const MANAGED_BY = ['rem0te', 'changed', 'domain_gpo', 'mdm', 'other_manager', 'local', 'none', 'not_read_since', 'unknown'] as const;
export type ManagedBy = (typeof MANAGED_BY)[number];
export const MANAGED_WORDS: Readonly<Record<ManagedBy, string>> = {
  rem0te: 'Set by Rem0te: the local policy is the one its last change read back, and nothing else sets AppLocker here.',
  changed: 'Rem0te\'s rules are there, but not as Rem0te last applied them: something has changed the local policy since.',
  domain_gpo: 'A domain Group Policy sets AppLocker on this device. Manage it there; Rem0te will not overwrite it.',
  mdm: 'An MDM (the AppLocker CSP, such as Intune) sets AppLocker on this device. Manage it there; Rem0te will not overwrite it.',
  other_manager: 'The effective policy is not the local one: a Group Policy or MDM that Rem0te could not identify sets AppLocker here. Rem0te will not overwrite it.',
  local: 'Someone at the device (or a script or another tool) set the local AppLocker policy. Rem0te will not overwrite it.',
  none: 'No AppLocker policy is set on this device.',
  not_read_since: 'Not read since Rem0te\'s last change: collect the audit again.',
  unknown: 'Not known: the device has not been read, or part of the read failed. Unknown is never treated as compliant.',
};

/** The effective mode of each collection, in Rem0te's words; unknown when not read. */
export type CollectionMode = 'enforced' | 'audit' | 'not_configured' | 'unknown';
const MODE_OF: Record<string, CollectionMode> = { Enabled: 'enforced', AuditOnly: 'audit', NotConfigured: 'not_configured' };

export interface DeviceState {
  read: boolean;
  readAt: number | null;
  managedBy: ManagedBy;
  managedWords: string;
  service: { status: string | null; startType: string | null; running: boolean | null };
  collections: { type: AlCollection; mode: CollectionMode; rules: number | null; rem0teRules: number | null }[];
  /** A one-word summary for the lists: audit, enforced, partly enforced, not configured or unknown. */
  summary: 'audit' | 'enforced' | 'partly_enforced' | 'not_configured' | 'unknown';
}

/** How many rules a run's policy has per collection (the defaults included). */
function composedCounts(run: AppliedRun): Map<string, number> {
  const m = new Map<string, number>();
  const c = composePolicy(run.collections, run.rules, run.enforce);
  if (!c.ok) return m;
  for (const col of run.collections) {
    const one = composePolicy([col], run.rules.filter((r) => r.collection === col), run.enforce.includes(col) ? [col] : []);
    if (one.ok) m.set(col, one.ruleCount);
  }
  return m;
}

export function deviceState(read: AuditRead | null, last: AppliedRun | null): DeviceState {
  const collections = AL_COLLECTIONS.map((type) => {
    const e = read?.effective.read ? read.effective.collections.find((c) => c.type === type) : undefined;
    const l = read?.local.read ? read.local.collections.find((c) => c.type === type) : undefined;
    const mode: CollectionMode = !read?.effective.read ? 'unknown' : !e ? 'not_configured' : (e.mode && MODE_OF[e.mode]) || 'unknown';
    return { type, mode, rules: read?.effective.read ? e?.rules ?? 0 : null, rem0teRules: read?.local.read ? l?.rem0teRules ?? 0 : null };
  });
  const svc = read?.appIdService.read ? { status: read.appIdService.status, startType: read.appIdService.startType, running: read.appIdService.status === 'Running' } : { status: null, startType: null, running: null };
  let managedBy: ManagedBy;
  if (!read) managedBy = last ? 'not_read_since' : 'unknown';
  else if (last && read.at < last.at) managedBy = 'not_read_since';
  else if (!read.local.read || !read.effective.read || !read.mdm.read || !read.domainGpo.read) managedBy = 'unknown';
  else if ((read.mdm.groupings ?? 0) > 0) managedBy = 'mdm';
  else if ((read.domainGpo.domain ?? 0) > 0) managedBy = 'domain_gpo';
  else {
    const sig = (p: AlPolicyFacts) => JSON.stringify(p.collections.filter((c) => (c.rules ?? 0) > 0 || (c.mode && c.mode !== 'NotConfigured')).map((c) => [c.type, c.mode, c.rules]).sort());
    const localRules = read.local.collections.reduce((n, c) => n + (c.rules ?? 0), 0);
    const mine = read.local.collections.reduce((n, c) => n + (c.rem0teRules ?? 0), 0);
    if (sig(read.local) !== sig(read.effective)) managedBy = 'other_manager';
    else if (localRules === 0) managedBy = 'none';
    else if (mine !== localRules) managedBy = 'local';
    else if (!last) managedBy = 'changed';
    else {
      const want = composedCounts(last);
      const same = read.local.collections.filter((c) => (c.rules ?? 0) > 0).length === want.size
        && [...want].every(([t, n]) => {
          const c = read.local.collections.find((x) => x.type === t);
          return !!c && c.rules === n && c.mode === (last.enforce.includes(t as AlCollection) ? 'Enabled' : 'AuditOnly');
        });
      managedBy = same ? 'rem0te' : 'changed';
    }
  }
  const configured = collections.filter((c) => c.mode === 'audit' || c.mode === 'enforced');
  const summary: DeviceState['summary'] = !read?.effective.read || collections.some((c) => c.mode === 'unknown') ? 'unknown'
    : configured.length === 0 ? 'not_configured'
      : configured.every((c) => c.mode === 'enforced') ? 'enforced'
        : configured.some((c) => c.mode === 'enforced') ? 'partly_enforced' : 'audit';
  return { read: !!read, readAt: read?.at ?? null, managedBy, managedWords: MANAGED_WORDS[managedBy], service: svc, collections, summary };
}

// ── Events ──────────────────────────────────────────────────────────────────

/** What an event id says: 8003/8006/8021 would have been blocked (audit), 8004/8007/8022 were blocked. */
export const EVENT_KIND: Readonly<Record<number, 'would_block' | 'blocked'>> = { 8003: 'would_block', 8004: 'blocked', 8006: 'would_block', 8007: 'blocked', 8021: 'would_block', 8022: 'blocked' };

export interface EventView {
  key: string;
  eventId: number;
  kind: 'would_block' | 'blocked';
  collection: AlCollection | null;
  filePath: string | null;
  fileName: string | null;
  publisher: string | null;
  product: string | null;
  binary: string | null;
  version: string | null;
  fileHash: string | null;
  count: number;
  firstAt: string | null;
  lastAt: string | null;
  /** The rule kinds it can become (publisher when signed and in the closed vocabulary, hash when the hash was read). */
  canBecome: ('publisher' | 'hash')[];
  /** A rule in the rule set already allows it. */
  coveredBy: string | null;
}

/** A group's stable key: what it is, not where in the list. */
export function eventKey(g: EventGroup): string {
  return createHash('sha256').update(JSON.stringify([g.eventId, g.collection, g.filePath, g.fqbn, g.fileHash])).digest('hex').slice(0, 24);
}

export function fileNameOf(path: string | null): string | null {
  if (!path) return null;
  const n = path.split('\\').pop() ?? '';
  return n || null;
}

/** Whether an allow row of the rule set matches this event. */
export function ruleMatches(row: RuleRow, ev: { collection: AlCollection | null; publisher: string | null; product: string | null; binary: string | null; version: string | null; fileHash: string | null }): boolean {
  if (row.action !== 'Allow' || row.collection !== ev.collection) return false;
  if (row.kind === 'hash') return !!ev.fileHash && row.hash === ev.fileHash;
  if (row.kind === 'publisher') {
    if (!ev.publisher || row.publisher !== ev.publisher) return false;
    if (row.product !== '*' && row.product !== ev.product) return false;
    if (row.binary !== '*' && row.binary !== ev.binary) return false;
    if (!ev.version) return row.versionLow === '0.0.0.0' && row.versionHigh === '*';
    return versionCompare(ev.version, row.versionLow) >= 0 && (row.versionHigh === '*' || versionCompare(ev.version, row.versionHigh) <= 0);
  }
  return false;
}

/** The device's events as the page shows them, most frequent first; rows to say which are already covered. */
export function eventViews(read: AuditRead | null, rows: { id: string; row: RuleRow }[]): EventView[] {
  if (!read?.events.read) return [];
  const out: EventView[] = [];
  for (const g of read.events.groups) {
    if (g.eventId === null || !EVENT_KIND[g.eventId] || g.count === null) continue;
    const collection = g.collection ? EVENT_COLLECTION[g.collection] ?? null : null;
    const f = g.fqbn ? parseFqbn(g.fqbn) : null;
    const v = { collection, publisher: f?.publisher ?? null, product: f?.product ?? null, binary: f?.binary ?? null, version: f?.version ?? null, fileHash: g.fileHash };
    const canBecome: EventView['canBecome'] = [];
    if (collection && f) canBecome.push('publisher');
    if (collection && g.fileHash && fileNameOf(g.filePath)) canBecome.push('hash');
    out.push({
      key: eventKey(g), eventId: g.eventId, kind: EVENT_KIND[g.eventId], ...v, filePath: g.filePath, fileName: fileNameOf(g.filePath),
      count: g.count, firstAt: g.firstAt, lastAt: g.lastAt, canBecome,
      coveredBy: rows.find((r) => ruleMatches(r.row, v))?.id ?? null,
    });
  }
  return out.sort((a, b) => b.count - a.count);
}

/** Per customer: the same file, signer or hash across devices, with the total count and how many devices. */
export function customerEvents(perDevice: { endpointId: string; events: EventView[] }[]): (Omit<EventView, 'key'> & { devices: number; samples: { endpointId: string; key: string }[] })[] {
  const by = new Map<string, Omit<EventView, 'key'> & { devices: number; samples: { endpointId: string; key: string }[] }>();
  for (const d of perDevice) {
    for (const e of d.events) {
      const k = JSON.stringify([e.kind, e.collection, e.publisher, e.product, e.binary, e.fileHash ?? e.filePath]);
      const cur = by.get(k);
      if (!cur) { const { key, ...rest } = e; by.set(k, { ...rest, devices: 1, samples: [{ endpointId: d.endpointId, key }] }); continue; }
      cur.count += e.count;
      if (!cur.samples.some((s) => s.endpointId === d.endpointId)) { cur.devices++; if (cur.samples.length < 5) cur.samples.push({ endpointId: d.endpointId, key: e.key }); }
      if (e.firstAt && (!cur.firstAt || e.firstAt < cur.firstAt)) cur.firstAt = e.firstAt;
      if (e.lastAt && (!cur.lastAt || e.lastAt > cur.lastAt)) cur.lastAt = e.lastAt;
      cur.coveredBy = cur.coveredBy ?? e.coveredBy;
    }
  }
  return [...by.values()].sort((a, b) => b.count - a.count).slice(0, 200);
}

/** A rule name from an event's file: the closed name charset, other characters replaced. */
function nameFrom(s: string): string {
  const n = `${s} (from an audit event)`.replace(/[^A-Za-z0-9 ._()+,-]/g, '_').slice(0, 80);
  return AL_NAME_RE.test(n) ? n : 'Allowed from an audit event';
}

/**
 * The allow rule an event becomes: a publisher rule for this product and
 * binary from this version up, or a hash rule for this exact file. Null when
 * the event cannot become that kind. The row is checked again (RuleRow) by
 * the caller before it is stored.
 */
export function ruleFromEvent(e: EventView, kind: 'publisher' | 'hash'): RuleRow | null {
  if (!e.collection || !e.canBecome.includes(kind)) return null;
  if (kind === 'publisher') {
    return { kind: 'publisher', collection: e.collection, action: 'Allow', principal: 'everyone', name: nameFrom(e.binary ?? 'program'), publisher: e.publisher!, product: e.product!, binary: e.binary!, versionLow: e.version!, versionHigh: '*' };
  }
  // AppLocker's events carry no file length; 0 is recorded (it is informational in the rule).
  return { kind: 'hash', collection: e.collection, action: 'Allow', principal: 'everyone', name: nameFrom(e.fileName ?? 'file'), hash: e.fileHash!, fileName: e.fileName!, fileLength: 0 };
}

// ── Proposals from the software inventory (0.311, §315) ─────────────────────

/** One installed program's main executable as the inventory read it (program-signers.ts ProgramSigner). */
export interface InventorySigner { program: string | null; file: string; size: number | null; status: string | null; subject: string | null; sha256: string | null; appLockerPublisher: string | null; authenticodeSha256: string | null }

export interface InventoryProposal {
  key: string;
  program: string | null;
  file: string;
  /** The signer subject the signature names (evidence; AppLocker matches the publisher below). */
  subject: string | null;
  status: string | null;
  publisher: string | null; product: string | null; binary: string | null; version: string | null;
  authenticodeSha256: string | null;
  size: number | null;
  devices: number;
  /** Publisher (Exe) when the signature is Valid and AppLocker's name is in the closed vocabulary; hash when its Authenticode hash was read. */
  rules: { publisher?: RuleRow; hash?: RuleRow };
  coveredBy: string | null;
}

function inventoryName(s: string): string {
  const n = `${s} (from the inventory)`.replace(/[^A-Za-z0-9 ._()+,-]/g, '_').slice(0, 80);
  return AL_NAME_RE.test(n) ? n : 'Allowed from the inventory';
}

/**
 * AppLocker allow rules proposed from installed programs' main executables,
 * across a customer's devices: a publisher rule (this product and binary from
 * the lowest version seen up) only for a Valid signature whose AppLocker name
 * parses, a hash rule only for a read Authenticode hash. Each proposal is a
 * row the caller checks again (RuleRow) before it is stored. Nothing is
 * proposed for an unsigned file by publisher, and nothing at all without a
 * collection the rule set covers.
 */
export function inventoryProposals(perDevice: { endpointId: string; signers: InventorySigner[] }[], rows: { id: string; row: RuleRow }[], collections: readonly AlCollection[]): InventoryProposal[] {
  if (!collections.includes('Exe')) return [];
  const by = new Map<string, InventoryProposal & { endpoints: Set<string> }>();
  for (const d of perDevice) {
    for (const s of d.signers) {
      const f = s.status === 'Valid' && s.appLockerPublisher ? parseFqbn(s.appLockerPublisher) : null;
      const k = JSON.stringify([f?.publisher ?? null, f?.product ?? null, f?.binary ?? null, f ? null : s.authenticodeSha256 ?? s.sha256 ?? s.file.toLowerCase()]);
      const cur = by.get(k);
      if (cur) {
        cur.endpoints.add(d.endpointId);
        if (f && cur.version && versionCompare(f.version, cur.version) < 0) cur.version = f.version;
        continue;
      }
      by.set(k, {
        key: createHash('sha256').update(k).digest('hex').slice(0, 24), program: s.program, file: s.file, subject: s.subject, status: s.status,
        publisher: f?.publisher ?? null, product: f?.product ?? null, binary: f?.binary ?? null, version: f?.version ?? null,
        authenticodeSha256: s.authenticodeSha256, size: s.size, devices: 0, rules: {}, coveredBy: null, endpoints: new Set([d.endpointId]),
      });
    }
  }
  const out: InventoryProposal[] = [];
  for (const { endpoints, ...p } of by.values()) {
    p.devices = endpoints.size;
    if (p.publisher && p.product && p.binary && p.version) {
      p.rules.publisher = { kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: inventoryName(p.binary), publisher: p.publisher, product: p.product, binary: p.binary, versionLow: p.version, versionHigh: '*' };
    }
    if (p.authenticodeSha256 && AL_FILENAME_RE.test(p.file)) {
      p.rules.hash = { kind: 'hash', collection: 'Exe', action: 'Allow', principal: 'everyone', name: inventoryName(p.file), hash: p.authenticodeSha256, fileName: p.file, fileLength: p.size ?? 0 };
    }
    const ev = { collection: 'Exe' as AlCollection, publisher: p.publisher, product: p.product, binary: p.binary, version: p.version, fileHash: p.authenticodeSha256 };
    p.coveredBy = rows.find((r) => ruleMatches(r.row, ev))?.id ?? null;
    out.push(p);
  }
  return out.sort((a, b) => b.devices - a.devices || a.file.localeCompare(b.file)).slice(0, 200);
}

/** The key a rule is stored under: the hash of what it matches. */
export function contentKey(row: RuleRow): string {
  return createHash('sha256').update(JSON.stringify(Object.entries(ruleContent(row)).sort(([a], [b]) => a.localeCompare(b)))).digest('hex');
}

// ── Enforcement readiness ───────────────────────────────────────────────────

export const READINESS = ['no_rule_set', 'managed_elsewhere', 'unknown', 'not_applied', 'outdated', 'auditing', 'needs_events', 'needs_review', 'ready', 'enforced'] as const;
export type Readiness = (typeof READINESS)[number];

export interface ReviewFacts { id: string; auditedSha256: string; eventsAt: number; createdAt: number; reviewedById: string; wouldBlock: number; note: string }

export interface ReadinessView {
  state: Readiness;
  words: string;
  /** When the audit period ends (or ended), for the newest apply of the current rule set. */
  auditEndsAt: number | null;
  /** The apply run the audit is counted from. */
  auditFrom: { jobId: string; at: number } | null;
  review: ReviewFacts | null;
  enforced: AlCollection[];
}

/**
 * Whether enforcement may be asked for, from facts only. `auditedSha256` is
 * the current rule set's audit-only policy; `lastApply` the newest succeeded
 * apply whose policy is that one; `last` the newest succeeded run of either
 * action. Ready only when the device holds exactly that policy (read since),
 * the audit period has passed, the events were read after it, and a review
 * of those events was recorded for this policy. Anything unknown is not ready.
 */
export function readiness(args: {
  auditedSha256: string | null;
  auditDays: number;
  state: DeviceState;
  last: AppliedRun | null;
  lastApply: AppliedRun | null;
  read: AuditRead | null;
  reviews: ReviewFacts[];
  now: number;
}): ReadinessView {
  const { auditedSha256, auditDays, state, last, lastApply, read, reviews, now } = args;
  const base = { auditEndsAt: null, auditFrom: null, review: null, enforced: [] as AlCollection[] };
  const say = (s: Readiness, words: string, extra: Partial<ReadinessView> = {}): ReadinessView => ({ ...base, ...extra, state: s, words });
  if (!auditedSha256) return say('no_rule_set', 'This customer has no rule set yet.');
  if (['domain_gpo', 'mdm', 'other_manager', 'local', 'changed'].includes(state.managedBy)) return say('managed_elsewhere', state.managedWords);
  if (!last) return say('not_applied', 'The rule set has not been applied in audit mode on this device.');
  if (last.auditedSha256 !== auditedSha256) return say('outdated', 'The device holds an earlier version of the rule set. Apply the current one in audit mode; its audit period starts again.');
  if (!lastApply) return say('not_applied', 'The rule set has not been applied in audit mode on this device.');
  if (state.managedBy !== 'rem0te') return say('unknown', state.managedWords);
  const auditEndsAt = lastApply.at + auditDays * DAY_MS;
  const auditFrom = { jobId: lastApply.jobId, at: lastApply.at };
  const extra = { auditEndsAt, auditFrom, enforced: last.action === 'enforce' ? last.enforce : [] };
  if (now < auditEndsAt) return say('auditing', `In audit mode until ${new Date(auditEndsAt).toISOString().slice(0, 10)}: nothing is blocked, and what would have been is logged.`, extra);
  if (!read || read.at <= auditEndsAt || !read.events.read) return say('needs_events', 'The audit period has passed. Collect the audit events again, so the review covers the whole period.', extra);
  const review = reviews.find((r) => r.auditedSha256 === auditedSha256 && r.eventsAt > auditEndsAt && r.createdAt > auditEndsAt) ?? null;
  if (!review) return say('needs_review', 'Review the would-have-been-blocked events and record the review before enforcing.', extra);
  if (last.action === 'enforce') return say('enforced', `Enforced: ${last.enforce.join(', ')}. Return to audit mode from this page.`, { ...extra, review });
  return say('ready', 'Ready: the audit period has passed and its events were reviewed. Enforcement can be requested (two approvers).', { ...extra, review });
}

/** Would-have-been-blocked totals from a read: events and distinct groups. */
export function wouldBlockTotals(read: AuditRead | null): { events: number; groups: number } {
  if (!read?.events.read) return { events: 0, groups: 0 };
  const g = read.events.groups.filter((x) => x.eventId !== null && EVENT_KIND[x.eventId] === 'would_block');
  return { events: g.reduce((n, x) => n + (x.count ?? 0), 0), groups: g.length };
}

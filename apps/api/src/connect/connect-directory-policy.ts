/**
 * customer-directory/1, the host's own rules (0.273, §276, K3): pure
 * functions, no I/O, so unit-connect-directory.mjs can pin them. The SDK
 * (directory.ts: customerDirectory, previewCustomers, applyCustomer) owns
 * the wire contract and the link key; this file owns what rem0te adds around
 * it, and never weakens it:
 *
 *   - a local match is only ever a SUGGESTION. A link is made by an
 *     administrator naming the local business; a name, however exact, never
 *     links or merges anything (CUSTOMER_DIRECTORY.md step 2). Every proposed
 *     action starts at Skip;
 *   - conflicts are reported in codes, so the console can say why a row needs
 *     a decision without the server inventing one;
 *   - labels follow the SDK's rule exactly (1 to 200 Unicode scalar values,
 *     no ASCII control or DEL, not only spaces), so an offer that could not
 *     be served is refused when it is made, not silently dropped later.
 */
import { createHash } from 'node:crypto';
import { canonicalJson } from './vendor/agit8or-connect/src/index.ts';

/** Reviewed batches of at most this many rows (the contract's limit). */
export const MAX_BATCH = 500;
/** How long an administrator's preview may be applied. */
export const PREVIEW_TTL_MS = 30 * 60_000;
/** Scheduled previews (0 = off). Never applied by themselves. */
export const PREVIEW_EVERY_HOURS = [0, 6, 12, 24, 168] as const;

export type RowState = 'new' | 'unchanged' | 'rename' | 'conflict';
export type Decision = 'create' | 'link' | 'rename' | 'skip';
export type Confidence = 'linked' | 'name_only' | 'none';
export type ConflictCode =
  | 'divergent_edit'            // both names changed since the last synchronization (the SDK's conflict)
  | 'same_name_local'           // an unlinked business here has the same name: perhaps the same company, never merged automatically
  | 'ambiguous_name'            // several businesses here have that name
  | 'local_authority'           // this link's name comes from here (approved reverse direction): the source's rename is not offered
  | 'candidate_linked_elsewhere'; // the business with that name is already linked to another customer of this connection

/** The SDK's label and id rule (directory.ts customerDirectory), byte for byte in meaning. */
export function validField(v: unknown, max: number): boolean {
  // The contract excludes ASCII controls and DEL, so the pattern names them on purpose.
  // eslint-disable-next-line no-control-regex
  return typeof v === 'string' && /[^ ]/.test(v) && [...v].length <= max && !/[\x00-\x1f\x7f\ud800-\udfff]/u.test(v);
}
export const validLabel = (v: unknown) => validField(v, 200);
export const validRemoteId = (v: unknown) => validField(v, 128);

/** A comparison key for SUGGESTIONS only (case, width, spacing and punctuation folded). Never used to link. */
export function nameKey(s: string): string {
  return s.normalize('NFKC').toLocaleLowerCase('en').replace(/[\p{P}\p{S}]+/gu, ' ').replace(/\s+/g, ' ').trim();
}

export interface LocalBusiness { id: string; name: string; linkedRemoteId: string | null }
export interface SdkRow { id: string; label: string; key: string; action: RowState; local_id: string | null; review: string }
export interface LinkInfo { id: string; customerId: string; lastLabel: string; authority: 'peer' | 'local'; lastSyncedAt: Date | string; localName: string }

export interface PlanRow {
  remoteId: string; label: string; review: string; state: RowState;
  localId: string | null; localName: string | null; lastLabel: string | null; authority: 'peer' | 'local' | null; lastSyncedAt: string | null;
  confidence: Confidence; candidates: { id: string; name: string }[]; conflicts: ConflictCode[];
  /** Always 'skip' (nothing is preselected); the console shows the choices `allowed` gives. */
  proposed: 'skip';
  allowed: Decision[];
}

/**
 * Enrich the SDK's preview rows for the wizard. `links` by remote id, `locals`
 * every business of the operator tenant that is not archived.
 */
export function planRows(rows: SdkRow[], links: Map<string, LinkInfo>, locals: LocalBusiness[]): PlanRow[] {
  const byName = new Map<string, LocalBusiness[]>();
  for (const b of locals) {
    const k = nameKey(b.name);
    if (!k) continue;
    const list = byName.get(k) ?? [];
    list.push(b);
    byName.set(k, list);
  }
  return rows.map((r) => {
    const link = links.get(r.id) ?? null;
    const conflicts: ConflictCode[] = [];
    let candidates: { id: string; name: string }[] = [];
    let confidence: Confidence = 'none';
    if (link) {
      confidence = 'linked';
      if (r.action === 'conflict') conflicts.push('divergent_edit');
      if (link.authority === 'local' && r.action !== 'unchanged') conflicts.push('local_authority');
    } else {
      const same = byName.get(nameKey(r.label)) ?? [];
      candidates = same.map((b) => ({ id: b.id, name: b.name }));
      if (same.length) confidence = 'name_only';
      if (same.length > 1) conflicts.push('ambiguous_name');
      if (same.some((b) => !b.linkedRemoteId)) conflicts.push('same_name_local');
      if (same.some((b) => b.linkedRemoteId && b.linkedRemoteId !== r.id)) conflicts.push('candidate_linked_elsewhere');
    }
    const allowed: Decision[] = ['skip'];
    if (r.action === 'new') allowed.push('create', 'link');
    if (r.action === 'rename' && link?.authority !== 'local') allowed.push('rename');
    return {
      remoteId: r.id, label: r.label, review: r.review, state: r.action,
      localId: link?.customerId ?? r.local_id ?? null, localName: link?.localName ?? null, lastLabel: link?.lastLabel ?? null,
      authority: link?.authority ?? null, lastSyncedAt: link ? new Date(link.lastSyncedAt).toISOString() : null,
      confidence, candidates, conflicts, proposed: 'skip', allowed,
    };
  });
}

export interface PlanCounts { total: number; new: number; unchanged: number; rename: number; conflict: number; missing: number }

/** Counts for the history and the scheduled preview: no names, no ids. `missing` = linked here, absent there (never a deletion). */
export function planCounts(rows: { remoteId: string; state: RowState }[], linkedRemoteIds: string[]): PlanCounts {
  const seen = new Set(rows.map((r) => r.remoteId));
  const c: PlanCounts = { total: rows.length, new: 0, unchanged: 0, rename: 0, conflict: 0, missing: 0 };
  for (const r of rows) c[r.state]++;
  c.missing = linkedRemoteIds.filter((id) => !seen.has(id)).length;
  return c;
}

/** The digest binding an apply to the preview the administrator reviewed (and to that connection). */
export function planDigest(connectionId: string, rows: { remoteId: string; review: string }[]): string {
  const list = rows.map((r) => [r.remoteId, r.review]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return createHash('sha256').update(canonicalJson([connectionId, list])).digest('hex');
}

export interface DecisionIn { remoteId: unknown; review: unknown; action: unknown; localId?: unknown }
export interface DecisionOk { remoteId: string; review: string; action: Decision; localId: string | null }

/**
 * Shape-check an administrator's decisions: at most 500, one per remote id,
 * a known action, a 64-hex review digest, and a local id only (and always)
 * for link. Everything else is decided against the fresh directory and the
 * database inside the apply's transaction.
 */
export function checkDecisions(list: unknown): { ok: DecisionOk[] } | { error: string } {
  if (!Array.isArray(list) || list.length === 0) return { error: 'no decisions' };
  if (list.length > MAX_BATCH) return { error: `at most ${MAX_BATCH} decisions in one batch` };
  const seen = new Set<string>();
  const ok: DecisionOk[] = [];
  for (const d of list as DecisionIn[]) {
    if (!d || typeof d !== 'object') return { error: 'a decision is not an object' };
    if (!validRemoteId(d.remoteId)) return { error: 'a decision names no valid source id' };
    if (seen.has(d.remoteId as string)) return { error: 'two decisions for one source id' };
    seen.add(d.remoteId as string);
    if (typeof d.review !== 'string' || !/^[0-9a-f]{64}$/.test(d.review)) return { error: 'a decision has no review digest' };
    if (!['create', 'link', 'rename', 'skip'].includes(String(d.action))) return { error: 'unknown decision' };
    const action = d.action as Decision;
    if (action === 'link') { if (typeof d.localId !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(d.localId)) return { error: 'link needs the local business' }; }
    else if (d.localId !== undefined && d.localId !== null) return { error: 'only link names a local business' };
    ok.push({ remoteId: d.remoteId as string, review: d.review, action, localId: action === 'link' ? (d.localId as string) : null });
  }
  return { ok };
}

/** The next scheduled preview, or null when off. */
export function nextPreviewAt(everyHours: number, from: Date, scale = 1): Date | null {
  if (!PREVIEW_EVERY_HOURS.includes(everyHours as (typeof PREVIEW_EVERY_HOURS)[number]) || everyHours === 0) return null;
  return new Date(from.getTime() + Math.max(1000, everyHours * 3600_000 * scale));
}

/** Audit metadata may carry ids and counts; a field that could hold a company name is refused here (belt and braces). */
const NAMEISH = /name|label|title/i;
export function auditSafe(meta: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(meta)) if (!NAMEISH.test(k)) out[k] = v;
  return out;
}

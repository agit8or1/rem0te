/**
 * Rules of the Agit8or Connect items that are local to this host (0.287,
 * §294, R11): the kill switch, scheduled key rotation, recorded directory
 * conflicts, asset links and the connection's diagnostics. Pure functions,
 * so unit-connect-local.mjs proves them without a database.
 *
 * The owner's Connect rules hold throughout: nothing here synchronizes a
 * password, agent secret, local administrator password, private key, API
 * token or remote-session credential (no field below can name one); nothing
 * is merged by name; nothing is deleted because a connection stopped or
 * disconnected; no inbound message starts anything on a computer.
 */

// ── conflicts ───────────────────────────────────────────────────────────────

/** The one profile whose fields are reconciled here, and the fields it carries (customer-directory/1: id and name). */
export const CONFLICT_PROFILE = 'customer-directory/1';
export const CONFLICT_FIELDS: readonly string[] = Object.freeze(['name']);
export type ConflictResolution = 'keep_local' | 'take_remote';
export const RESOLUTIONS: readonly ConflictResolution[] = Object.freeze(['keep_local', 'take_remote'] as const);

/** A field or basis word that could name a credential. None of the lists here may ever match it (§294). */
export const CREDENTIAL_WORD = /pass(word|wd|phrase)?|secret|token|credential|private.?key|api.?key|laps|escrow|session|otp|pin\b/i;

/** The console's resolution word, with K3's `source` kept as a synonym of take_remote. */
export function resolutionOf(v: unknown): ConflictResolution | null {
  if (v === 'source' || v === 'take_remote') return 'take_remote';
  if (v === 'keep_local') return 'keep_local';
  return null;
}

/** A field a conflict may be recorded for: only what the contract carries, never a credential. */
export function conflictField(f: unknown): string | null {
  return typeof f === 'string' && CONFLICT_FIELDS.includes(f) && !CREDENTIAL_WORD.test(f) ? f : null;
}

/** A value as stored on a conflict row: the contract's own limit (200 characters), never more. */
export const conflictValue = (v: string | null | undefined): string | null => (typeof v === 'string' ? [...v].slice(0, 200).join('') : null);

export interface OpenConflict { id: string; remoteId: string; field: string; review: string }
export interface SeenRow { remoteId: string; state: string; review: string }

/**
 * What a preview's rows do to the recorded conflicts of one connection:
 * a row in conflict that has no open record → `insert`; with an open record
 * of another review (it changed again) → `supersede` that and `insert`; with
 * the same review → `touch`; an open record whose row is present and no
 * longer in conflict → `clear`. A row absent from the preview changes nothing
 * (absence is never a decision). Never a resolution: only a person resolves.
 */
export function reconcileConflicts(open: OpenConflict[], rows: SeenRow[]): { insert: SeenRow[]; supersede: string[]; touch: string[]; clear: string[] } {
  const byRemote = new Map(open.filter((o) => o.field === 'name').map((o) => [o.remoteId, o]));
  const insert: SeenRow[] = []; const supersede: string[] = []; const touch: string[] = []; const clear: string[] = [];
  for (const r of rows) {
    const o = byRemote.get(r.remoteId);
    if (r.state === 'conflict') {
      if (!o) insert.push(r);
      else if (o.review === r.review) touch.push(o.id);
      else { supersede.push(o.id); insert.push(r); }
    } else if (o) clear.push(o.id);
  }
  return { insert, supersede, touch, clear };
}

// ── asset links ─────────────────────────────────────────────────────────────

/** A strong identifier on its own may suggest a link; the weak ones only support a strong one (never hostname or IP alone). */
export const ASSET_STRONG_BASIS: readonly string[] = Object.freeze(['serial', 'endpoint_ref', 'management_id']);
export const ASSET_WEAK_BASIS: readonly string[] = Object.freeze(['hostname', 'ip', 'mac']);
export type AssetLinkStatus = 'suggested' | 'confirmed' | 'dismissed' | 'unlinked';

/** Placeholder serials that identify nothing (the warranty module's rule, kept here so the policy stays pure). */
const PLACEHOLDER_SERIAL = /^(0+|1234567890?|none|n\/?a|default( string)?|to be filled by o\.?e\.?m\.?|system serial number|not (applicable|specified)|0123456789abcdef|chassis serial number|\.+|-+)$/i;
const cleanSerial = (s: unknown): string | null => {
  if (typeof s !== 'string') return null;
  const v = s.trim().replace(/\s+/g, ' ');
  return v.length >= 4 && v.length <= 64 && !PLACEHOLDER_SERIAL.test(v) ? v.toUpperCase() : null;
};
const norm = (s: unknown): string | null => (typeof s === 'string' && s.trim() ? s.trim().toLowerCase() : null);

export interface LocalAsset { endpointId: string; serialNumber?: string | null; managementId?: string | null; hostname?: string | null; ips?: string[]; macs?: string[] }
export interface HubAsset { assetId: string; endpointRef?: string | null; serialNumber?: string | null; managementId?: string | null; hostname?: string | null; ips?: string[]; macs?: string[] }

/**
 * The basis on which a hub asset could be suggested for a computer here, or
 * null: a suggestion needs at least one strong identifier that matches
 * exactly (the hub naming this computer's id, a real serial number, or the
 * management id); a matching hostname, address or MAC is recorded beside it
 * and never enough on its own. A strong identifier that DISAGREES (another
 * serial, another endpoint id) refuses the suggestion whatever else matches.
 */
export function assetSuggestionBasis(local: LocalAsset, hub: HubAsset): string[] | null {
  const strong: string[] = [];
  if (hub.endpointRef) { if (hub.endpointRef !== local.endpointId) return null; strong.push('endpoint_ref'); }
  const ls = cleanSerial(local.serialNumber), hs = cleanSerial(hub.serialNumber);
  if (ls && hs) { if (ls !== hs) return null; strong.push('serial'); }
  const lm = norm(local.managementId), hm = norm(hub.managementId);
  if (lm && hm) { if (lm !== hm) return null; strong.push('management_id'); }
  if (!strong.length) return null;
  const weak: string[] = [];
  if (norm(local.hostname) && norm(local.hostname) === norm(hub.hostname)) weak.push('hostname');
  if ((local.ips ?? []).some((a) => (hub.ips ?? []).includes(a))) weak.push('ip');
  if ((local.macs ?? []).map(norm).some((a) => a && (hub.macs ?? []).map(norm).includes(a))) weak.push('mac');
  return [...strong, ...weak];
}

/** The database's rule, said once for the service: a basis of known words with a strong one in it. */
export function basisAcceptable(basis: unknown): basis is string[] {
  return Array.isArray(basis) && basis.length > 0 && basis.every((b) => typeof b === 'string' && (ASSET_STRONG_BASIS.includes(b) || ASSET_WEAK_BASIS.includes(b)))
    && basis.some((b) => ASSET_STRONG_BASIS.includes(b as string));
}

/** What a person may do to an asset link in each state (nothing becomes confirmed without one). */
export function assetTransition(from: AssetLinkStatus, action: 'confirm' | 'dismiss' | 'unlink'): AssetLinkStatus | null {
  if (action === 'confirm' && from === 'suggested') return 'confirmed';
  if (action === 'dismiss' && from === 'suggested') return 'dismissed';
  if (action === 'unlink' && from === 'confirmed') return 'unlinked';
  return null;
}

// ── scheduled rotation ──────────────────────────────────────────────────────

/** A reminder is due this many days before nextRotationAt; an automatic attempt that fails waits a day. */
export const ROTATION_REMIND_DAYS = 14;
export const ROTATION_RETRY_MS = 24 * 3600_000;
export type RotationState = 'ok' | 'due_soon' | 'overdue' | 'unscheduled';

export function rotationState(nextRotationAt: Date | null, now = new Date()): RotationState {
  if (!nextRotationAt) return 'unscheduled';
  const left = nextRotationAt.getTime() - now.getTime();
  if (left <= 0) return 'overdue';
  return left <= ROTATION_REMIND_DAYS * 86400_000 ? 'due_soon' : 'ok';
}

/** One reminder per rotation cycle: due once nextRotationAt is near and no reminder was sent since this cycle began. */
export function reminderDue(c: { nextRotationAt: Date | null; rotationRemindedAt: Date | null; state: string }, now = new Date()): boolean {
  if (c.state !== 'active' || !c.nextRotationAt) return false;
  if (rotationState(c.nextRotationAt, now) === 'ok') return false;
  const cycleStart = new Date(c.nextRotationAt.getTime() - ROTATION_REMIND_DAYS * 86400_000);
  return !c.rotationRemindedAt || c.rotationRemindedAt < cycleStart;
}

/** An automatic rotation is attempted for an active, auto-rotating connection past its date, at most once a day. */
export function autoRotationDue(c: { nextRotationAt: Date | null; rotationAttemptAt: Date | null; autoRotate: boolean; state: string }, now = new Date()): boolean {
  if (c.state !== 'active' || !c.autoRotate || !c.nextRotationAt) return false;
  if (c.nextRotationAt.getTime() > now.getTime()) return false;
  return !c.rotationAttemptAt || c.rotationAttemptAt.getTime() <= now.getTime();
}

// ── the kill switch ─────────────────────────────────────────────────────────

/** An optional reason: plain text, at most 200 characters, no control characters. */
export function killReason(v: unknown): string | null | undefined {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string') return undefined;
  const s = v.trim();
  // eslint-disable-next-line no-control-regex -- control characters are exactly what this refuses
  if (s.length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(s)) return undefined;
  return s || null;
}

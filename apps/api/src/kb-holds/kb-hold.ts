/**
 * KB holds (0.169, patch.kb-hold, §159): "do not install KB5034441 on these
 * computers until a date", with a reason.
 *
 * Pure: one import (`KB_RE`, itself from an import-free module) and no clock
 * but the one passed in.
 *
 * A hold is the portal's, like a blackout (§111). The approval signer and the
 * agent know nothing of it, and nothing about a hold widens anything:
 *   - `createPlan` refuses an update install that names a held KB for a held
 *     computer (`KB_HELD`) before the signer is asked;
 *   - the patch policy sweep (which also runs every company-wide and
 *     assignable revision, §63) leaves a held KB out of the deployment it
 *     starts, and leaves a held computer out of a ring whose deployment
 *     already names a KB held for it;
 *   - it never touches the signed `allow` filter: that is part of the
 *     policy's signed document, and a narrower one would be refused by the
 *     signer as a different policy.
 * A plan already signed and handed to a computer runs as signed.
 *
 * Scope: one computer, a device group, a site, or a customer (every computer
 * of it). Never another business: the scope's target is checked to be the
 * hold's own customer's, here, in the service and by 0150's trigger.
 */
import { KB_RE } from '../patching/references';

export { KB_RE };
export const HOLD_SCOPES = ['endpoint', 'group', 'site', 'customer'] as const;
export type HoldScope = (typeof HOLD_SCOPES)[number];
/** How a hold ended. `revoked` names a person; `expired` is the sweep's. */
export const HOLD_END_REASONS = ['revoked', 'expired'] as const;
export type HoldEndReason = (typeof HOLD_END_REASONS)[number];
export const REASON_MIN = 3;
export const REASON_MAX = 500;
export const EXPIRY_MIN_DAYS = 1;
export const EXPIRY_MAX_DAYS = 90;
/** Holds that have not ended, per customer. */
export const MAX_OPEN_PER_CUSTOMER = 200;
const DAY = 86_400_000;

/** Printable text, no control or bidi characters. */
const TEXT_RE = /^[^\p{Cc}\p{Cf}\u2028\u2029]+$/u;
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

export interface HoldInput { businessId: string; scope: HoldScope; targetId: string | null; kb: string; reason: string; expiresInDays: number }

/** A new hold, checked: the input, or the refusal. Nothing is repaired except surrounding spaces and the KB's case. */
export function parseKbHold(raw: unknown): { ok: true; value: HoldInput } | { ok: false; code: string; message: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return bad('BAD_KB_HOLD', 'A hold is { businessId, scope, targetId, kb, reason, expiresInDays }.');
  const r = raw as Record<string, unknown>;
  const keys = Object.keys(r).sort().join(',');
  if (keys !== 'businessId,expiresInDays,kb,reason,scope,targetId') return bad('BAD_KB_HOLD', 'A hold is { businessId, scope, targetId, kb, reason, expiresInDays }.');
  if (typeof r.businessId !== 'string' || !ID_RE.test(r.businessId)) return bad('BAD_KB_HOLD', 'businessId is a customer id.');
  if (typeof r.scope !== 'string' || !(HOLD_SCOPES as readonly string[]).includes(r.scope)) return bad('BAD_KB_HOLD_SCOPE', `scope is one of ${HOLD_SCOPES.join(', ')}.`);
  const scope = r.scope as HoldScope;
  let targetId: string | null = null;
  if (scope === 'customer') {
    if (r.targetId !== null) return bad('BAD_KB_HOLD_SCOPE', 'A customer-wide hold names no target (targetId: null).');
  } else {
    if (typeof r.targetId !== 'string' || !ID_RE.test(r.targetId)) return bad('BAD_KB_HOLD_SCOPE', `A ${scope === 'endpoint' ? 'device' : scope} hold names its ${scope === 'endpoint' ? 'device' : scope} (targetId).`);
    targetId = r.targetId;
  }
  const kb = typeof r.kb === 'string' ? r.kb.trim().toUpperCase() : '';
  if (!KB_RE.test(kb)) return bad('BAD_KB', 'Give the KB number as KB followed by 4 to 10 digits, for example KB5034441.');
  const reason = typeof r.reason === 'string' ? r.reason.trim() : '';
  if (reason.length < REASON_MIN || reason.length > REASON_MAX || !TEXT_RE.test(reason)) return bad('BAD_KB_HOLD_REASON', `Give a reason of ${REASON_MIN} to ${REASON_MAX} printable characters.`);
  const d = r.expiresInDays;
  if (typeof d !== 'number' || !Number.isInteger(d) || d < EXPIRY_MIN_DAYS || d > EXPIRY_MAX_DAYS) return bad('BAD_KB_HOLD_EXPIRY', `A hold expires after ${EXPIRY_MIN_DAYS} to ${EXPIRY_MAX_DAYS} whole days.`);
  return { ok: true, value: { businessId: r.businessId, scope, targetId, kb, reason, expiresInDays: d } };
}

/** When a hold made at `now` for `days` expires. */
export const expiryFor = (now: Date, days: number) => new Date(now.getTime() + days * DAY);

export interface HoldRow { id: string; customerId: string; scope: string; endpointId: string | null; groupId: string | null; siteId: string | null; kb: string; expiresAt: Date; endedAt: Date | null }
export interface HoldComputer { id: string; customerId: string | null; siteId: string | null; groups: ReadonlySet<string> }

/** In force at `at`: not ended, not yet expired. */
export function holdInForce(h: Pick<HoldRow, 'expiresAt' | 'endedAt'>, at: Date): boolean {
  return !h.endedAt && at.getTime() < h.expiresAt.getTime();
}

/** Does this hold cover this computer? Never across businesses, whatever the row says. */
export function holdCovers(h: HoldRow, c: HoldComputer): boolean {
  if (!c.customerId || h.customerId !== c.customerId) return false;
  switch (h.scope) {
    case 'endpoint': return h.endpointId === c.id;
    case 'group': return !!h.groupId && c.groups.has(h.groupId);
    case 'site': return !!h.siteId && h.siteId === c.siteId;
    case 'customer': return true;
    default: return false; // an unknown scope covers nothing; 0150's CHECK refuses one anyway
  }
}

/** The KBs held for one computer at `at`, each with the hold that ends last. */
export function heldKbs<T extends HoldRow>(holds: readonly T[], c: HoldComputer, at: Date): Map<string, T> {
  const out = new Map<string, T>();
  for (const h of holds) {
    if (!holdInForce(h, at) || !holdCovers(h, c)) continue;
    const cur = out.get(h.kb);
    if (!cur || h.expiresAt.getTime() > cur.expiresAt.getTime()) out.set(h.kb, h);
  }
  return out;
}

/**
 * The named updates of a plan that would install a held KB on this computer.
 * A plan names updates by id; the KB comes from the computer's own last scan
 * (its offered list) or, failing that, from the deployment's record of the
 * update. An update with no KB known on either side is not held: a hold is
 * by KB number, and the KB is what the person typed.
 */
export function heldInPlan(
  named: readonly { updateId: string; revision: number }[],
  kbOf: (u: { updateId: string; revision: number }) => string | null,
  held: ReadonlyMap<string, { id: string; expiresAt: Date }>,
): { updateId: string; revision: number; kb: string; holdId: string; expiresAt: Date }[] {
  const out: { updateId: string; revision: number; kb: string; holdId: string; expiresAt: Date }[] = [];
  for (const u of named) {
    const kb = kbOf(u);
    const h = kb ? held.get(kb) : undefined;
    if (kb && h) out.push({ updateId: u.updateId, revision: u.revision, kb, holdId: h.id, expiresAt: h.expiresAt });
  }
  return out;
}

/**
 * The patch policy sweep's choice: the updates for a new deployment with every
 * KB held on any of the policy's computers left out. One ring plan names one
 * list of updates for every computer in it, so a KB held on one computer
 * waits for all of the policy's computers this window: a hold only ever
 * holds more, never less.
 */
export function withoutHeldKbs<U extends { kb?: string | null }>(updates: readonly U[], heldAnywhere: ReadonlySet<string>): { keep: U[]; held: string[] } {
  const keep: U[] = [];
  const held = new Set<string>();
  for (const u of updates) {
    if (u.kb && heldAnywhere.has(u.kb)) held.add(u.kb);
    else keep.push(u);
  }
  return { keep, held: [...held].sort() };
}

/** The hold's state at `at`, in one word, as the console shows it. */
export function holdState(h: Pick<HoldRow, 'expiresAt' | 'endedAt'> & { endReason?: string | null }, at: Date): 'in_force' | 'expired' | 'revoked' {
  if (h.endedAt) return h.endReason === 'revoked' ? 'revoked' : 'expired';
  return at.getTime() < h.expiresAt.getTime() ? 'in_force' : 'expired';
}

function bad(code: string, message: string) { return { ok: false as const, code, message }; }

/**
 * The remote access policy (0.162, §153; docs/connecting.md "Remote access
 * policy"): may a Connect or a reveal hand out a computer's PERMANENT RustDesk
 * password?
 *
 * Owner decision of 2026-12-09: prefer verified one-time access (Managed
 * Secure Access, a computer that is managed and verified). The permanent
 * password is a fallback, allowed only where a policy explicitly allows it:
 *
 *   - no policy that applies          → off (DEFAULT_FALLBACK);
 *   - a policy on this server (global), on the business, or on one site;
 *   - the most specific one wins: site > business > global, decided by the
 *     0.35 precedence code (group-policy/precedence.ts), never row order.
 *
 * Migration 0147 wrote `allowed` for every business that existed, so nothing
 * that worked before stops working. A business created afterwards starts with
 * no policy, so off, unless a Platform Admin set a global one.
 *
 * Who it binds: everyone who could be handed the permanent password —
 * Business Owners, Business Users, custom technician assignments and Platform
 * Admins alike. There is no bypass. A Platform Admin who needs the password
 * changes the policy, which is explicit, audited and (allowing it) asks to
 * confirm it is them. Preset technicians are never handed it either way.
 *
 * With the fallback off, a Connect still opens RustDesk, without the password.
 * A device installed by Rem0te accepts only its permanent password
 * (verification-method use-permanent-password), so that session signs in
 * only if someone types a password they already know: in practice, off means
 * Legacy Connect does not work there. GET :id/password is refused.
 *
 * A row may leave the fallback null (0.194): it then sets only rotate-after-use
 * (rotate-after-use.ts), and the fallback comes from the next level up.
 *
 * Pure: it imports only the precedence code (itself import-free) and reads no
 * clock, environment or database.
 */
import { applies, resolve, type PolicyScope } from '../group-policy/precedence';

export const FALLBACK_SCOPES = ['global', 'business', 'site'] as const;
export type FallbackScope = (typeof FALLBACK_SCOPES)[number];
export const FALLBACK_VALUES = ['allowed', 'off'] as const;
export type FallbackValue = (typeof FALLBACK_VALUES)[number];

/** No policy applies: the permanent password is not handed out. */
export const DEFAULT_FALLBACK: FallbackValue = 'off';

export interface FallbackRow {
  id: string;
  scope: string;
  customerId: string | null;
  siteId: string | null;
  /** Null (0.194): this row sets only rotate-after-use; the fallback comes from the next level up. */
  passwordFallback: string | null;
}

export interface FallbackDecision {
  value: FallbackValue;
  /** Where the value came from: the winning policy's scope, or the default. */
  source: FallbackScope | 'default';
  policyId: string | null;
  text: string;
}

export const isFallbackScope = (v: unknown): v is FallbackScope => typeof v === 'string' && (FALLBACK_SCOPES as readonly string[]).includes(v);
export const isFallbackValue = (v: unknown): v is FallbackValue => typeof v === 'string' && (FALLBACK_VALUES as readonly string[]).includes(v);

const SOURCE_WORDS: Record<FallbackScope | 'default', string> = {
  global: 'the server-wide remote access policy',
  business: "this customer's remote access policy",
  site: "this site's remote access policy",
  default: 'the default (no remote access policy applies)',
};

/**
 * The policy that governs one computer. A row whose scope or value is not in
 * the closed lists (written around 0147's CHECKs) never allows anything: an
 * unknown scope applies nowhere, and an unknown value counts as off.
 */
export function effectiveFallback(rows: readonly FallbackRow[], ep: { id: string; customerId: string | null; siteId: string | null }): FallbackDecision {
  const applicable = rows.filter((r) => r.passwordFallback !== null && isFallbackScope(r.scope)
    && applies({ scope: r.scope as PolicyScope, customerId: r.customerId, siteId: r.siteId }, { ...ep, groupIds: [] }));
  const { winner } = resolve(applicable.map((r) => ({ ...r, scope: r.scope as PolicyScope })));
  if (!winner) return { value: DEFAULT_FALLBACK, source: 'default', policyId: null, text: fallbackText(DEFAULT_FALLBACK, 'default') };
  const source = winner.scope as FallbackScope;
  const value: FallbackValue = winner.passwordFallback === 'allowed' ? 'allowed' : 'off';
  return { value, source, policyId: winner.id, text: fallbackText(value, source) };
}

export function fallbackText(value: FallbackValue, source: FallbackScope | 'default'): string {
  return value === 'allowed'
    ? `The permanent RustDesk password may be handed out, by ${SOURCE_WORDS[source]}. Every release is audited first.`
    : `The permanent RustDesk password is not handed out, by ${SOURCE_WORDS[source]}. Connect opens RustDesk without it, and a device installed by Rem0te signs in only with a password someone already knows.`;
}

/** Setting a policy to `allowed` hands the password out more widely: it asks to confirm it is you. */
export const setAsks = (after: FallbackValue): boolean => after === 'allowed';
/**
 * Removing a policy that is not `allowed` may let a wider one allow it: it
 * asks. Removing an `allowed` one never does, and neither does removing one
 * that left the fallback to the next level up (null, 0.194).
 */
export const removeAsks = (removed: string | null): boolean => removed !== null && removed !== 'allowed';

/** Refusal text for GET :id/password when the fallback is off. */
export const FALLBACK_OFF_MESSAGE = 'The remote access policy does not allow the permanent RustDesk password on this device. Use verified one-time access where it is set up, or ask an administrator to allow the fallback for this device.';

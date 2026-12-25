/**
 * 0.235 (§229, sec.live-session-policy-narrowing): does a live Managed Secure
 * Access session still fit the launch policy? Pure: the decision only.
 *
 * MsaSessionService.recheckLiveTerms asks AccessPolicyService.evaluateLaunch
 * again, for the session's technician as they are now, with the launch mode
 * the grant was issued for, exactly as Connect asks it; when that says yes,
 * managedGrantTerms (connect-terms.ts) turns it into the terms a fresh
 * Connect would sign. This compares the two.
 *
 * A session exceeds the policy when a fresh launch would be refused, or would
 * get narrower terms: control where it would now be view, a permission
 * (clipboard, file transfer, audio, tunnel, restart) it would now be denied,
 * no consent where consent would now be required, or a longer session limit
 * than it would now get. A signed grant cannot be narrowed in place (the
 * agent applies the terms it verified, and nothing re-signs a live one), so
 * an exceeding session is revoked, never downgraded.
 *
 * Three refusals are left alone, because they are not about the session's
 * terms and each has its own path:
 *   - identity_paused: an abuse pause stops new privileged work; it has never
 *     ended a live session (sec.abuse-pause-live-sessions);
 *   - contained: a remote pause revokes every live grant at the computer's
 *     next poll already (MsaGrantService.poll, reason `pause`);
 *   - outside_technician_assignment: reach, whose loss AccessRevokedEvent
 *     carries and MsaSessionService.revokeForLostAccess decides (§201), with
 *     its own rule that a schedule hour is not a loss.
 */
import type { GrantTerms } from './connect-terms';

export const RECHECK_LEFT_ALONE = ['identity_paused', 'contained', 'outside_technician_assignment'] as const;

export interface LiveGrantTerms {
  mode: string;
  permissions: unknown;
  consent: string;
  maxMinutes: number;
}

export type FreshLaunch = { ok: true; terms: GrantTerms } | { ok: false; reason: string };

export type LiveVerdict =
  | { exceeds: true; why: string[] }
  | { exceeds: false; leftAlone: string | null };

/** The terms the live grant holds that a fresh one would not. Empty: it fits. */
export function termsExceeded(live: LiveGrantTerms, fresh: GrantTerms): string[] {
  const out: string[] = [];
  if (live.mode === 'control' && fresh.mode !== 'control') out.push(`mode: control → ${fresh.mode}`);
  const held = (live.permissions && typeof live.permissions === 'object' ? live.permissions : {}) as Record<string, unknown>;
  for (const k of Object.keys(fresh.permissions) as (keyof GrantTerms['permissions'])[]) {
    if (held[k] === true && fresh.permissions[k] !== true) out.push(`${k}: allowed → off`);
  }
  // A permission the grant holds that the terms no longer even name is above them too.
  for (const k of Object.keys(held)) {
    if (held[k] === true && !(k in fresh.permissions)) out.push(`${k}: allowed → off`);
  }
  if (live.consent !== 'required' && fresh.consent === 'required') out.push('consent: not required → required');
  if (live.maxMinutes > fresh.maxMinutes) out.push(`maxMinutes: ${live.maxMinutes} → ${fresh.maxMinutes}`);
  return out;
}

export function liveTermsVerdict(live: LiveGrantTerms, fresh: FreshLaunch): LiveVerdict {
  if (!fresh.ok) {
    if ((RECHECK_LEFT_ALONE as readonly string[]).includes(fresh.reason)) return { exceeds: false, leftAlone: fresh.reason };
    return { exceeds: true, why: [`launch refused: ${fresh.reason}`] };
  }
  const why = termsExceeded(live, fresh.terms);
  return why.length ? { exceeds: true, why } : { exceeds: false, leftAlone: null };
}

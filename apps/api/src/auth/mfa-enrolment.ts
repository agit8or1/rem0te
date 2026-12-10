/**
 * Enrolling an authenticator at sign-in (0.178, §168, roadmap
 * `sec.mfa-enrol-at-sign-in`).
 *
 * Pure: it imports nothing and reads no clock, environment or database. The
 * service (`auth.service.ts`) signs the token and does the writes.
 *
 * The rule in words (docs/access-control.md "Requiring multi-factor"):
 *
 *   - a sign-in that did not itself pass a second factor (a password, or SSO
 *     below the passkey level), in a tenant that requires multi-factor, for
 *     an account with no active authenticator, gets an enrolment token and
 *     nothing else. Before 0.178 it got a pre-MFA token for a code it could
 *     not have, and could not sign in at all;
 *   - the enrolment token is not a session and not a pre-MFA token: it is
 *     signed under its own derived key, carries `partial: true` (which
 *     JwtStrategy refuses) and `purpose: 'mfa-enrol'`, lives ten minutes, and
 *     opens only the three /auth/mfa/enrol routes;
 *   - only a verified first code turns the authenticator on, and only then is
 *     a full session issued;
 *   - a break-glass account is refused: it must already hold a passkey and an
 *     authenticator (0.59), so a missing one is never set up by whoever has
 *     its password. A Platform Admin is not refused, because the tenant's
 *     requirement applies to them too and refusing would lock the platform
 *     out with no way back; the enrolment is audited like anyone's.
 */

/** The token's `purpose`; nothing else carries it. */
export const ENROL_PURPOSE = 'mfa-enrol';

/** The cookie that carries it, as the pre-MFA token's does. */
export const ENROL_COOKIE = 'partial_token';

export type EnrolmentDecision = 'none' | 'enrol' | 'refused';

export interface EnrolmentFacts {
  /** This sign-in passed a second factor itself (a user-verified passkey, SSO at the passkey level, an enrolment). */
  mfaSatisfied: boolean;
  /** The account has an active authenticator. */
  hasTotp: boolean;
  /** Its tenant requires multi-factor. */
  requireMfa: boolean;
  breakGlass: boolean;
}

/**
 * What a sign-in that verified its first factor does next: `none` (a session,
 * or the ordinary pre-MFA code step), `enrol`, or `refused`.
 */
export function enrolmentAtSignIn(f: EnrolmentFacts): EnrolmentDecision {
  if (f.mfaSatisfied || f.hasTotp || !f.requireMfa) return 'none';
  return f.breakGlass ? 'refused' : 'enrol';
}

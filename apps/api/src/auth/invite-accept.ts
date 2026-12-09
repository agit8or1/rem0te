/**
 * Accepting an invitation (0.166, §157, roadmap `in.invite-accept-flow`).
 *
 * Pure: it imports only `node:crypto` and reads no clock, environment or
 * database. The service (`invite-accept.service.ts`) does the one conditional
 * consume and the writes; every decision it makes from what it read is here,
 * so the unit test covers each one without a database.
 *
 * The rules in words (docs/user-management.md "Accepting an invitation"):
 *
 *   - the link carries a 64-hex token; only its SHA-256 is stored (0149);
 *   - an invitation is consumed once, unexpired, by one conditional UPDATE
 *     with nothing read first. A token that is unknown, used or expired gets
 *     one answer, `INVITE_NOT_VALID`, so the route says nothing about which;
 *   - the password must meet the existing policy (12 to 256 characters, the
 *     same as change-password and an admin's reset) and is checked before the
 *     invitation is touched, so a refused password never uses it up; a
 *     tenant minimum above 12 is checked after, and puts the invitation back;
 *   - a person whose membership was removed, disabled or whose business was
 *     archived, and a suspended or deleted-and-not-re-added account, is
 *     refused, and the invitation stays used;
 *   - an account that already signs in (status ACTIVE: someone the console
 *     added who already had a Rem0te account, e.g. a Platform Admin with no
 *     membership) keeps its password and its second factor. The invitation is
 *     used and nothing about the account changes: the invitation's holder is
 *     whoever was handed the link, which for a console invite is the inviter,
 *     so it must never be able to set an existing account's password;
 *   - a new or re-added person (INVITED, or DELETED and added again) sets
 *     their first password. When the business's tenant requires multi-factor
 *     and they have no authenticator, they are sent straight to enrolment.
 */
import { createHash } from 'node:crypto';

/** What the link carries: `randomBytes(32).toString('hex')`, before and after 0.166. */
export const INVITE_TOKEN_RE = /^[0-9a-f]{64}$/;

/** The password policy every other password path applies (auth.service, users.service). */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 256;

/** How long an invitation lasts (businesses.service: createMember and resetUserAccess). */
export const INVITE_DAYS = 7;

/** How long the enrolment ticket that follows an MFA-required acceptance lasts. */
export const ENROL_TICKET_MINUTES = 15;

/** The stored form of a token. Postgres computes the same in 0149. */
export function inviteTokenHash(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export function tokenProblem(token: unknown): string | null {
  return typeof token === 'string' && INVITE_TOKEN_RE.test(token) ? null : 'INVITE_NOT_VALID';
}

export function passwordProblem(password: unknown): string | null {
  if (typeof password !== 'string') return 'PASSWORD_POLICY';
  if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) return 'PASSWORD_POLICY';
  return null;
}

/**
 * The tenant's own minimum (`TenantSettings.passwordMinLength`, set on the
 * Settings page) when it asks for more than the floor. Read after the consume,
 * because the tenant is the invitation's; a refusal here puts the invitation
 * back, unused. Mixed case and special characters are settings no password
 * path enforces yet (roadmap `sec.tenant-password-policy`), so neither does
 * this one.
 */
export function tenantMinLength(setting: number | null | undefined): number {
  const n = typeof setting === 'number' && Number.isInteger(setting) ? setting : PASSWORD_MIN;
  return Math.min(PASSWORD_MAX, Math.max(PASSWORD_MIN, n));
}

export function tenantPasswordProblem(password: string, setting: number | null | undefined): string | null {
  return password.length < tenantMinLength(setting) ? 'PASSWORD_POLICY' : null;
}

export type InviteRefusal =
  | 'INVITE_ACCOUNT_GONE'
  | 'INVITE_ACCOUNT_INACTIVE'
  | 'INVITE_MEMBERSHIP_INACTIVE'
  | 'INVITE_BUSINESS_INACTIVE';

export type InviteDecision =
  | { kind: 'set_password' }
  | { kind: 'existing_account' }
  | { kind: 'refused'; code: InviteRefusal };

export interface InviteFacts {
  /** The account the invitation's email names, or null when there is none. */
  user: { status: string } | null;
  /** That account's membership in the invitation's tenant, or null. */
  membership: { isActive: boolean; businessActive: boolean | null } | null;
}

/** What an accepted (consumed) invitation does, from what was read after it. */
export function inviteDecision(f: InviteFacts): InviteDecision {
  if (!f.user) return { kind: 'refused', code: 'INVITE_ACCOUNT_GONE' };
  if (f.user.status === 'SUSPENDED') return { kind: 'refused', code: 'INVITE_ACCOUNT_INACTIVE' };
  if (!f.membership || !f.membership.isActive) return { kind: 'refused', code: 'INVITE_MEMBERSHIP_INACTIVE' };
  if (f.membership.businessActive === false) return { kind: 'refused', code: 'INVITE_BUSINESS_INACTIVE' };
  if (f.user.status === 'ACTIVE') return { kind: 'existing_account' };
  if (f.user.status === 'INVITED' || f.user.status === 'DELETED') return { kind: 'set_password' };
  return { kind: 'refused', code: 'INVITE_ACCOUNT_INACTIVE' };
}

/** Whether a person who just set a password goes straight to authenticator enrolment. */
export function needsEnrolment(requireMfa: boolean, hasActiveTotp: boolean): boolean {
  return requireMfa && !hasActiveTotp;
}

/** The words for every refusal the route can give. */
export const INVITE_MESSAGES: Record<string, string> = {
  INVITE_NOT_VALID: 'This invitation link is not valid: it has expired, has already been used, or was replaced by a newer one. Ask whoever invited you for a new link.',
  PASSWORD_POLICY: `Choose a password of ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.`,
  INVITE_ACCOUNT_GONE: 'The account this invitation was for no longer exists. Ask whoever invited you to add you again.',
  INVITE_ACCOUNT_INACTIVE: 'The account this invitation was for is suspended. Ask whoever invited you.',
  INVITE_MEMBERSHIP_INACTIVE: 'You were removed from this business, or your access was turned off, after the invitation was sent. Ask whoever invited you.',
  INVITE_BUSINESS_INACTIVE: 'The business this invitation was for is archived. Ask whoever invited you.',
};

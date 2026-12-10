/**
 * The password rule (0.178, §168, roadmap `sec.tenant-password-policy`).
 *
 * Pure: it imports nothing and reads no clock, environment or database.
 * `apps/web/lib/password-policy.ts` is a byte-identical copy, so the forms
 * describe exactly the rule the API applies.
 *
 * Every path that sets a person's password asks this module, and only this
 * module, whether the password may be used: change-password, an admin's
 * reset, registration and accepting an invitation (§168 checks each one).
 * The recovery CLI sets no password.
 *
 * The rule in words (docs/access-control.md "Password rules"):
 *
 *   - a fixed floor of 12 characters and a ceiling of 256, whatever a tenant
 *     says. A tenant's minimum below 12 is read as 12, never lower;
 *   - the tenant's own settings (`TenantSettings.passwordMinLength`,
 *     `passwordRequireMixed`, `passwordRequireSpecial`, set on Settings →
 *     Security policy) on top of the floor;
 *   - "mixed" is at least one lower-case and one upper-case letter, in any
 *     alphabet; "special" is at least one character that is neither a letter
 *     nor a digit (a space counts);
 *   - with no settings row, only the floor applies. A password is refused,
 *     never trimmed or changed.
 */

/** The fixed floor and ceiling. No setting goes below or above them. */
export const PASSWORD_FLOOR = 12;
export const PASSWORD_MAX = 256;

export interface PasswordPolicy {
  minLength: number;
  requireMixed: boolean;
  requireSpecial: boolean;
}

/** What applies with no tenant settings: the floor alone. */
export const FLOOR_POLICY: PasswordPolicy = Object.freeze({ minLength: PASSWORD_FLOOR, requireMixed: false, requireSpecial: false });

/** The rules a password can break, in the order they are named. */
export const PASSWORD_RULES = ['length', 'mixed', 'special'] as const;
export type PasswordRule = (typeof PASSWORD_RULES)[number];

export interface PasswordSettings {
  passwordMinLength?: number | null;
  passwordRequireMixed?: boolean | null;
  passwordRequireSpecial?: boolean | null;
}

/** A tenant's minimum, clamped to the floor and ceiling; anything that is not a whole number is the floor. */
export function clampMinLength(setting: unknown): number {
  const n = typeof setting === 'number' && Number.isInteger(setting) ? setting : PASSWORD_FLOOR;
  return Math.min(PASSWORD_MAX, Math.max(PASSWORD_FLOOR, n));
}

/** The policy a tenant's settings row says, or the floor with no row. Only `true` asks for a class. */
export function policyFrom(settings: PasswordSettings | null | undefined): PasswordPolicy {
  if (!settings) return FLOOR_POLICY;
  return {
    minLength: clampMinLength(settings.passwordMinLength),
    requireMixed: settings.passwordRequireMixed === true,
    requireSpecial: settings.passwordRequireSpecial === true,
  };
}

const LOWER = /\p{Ll}/u;
const UPPER = /\p{Lu}/u;
const SPECIAL = /[^\p{L}\p{N}]/u;

/**
 * The strictest of several policies (a person in more than one tenant): the
 * longest minimum, and each class asked for when any of them asks. None is
 * the floor.
 */
export function strictestPolicy(policies: readonly PasswordPolicy[]): PasswordPolicy {
  if (!policies.length) return FLOOR_POLICY;
  return {
    minLength: Math.max(...policies.map((p) => clampMinLength(p.minLength))),
    requireMixed: policies.some((p) => p.requireMixed === true),
    requireSpecial: policies.some((p) => p.requireSpecial === true),
  };
}

/** Every rule the password breaks, in `PASSWORD_RULES` order; empty when it may be used. */
export function passwordBreaks(password: unknown, policy: PasswordPolicy): PasswordRule[] {
  if (typeof password !== 'string') return ['length'];
  const out: PasswordRule[] = [];
  const min = clampMinLength(policy.minLength);
  if (password.length < min || password.length > PASSWORD_MAX) out.push('length');
  if (policy.requireMixed === true && !(LOWER.test(password) && UPPER.test(password))) out.push('mixed');
  if (policy.requireSpecial === true && !SPECIAL.test(password)) out.push('special');
  return out;
}

/** `'PASSWORD_POLICY'` when the password breaks any rule, else null. */
export function passwordPolicyProblem(password: unknown, policy: PasswordPolicy): 'PASSWORD_POLICY' | null {
  return passwordBreaks(password, policy).length ? 'PASSWORD_POLICY' : null;
}

/** The rule in one sentence, for a form's hint and a refusal's message. */
export function describePolicy(policy: PasswordPolicy): string {
  const min = clampMinLength(policy.minLength);
  const parts = [`${min} to ${PASSWORD_MAX} characters`];
  if (policy.requireMixed === true) parts.push('upper- and lower-case letters');
  if (policy.requireSpecial === true) parts.push('a character that is not a letter or a digit');
  if (parts.length === 1) return `Use ${parts[0]}.`;
  return `Use ${parts[0]}, with ${parts.slice(1).join(' and ')}.`;
}

/** A refusal's body: the code, the sentence and the rules it broke. */
export function policyRefusal(password: unknown, policy: PasswordPolicy): { code: 'PASSWORD_POLICY'; message: string; broken: PasswordRule[] } | null {
  const broken = passwordBreaks(password, policy);
  if (!broken.length) return null;
  return { code: 'PASSWORD_POLICY', message: `This password does not meet the rule. ${describePolicy(policy)}`, broken };
}

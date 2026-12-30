/**
 * Sign-in usernames (0.323, §342–§343, `sec.username-sign-in`).
 *
 * The owner's request of 2026-12-30: sign in with a username, as ClientSt0r's
 * staff sign-in does (Django's ModelBackend: a "Username" field). Django's
 * username charset is letters, digits and `@ . + _ -`, up to 150 characters.
 * Rem0te keeps that charset, needs at least 3 characters, and stores the name
 * lowercased, so the database's unique index on "username" is case-insensitive
 * in effect: `Admin` and `admin` are the same account.
 *
 * Pure: no database, no Nest. Migration 0410 carries the same derivation in
 * SQL (`rem0te_username_base`, `rem0te_username_for`) for the backfill and for
 * any insert that names no username; unit-username.mjs holds the two to the
 * same answers and e2e-username-upgrade.mjs compares a real backfill with
 * `assignUsernames` here.
 */

export const USERNAME_MIN = 3;
export const USERNAME_MAX = 150;
/** What a person may type: Django's charset, either case. */
export const USERNAME_INPUT_RE = /^[A-Za-z0-9@.+_-]+$/;
/** What is stored (and what migration 0410's CHECK constraint allows). */
export const USERNAME_STORED_RE = /^[a-z0-9@.+_-]{3,150}$/;

/** Why a typed username is refused, or null. The sentence is shown to the person. */
export function usernameRefusal(input: unknown): string | null {
  if (typeof input !== 'string') return 'Enter a username.';
  const v = input.trim();
  if (v.length < USERNAME_MIN || v.length > USERNAME_MAX) return `A username is ${USERNAME_MIN} to ${USERNAME_MAX} characters.`;
  if (!USERNAME_INPUT_RE.test(v)) return 'A username may contain only letters, digits and @ . + _ -';
  return null;
}

/** The stored form of a valid username (trimmed, lowercased). Throws on an invalid one. */
export function normalizeUsername(input: string): string {
  const refusal = usernameRefusal(input);
  if (refusal) throw new Error(refusal);
  return input.trim().toLowerCase();
}

/** Characters outside the charset removed, then lowercased (ASCII only, so it agrees with the SQL). */
function sanitize(s: string): string {
  return s.replace(/[^A-Za-z0-9@.+_-]/g, '').toLowerCase();
}

/**
 * The username an account would get from its email, before any collision:
 * the local part, lowercased, with disallowed characters removed. A local
 * part shorter than 3 characters falls back to the whole address (which the
 * charset allows), and that to `user`. At most 150 characters.
 */
export function usernameBase(email: string): string {
  let b = sanitize(String(email ?? '').split('@')[0] ?? '');
  if (b.length < USERNAME_MIN) b = sanitize(String(email ?? ''));
  if (b.length < USERNAME_MIN) b = 'user';
  return b.slice(0, USERNAME_MAX);
}

/** The n-th candidate for a base: the base itself, then base2, base3, … cut so the whole stays within 150. */
export function usernameCandidate(base: string, n: number): string {
  if (n <= 1) return base;
  const suffix = String(n);
  return base.slice(0, USERNAME_MAX - suffix.length) + suffix;
}

/**
 * Usernames for existing accounts, as migration 0410's backfill assigns them:
 * in order of creation (then id), each gets the first candidate of its base
 * that no earlier account (and nothing in `taken`) holds. Deterministic: the
 * same rows always get the same names.
 */
export function assignUsernames(
  users: { id: string; email: string; createdAt: Date | string | number }[],
  taken: Iterable<string> = [],
): Map<string, string> {
  const used = new Set(taken);
  const out = new Map<string, string>();
  const ordered = [...users].sort((a, b) => {
    const ta = new Date(a.createdAt).getTime(), tb = new Date(b.createdAt).getTime();
    if (ta !== tb) return ta - tb;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  for (const u of ordered) {
    const base = usernameBase(u.email);
    let n = 1;
    let cand = usernameCandidate(base, n);
    while (used.has(cand)) cand = usernameCandidate(base, ++n);
    used.add(cand);
    out.set(u.id, cand);
  }
  return out;
}

/**
 * What the sign-in form's one field holds: a username or, for continuity, an
 * existing account's email. Trimmed and lowercased; usernames and emails are
 * both stored lowercased. Empty means nothing was typed.
 */
export function signInIdentifier(input: { username?: unknown; email?: unknown }): string {
  const raw = typeof input.username === 'string' && input.username.trim() ? input.username
    : typeof input.email === 'string' ? input.email : '';
  return raw.trim().toLowerCase();
}

/**
 * An argon2id hash (the API's parameters: m=65536, t=3, p=4) of 32 random
 * bytes that were thrown away. Sign-in verifies the typed password against it
 * when no account matches, so an unknown username or email costs the same
 * argon2 work as a wrong password and the two answer alike (§342). It
 * verifies nothing: no one knows its input.
 */
export const UNKNOWN_ACCOUNT_HASH = '$argon2id$v=19$m=65536,t=3,p=4$GmHutH9Sf0sXea2F3k5YPg$T0fn071kUusRjKPIkaBOqO3ulBDQiieWAIkl69j9njY';

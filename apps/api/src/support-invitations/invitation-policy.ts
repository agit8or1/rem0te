/**
 * Single-use, expiring support invitations (0.241, §237,
 * ra.support-invitations): the token and every decision about it, as plain
 * functions. No Nest, no Prisma, so the unit suite reads them directly.
 *
 *   token      32 bytes from the CSPRNG (256 bits), base64url, 43
 *              characters. It is shown to the technician once and never
 *              stored: the row holds its SHA-256, and a lookup is by that
 *              digest. The digest found is compared again with
 *              timingSafeEqual, so nothing about the token is decided by an
 *              early-exit string compare.
 *   expiry     chosen by the technician, 5 to 120 minutes (default 30); a
 *              value outside the range is refused, never clamped. The
 *              database refuses an expiry past createdAt + 120 minutes too
 *              (migration 0184).
 *   single use CREATED → OPENED → USED, each one conditional update; once
 *              USED, EXPIRED or REVOKED the link answers like an unknown one.
 *   connect    only the technician who made it, only after the person sent
 *              their ID, and only for CONNECT_WINDOW_MS after that.
 */
import { createHash, randomBytes, timingSafeEqual } from 'crypto';

export const TOKEN_BYTES = 32;
/** base64url of 32 bytes, no padding. */
export const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
export const EXPIRY_MIN_MINUTES = 5;
export const EXPIRY_MAX_MINUTES = 120;
export const EXPIRY_DEFAULT_MINUTES = 30;
/** How long after the person sent their ID the technician may connect with it. */
export const CONNECT_WINDOW_MS = 60 * 60_000;
/** Rows (not audit rows) are deleted this long after they were made. */
export const ROW_RETENTION_MS = 30 * 24 * 3600_000;
/** RustDesk IDs: the digits the client shows, grouped any way. */
export const RUSTDESK_ID_RE = /^[0-9]{6,16}$/;

export type InvitationStatus = 'CREATED' | 'OPENED' | 'USED' | 'EXPIRED' | 'REVOKED';
/** The states the person's link still works in. */
export const LIVE_STATUSES: readonly InvitationStatus[] = ['CREATED', 'OPENED'];

export function newInvitationToken(): { token: string; tokenHash: string } {
  const token = randomBytes(TOKEN_BYTES).toString('base64url');
  return { token, tokenHash: hashInvitationToken(token) };
}

export function hashInvitationToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** A token of the right shape; anything else is refused before the database is asked. */
export function tokenShapeOk(token: unknown): token is string {
  return typeof token === 'string' && TOKEN_RE.test(token);
}

/**
 * Two hex digests compared in constant time. Different lengths or a non-hex
 * value are false without throwing (timingSafeEqual throws on a length
 * mismatch).
 */
export function digestsEqual(a: string | null | undefined, b: string | null | undefined): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

/** The minutes asked for, or null when outside 5..120 or not a whole number. Never clamped. */
export function expiryMinutes(v: unknown): number | null {
  if (v === undefined || v === null) return EXPIRY_DEFAULT_MINUTES;
  if (typeof v !== 'number' || !Number.isInteger(v)) return null;
  return v >= EXPIRY_MIN_MINUTES && v <= EXPIRY_MAX_MINUTES ? v : null;
}

/** What the row's status means now: a live row past its expiry is EXPIRED. */
export function effectiveStatus(row: { status: InvitationStatus; expiresAt: Date }, now: number): InvitationStatus {
  if (LIVE_STATUSES.includes(row.status) && row.expiresAt.getTime() <= now) return 'EXPIRED';
  return row.status;
}

export type PublicRefusal = 'not_found' | 'used' | 'expired' | 'revoked' | 'unavailable';

/**
 * Why the person's link does not work, or null when it does. The public
 * answer is the same for every refusal (410, one message), so a link cannot
 * be probed for which state it is in; the reason goes only to the audit row.
 */
export function publicRefusal(row: { status: InvitationStatus; expiresAt: Date } | null, now: number): PublicRefusal | null {
  if (!row) return 'not_found';
  const s = effectiveStatus(row, now);
  if (s === 'USED') return 'used';
  if (s === 'EXPIRED') return 'expired';
  if (s === 'REVOKED') return 'revoked';
  return null;
}

/** Normalise the ID the person typed ("123 456 789"); null when it is not one. */
export function normaliseRustdeskId(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 32) return null;
  const id = v.replace(/[\s-]/g, '');
  return RUSTDESK_ID_RE.test(id) ? id : null;
}

/** Whether the technician may still connect with the ID this invitation carries. */
export function connectRefusal(
  row: { status: InvitationStatus; createdById: string; usedAt: Date | null; rustdeskId: string | null },
  userId: string,
  now: number,
): 'not_yours' | 'not_used' | 'window_passed' | null {
  if (row.createdById !== userId) return 'not_yours';
  if (row.status !== 'USED' || !row.usedAt || !row.rustdeskId) return 'not_used';
  if (now - row.usedAt.getTime() > CONNECT_WINDOW_MS) return 'window_passed';
  return null;
}

/** The technician's name as the person sees it: never an email address. */
export function displayName(u: { firstName: string | null; lastName: string | null } | null): string {
  const n = [u?.firstName, u?.lastName].map((x) => (x ?? '').trim()).filter(Boolean).join(' ');
  return n || 'Your technician';
}

/** Control characters become spaces, so stored text renders inertly. */
export function cleanText(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null;
  const s = Array.from(v, (ch) => (ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127 ? ' ' : ch)).join('').trim().slice(0, max);
  return s || null;
}

// ── Why it was revoked, in words (0.246.1, §245) ────────────────────────────

/**
 * The three ways an invitation is revoked, stored on the row (revokeReason,
 * migration 0193) in the same conditional update as status REVOKED and in
 * the transaction of its audit row. A row revoked before 0.246.1 has none.
 */
export const REVOKE_REASONS = ['manual', 'offboarding', 'access_lost'] as const;
export type RevokeReason = (typeof REVOKE_REASONS)[number];
/** The stored trigger's shape (migration 0193's CHECK): the access-loss path, a short snake_case word. */
export const REVOKE_TRIGGER_RE = /^[a-z_]{1,64}$/;

/** A trigger as stored: the word when it has the shape, else null (never an error that undoes the revocation). */
export function storedRevokeTrigger(t: unknown): string | null {
  return typeof t === 'string' && REVOKE_TRIGGER_RE.test(t) ? t : null;
}

/**
 * Each access-loss path (access-revocation-events.ts, REVOCATION_TRIGGERS)
 * in plain words, finishing "…lost access when ___". The unit suite checks
 * every trigger there has its words here; an unknown one gets none.
 */
export const REVOKE_TRIGGER_WORDS: Readonly<Record<string, string>> = {
  offboarding: 'they were offboarded',
  user_suspended: 'their account was suspended',
  user_removed: 'they were removed from the business',
  user_moved: 'they were moved to another business',
  membership_suspended: 'their membership of the business was suspended',
  assignment_revoked: 'their technician assignment was revoked',
  assignment_expired: 'their technician assignment expired',
  group_member_removed: 'they were removed from a technician group',
  computer_access_revoked: 'their access to a computer was revoked',
  computer_access_expired: 'their access to a computer expired',
  group_deleted: 'a technician group they were in was deleted',
  group_narrowed: 'a technician group they were in lost permissions',
  capabilities_narrowed: 'their permissions were narrowed',
  owner_demoted: 'they stopped being a Business Owner',
  platform_admin_removed: 'they stopped being a Platform Admin',
  access_reset: 'their access was reset',
  access_mode_restricted: 'a computer was set to assigned users only',
  computer_access_narrowed: 'their access to a computer was narrowed',
  computer_archived: 'a computer was archived',
  business_disabled: 'the business was disabled',
  business_archived: 'the business was archived',
  preset_narrowed: 'a permission preset they hold was narrowed',
};

/**
 * Why it was revoked, as a sentence, or null when the row records no reason
 * (revoked before 0.246.1, or a value this build does not know). Nothing is
 * inferred for a row without one.
 */
export function revokeReasonText(reason: string | null | undefined, trigger: string | null | undefined): string | null {
  if (reason === 'manual') return 'Revoked from the invitations list.';
  if (reason === 'offboarding') return 'Revoked when the technician who made it was offboarded.';
  if (reason === 'access_lost') {
    const words = trigger ? REVOKE_TRIGGER_WORDS[trigger] : undefined;
    return words
      ? `Revoked when the technician who made it lost access: ${words}.`
      : 'Revoked when the technician who made it lost access.';
  }
  return null;
}

export type RevokerKind = 'you' | 'maker' | 'person' | 'administrator' | 'system';

/**
 * Who revoked it, as the viewer may be told. A name only where the viewer
 * already sees that person: themselves ("you"), the technician who made it
 * (named on the same row), or someone the viewer may list (visibleName, the
 * caller decides: Platform Admin, or users:view and a member of the
 * invitation's business). Anyone else who revoked one has authority over
 * its maker's access, and is "an administrator". No person at all, with a
 * recorded reason, is "the system" (an expiry noticed by a sweep). No
 * person and no reason (a row from before 0.246.1) is null: not known.
 */
export function revokerFor(a: {
  revokedById: string | null; reason: string | null; viewerId: string; makerId: string; makerName: string; visibleName: string | null;
}): { kind: RevokerKind; name: string | null; text: string } | null {
  if (!a.revokedById) return a.reason ? { kind: 'system', name: null, text: 'the system' } : null;
  if (a.revokedById === a.viewerId) return { kind: 'you', name: null, text: 'you' };
  if (a.revokedById === a.makerId) return { kind: 'maker', name: a.makerName, text: a.makerName };
  if (a.visibleName) return { kind: 'person', name: a.visibleName, text: a.visibleName };
  return { kind: 'administrator', name: null, text: 'an administrator' };
}

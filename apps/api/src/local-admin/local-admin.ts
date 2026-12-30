import { z } from 'zod';
import { LOCAL_ADMIN_CHARSETS, LOCAL_ADMIN_LENGTHS, localAdminAccountOk } from '../actions/catalog';
import { EscrowEnvelope } from './escrow';
import { LAPS_VALUES } from '../diagnostics-catalog/catalog';

/**
 * Local administrator passwords (0.268, §271, sec.local-admin-passwords):
 * the pure parts. What the device reports, the customer's policy, and when
 * a rotation is due. No database, no keys.
 */

/** What windows.localadmin.rotate reports (localadmin.go LocalAdminResult). */
export const LocalAdminAgentResult = z.object({
  laps: z.object({
    windowsLaps: z.enum(['configured', 'disabled', 'not_configured', 'unknown']),
    source: z.enum(['csp', 'gpo', 'local']).optional(),
    backupDirectory: z.enum(['entra', 'active_directory', 'disabled']).optional(),
    accountName: z.string().max(64).optional(),
    legacyLaps: z.enum(['enabled', 'not_configured', 'unknown']),
  }).strict(),
  account: z.string().max(20),
  existed: z.boolean(),
  created: z.boolean(),
  disabled: z.boolean(),
  builtIn: z.boolean(),
  set: z.boolean(),
  check: z.enum(['verified', 'restricted', 'rejected', 'unverified']).optional(),
  escrow: EscrowEnvelope.optional(),
}).strict();
export type LocalAdminAgentResult = z.infer<typeof LocalAdminAgentResult>;

/** The escrow as a stored result keeps it: its key, hash and commitment, never the ciphertext. */
export interface StoredEscrowRef { kid: string; ciphertextSha256: string; commitment: string; stored: 'escrowed' | 'rejected' }

/** Rotation intervals a policy may name, in days. */
export const ROTATION_DAYS = [7, 14, 30, 60, 90] as const;
/** How long after a reveal its rotation is requested, in hours. */
export const REVEAL_ROTATION_HOURS = [1, 4, 8, 24, 72] as const;

/** A customer's policy, as a person saves it. Off by default: nothing is managed until it is enabled. */
export const LocalAdminPolicyDto = z.object({
  enabled: z.boolean(),
  accountName: z.string().refine(localAdminAccountOk, 'a local account name: a letter, then letters, digits, . _ or -, at most 20 characters, not one of Windows\' own accounts'),
  createIfMissing: z.boolean(),
  passwordLength: z.number().int().refine((n) => (LOCAL_ADMIN_LENGTHS as readonly number[]).includes(n), `one of ${LOCAL_ADMIN_LENGTHS.join(', ')}`),
  charset: z.enum(LOCAL_ADMIN_CHARSETS),
  rotationDays: z.number().int().refine((n) => (ROTATION_DAYS as readonly number[]).includes(n), `one of ${ROTATION_DAYS.join(', ')} days`),
  rotateAfterReveal: z.boolean(),
  revealRotationHours: z.number().int().refine((n) => (REVEAL_ROTATION_HOURS as readonly number[]).includes(n), `one of ${REVEAL_ROTATION_HOURS.join(', ')} hours`),
}).strict();
export type LocalAdminPolicyDto = z.infer<typeof LocalAdminPolicyDto>;

/** What an unset policy reads as: off, with the values a person would most likely pick. */
export const DEFAULT_POLICY: LocalAdminPolicyDto = {
  enabled: false, accountName: 'rem0te-admin', createIfMissing: false, passwordLength: 20, charset: 'alnum_symbols',
  rotationDays: 30, rotateAfterReveal: true, revealRotationHours: 24,
};

export type RotationTrigger = 'interval' | 'after_reveal';

/**
 * Whether a device's managed password is due a rotation, and why. Only a
 * device with a confirmed escrow is renewed on the schedule (the first
 * rotation is a person's request); a reveal makes one due on its own clock.
 */
export function rotationDue(p: { enabled: boolean; rotationDays: number }, s: { confirmedAt: Date | null; revealRotationDueAt: Date | null }, now: Date): RotationTrigger | null {
  if (!p.enabled) return null;
  if (s.revealRotationDueAt && s.revealRotationDueAt.getTime() <= now.getTime()) return 'after_reveal';
  if (s.confirmedAt && now.getTime() - s.confirmedAt.getTime() >= p.rotationDays * 86_400_000) return 'interval';
  return null;
}

/** How long a sweep waits after a refused or failed attempt before it asks again for a device. */
export const ATTEMPT_BACKOFF_MS = 6 * 3_600_000;

/** The LAPS reading in words, for the console. Unknown is never "not managed". */
export function lapsWords(l: LocalAdminAgentResult['laps'] | null): { state: 'windows_laps' | 'legacy_laps' | 'not_configured' | 'disabled' | 'unknown'; words: string } {
  if (!l) return { state: 'unknown', words: 'Not read yet: whether Windows LAPS manages this device is unknown.' };
  if (l.windowsLaps === 'unknown' || l.legacyLaps === 'unknown') return { state: 'unknown', words: 'The device could not tell whether Windows LAPS manages local administrator passwords here.' };
  if (l.windowsLaps === 'configured') return { state: 'windows_laps', words: `Windows LAPS manages local administrator passwords here (its ${l.source === 'csp' ? 'MDM (CSP)' : l.source === 'gpo' ? 'Group Policy' : 'local'} policy backs them up to ${l.backupDirectory === 'entra' ? 'Microsoft Entra ID' : 'Active Directory'}${l.accountName ? `, account ${l.accountName}` : ''}). Rem0te does not manage this device's password.` };
  if (l.legacyLaps === 'enabled') return { state: 'legacy_laps', words: 'Legacy Microsoft LAPS (AdmPwd) manages the local administrator password here. Rem0te does not manage this device\'s password.' };
  if (l.windowsLaps === 'disabled') return { state: 'disabled', words: 'A Windows LAPS policy is present but backs up nothing (backup directory disabled), so Windows LAPS is not managing passwords here.' };
  return { state: 'not_configured', words: 'Neither Windows LAPS nor legacy LAPS is configured here.' };
}

type LapsReading = LocalAdminAgentResult['laps'];
/**
 * The LAPS reading from a security check (security_baseline's `laps`
 * section, diagnostics-catalog LAPS_VALUES), in the device's own words. The
 * roots are read in Windows' order; a root whose key is missing or holds no
 * BackupDirectory is passed over (the device also passes over an empty key;
 * a key holding other values but no BackupDirectory reads "disabled" on the
 * device and "not configured" here, and the device's own check decides).
 * An unreadable value, or a value outside 0-2, is unknown. A check from an
 * agent before 0.268 sends nothing: null, never "not configured".
 */
export function lapsFromBaseline(result: unknown): LapsReading | null {
  const o = (x: unknown) => (x && typeof x === 'object' && !Array.isArray(x) ? x : {}) as Record<string, unknown>;
  const l = o(o(result).laps);
  if (l.reported !== true) return null;
  const v = o(l.values);
  const read = (id: string) => { const r = o(v[id]); return { state: String(r.state ?? 'unreadable'), value: typeof r.value === 'number' ? r.value : null }; };
  if (LAPS_VALUES.some((s) => read(s.id).state === 'unreadable')) return { windowsLaps: 'unknown', legacyLaps: 'unknown' };
  const out: LapsReading = { windowsLaps: 'not_configured', legacyLaps: 'not_configured' };
  for (const [id, source] of [['cspBackupDirectory', 'csp'], ['gpoBackupDirectory', 'gpo'], ['localBackupDirectory', 'local']] as const) {
    const r = read(id);
    if (r.state !== 'set') continue;
    out.source = source;
    if (r.value === 0) { out.windowsLaps = 'disabled'; out.backupDirectory = 'disabled'; } else if (r.value === 1) { out.windowsLaps = 'configured'; out.backupDirectory = 'entra'; } else if (r.value === 2) { out.windowsLaps = 'configured'; out.backupDirectory = 'active_directory'; } else out.windowsLaps = 'unknown';
    break;
  }
  const lg = read('legacyAdmPwdEnabled');
  if (lg.state === 'set') out.legacyLaps = lg.value === 1 ? 'enabled' : lg.value === 0 ? 'not_configured' : 'unknown';
  return out;
}

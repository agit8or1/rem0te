import { createHash } from 'node:crypto';
import { z } from 'zod';

/**
 * windows.localadmin.rotate@1's closed parameters (0.268, §271,
 * sec.local-admin-passwords). Keep in step with
 * tools/windows-installer/internal/action/localadmin.go
 * (ParseLocalAdminParams). The plan names the managed account from the
 * customer's policy (a strict local-account name), whether a missing one is
 * created, the password's length and character set from closed lists, and
 * the portal's escrow public key with its id. Never a password.
 */

/** The closed password lengths and character sets (the agent's LocalAdminLengths and LocalAdminCharsets). */
export const LOCAL_ADMIN_LENGTHS = [16, 20, 24, 32] as const;
export const LOCAL_ADMIN_CHARSETS = ['alnum', 'alnum_symbols'] as const;
export type LocalAdminCharset = (typeof LOCAL_ADMIN_CHARSETS)[number];
/** A local account name a policy may name (the agent's LocalAdminAccountRE, and not ending in '.'). */
export const LOCAL_ADMIN_ACCOUNT_RE = /^[A-Za-z][A-Za-z0-9._-]{0,19}$/;
/** Windows' own accounts, never managed (the agent's reservedAccounts). */
export const LOCAL_ADMIN_RESERVED = ['guest', 'defaultaccount', 'wdagutilityaccount', 'krbtgt'] as const;
export const localAdminAccountOk = (a: string) => LOCAL_ADMIN_ACCOUNT_RE.test(a) && !a.endsWith('.') && !(LOCAL_ADMIN_RESERVED as readonly string[]).includes(a.toLowerCase());
/** The closed parameters windows.localadmin.rotate signs. */
export const LocalAdminRotateParams = z.object({
  account: z.string().refine(localAdminAccountOk, 'a local account name: a letter, then letters, digits, . _ or -, at most 20, not a Windows account'),
  create: z.boolean(),
  length: z.number().int().refine((n) => (LOCAL_ADMIN_LENGTHS as readonly number[]).includes(n), 'one of the closed lengths'),
  charset: z.enum(LOCAL_ADMIN_CHARSETS),
  escrowKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  escrowKid: z.string().regex(/^[0-9a-f]{16}$/),
}).strict().refine((p) => createHash('sha256').update(Buffer.from(p.escrowKey, 'base64url')).digest('hex').slice(0, 16) === p.escrowKid, 'escrowKid names escrowKey');
export type LocalAdminRotateParams = z.infer<typeof LocalAdminRotateParams>;

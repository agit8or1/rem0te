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

/**
 * linux.rustdesk.rotate@1's closed parameters (0.309, §313, ra.credentials
 * linux): the portal's escrow public key with its id, and nothing else. Keep
 * in step with internal/action/linuxrustdesk.go (ParseRustdeskRotateParams).
 * The worker draws the password; the plan never carries one.
 */
export const RustdeskRotateParams = z.object({
  escrowKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  escrowKid: z.string().regex(/^[0-9a-f]{16}$/),
}).strict().refine((p) => createHash('sha256').update(Buffer.from(p.escrowKey, 'base64url')).digest('hex').slice(0, 16) === p.escrowKid, 'escrowKid names escrowKey');
export type RustdeskRotateParams = z.infer<typeof RustdeskRotateParams>;
/**
 * 0.315.1 (ra.linux-reinstall; changed in 0.315.1 at the owner's decision of
 * 2026-12-28): linux.rustdesk.reinstall@1's parameters, closed. The RustDesk
 * version and each architecture's package SHA-256 exactly as the signed
 * release's posix/rustdesk.txt says them (§207; the worker reads that file
 * again through the signed chain and refuses a plan that differs), and the
 * escrow key the new password is sealed to. No URL and no path. Keep in step
 * with internal/action/linuxrustdeskreinstall.go.
 */
const PkgDigest = z.union([z.string().regex(/^[0-9a-f]{64}$/), z.literal('')]);
export const RustdeskReinstallParams = z.object({
  version: z.string().regex(/^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$/),
  sha256: z.object({ x86_64: PkgDigest, aarch64: PkgDigest }).strict().refine((s) => s.x86_64 !== '' || s.aarch64 !== '', 'a package digest'),
  escrowKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  escrowKid: z.string().regex(/^[0-9a-f]{16}$/),
}).strict().refine((p) => createHash('sha256').update(Buffer.from(p.escrowKey, 'base64url')).digest('hex').slice(0, 16) === p.escrowKid, 'escrowKid names escrowKey');
export type RustdeskReinstallParams = z.infer<typeof RustdeskReinstallParams>;
/** The label the escrow's associated data names (linuxrustdesk.go RustdeskEscrowAccount). */
export const RUSTDESK_ESCROW_ACCOUNT = 'rustdesk:permanent';

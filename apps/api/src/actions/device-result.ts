import { createHash, createPublicKey, verify as edVerify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { UPDATE_ID_RE } from './catalog';

/**
 * Device-signed results (v0.34): reading what a signed agent signed.
 *
 * Shared, as code, by the portal and the approval signer, like catalog.ts.
 * Pure: zod and node:crypto only, no clock, no I/O, no Nest, no Prisma.
 *
 * Each signed agent (0.34+) holds an Ed25519 key it generated itself and
 * never exports (tools/windows-installer/internal/devsig). It signs every
 * final action result — the job, the sha256 of the exact plan, its enrolled
 * identity, the outcome and each update's final state — and every Windows
 * Update scan — what was offered, what history records installed, whether a
 * restart is pending. The portal stores both as received and relays them;
 * the approval signer verifies them against the key two approvers bound to
 * that computer in a patch policy before any later ring of the policy is
 * signed. So a compromised portal can still withhold or delay a result, but
 * cannot write one.
 *
 * This file only VERIFIES. Nothing in the portal or the signer constructs a
 * device statement or holds a device key, and the security invariants (§38)
 * check that the statement prefixes appear nowhere else in apps/api/src.
 */

export const DEVICE_SIGNED_SCHEMA = 'rem0te-device-signed/1';
export const RESULT_STATEMENT_SCHEMA = 'rem0te-action-result-statement/1';
export const SCAN_STATEMENT_SCHEMA = 'rem0te-patch-scan-statement/1';
/** Domain separation, exactly as the agent signs (devsig.ResultPrefix / ScanPrefix). */
const RESULT_PREFIX = 'rem0te-device-result-v1\n';
const SCAN_PREFIX = 'rem0te-device-scan-v1\n';
/**
 * 0.258 (§260): the Linux management worker's scan statement
 * (`rem0te-linux-scan/1`, patching/linux-updates.ts), signed with the same
 * device key and envelope, under its own prefix: a Linux scan can never be
 * read as a Windows scan or a result, nor either as a Linux scan. The worker
 * signs it as devsig.Sign(key, "rem0te-device-linux-scan-v1\n", statement).
 */
const LINUX_SCAN_PREFIX = 'rem0te-device-linux-scan-v1\n';

/** A computer's result key: base64 of a raw 32-byte Ed25519 public key. */
export const ResultKey = z.string().regex(/^[A-Za-z0-9+/]{43}=$/);

/** The envelope the agent writes beside a result or a scan. */
export const DeviceSigned = z.object({
  schema: z.literal(DEVICE_SIGNED_SCHEMA),
  key: ResultKey,
  statement: z.string().regex(/^[A-Za-z0-9+/]*={0,2}$/).max(24_000),
  sig: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
}).strict();
export type DeviceSigned = z.infer<typeof DeviceSigned>;

const Hex32 = z.string().regex(/^[a-f0-9]{32}$/);
const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);
const Iso = z.string().datetime({ offset: true });
const UpdKey = z.string().regex(/^[0-9a-f-]{36}@[0-9]{1,7}$/);

/** What the agent signs about one job (devsig.ResultStatement). */
export const ResultStatement = z.object({
  schema: z.literal(RESULT_STATEMENT_SCHEMA),
  jobId: Hex32,
  /** sha256 of the signed plan bytes the computer verified; '' if the envelope did not decode. */
  planSha256: z.union([Hex64, z.literal('')]),
  rustdeskId: z.string().max(32),
  deviceSecretSha256: z.union([Hex64, z.literal('')]),
  outcome: z.enum(['succeeded', 'already_running', 'failed', 'refused', 'not_executed', 'uncertain', 'restart_required', 'partial', 'no_change', 'timed_out']),
  reason: z.string().max(200).optional(),
  completedAt: Iso,
  updates: z.array(z.object({
    updateId: z.string().regex(UPDATE_ID_RE), revision: z.number().int(), state: z.string().max(40), hresult: z.string().max(12).optional(),
  }).strict()).max(20).optional(),
  rebootPending: z.boolean().optional(),
  // 0.268 (§271): windows.localadmin.rotate's escrow, as the ciphertext's
  // SHA-256 and the password's commitment (devsig.LocalAdminCommit). Never
  // the password or the ciphertext.
  localAdmin: z.object({
    account: z.string().max(20), kid: z.string().regex(/^[0-9a-f]{16}$/), ciphertextSha256: Hex64, commitment: Hex64,
  }).strict().optional(),
  // 0.300 (pm.linux-txn-result-signature): the Linux worker's package-level
  // result (`linuxPackages`) as the SHA-256 of its canonical JSON
  // (linux-updates/linux-packages.ts linuxPackagesDigest).
  linuxPackagesSha256: Hex64.optional(),
  // 0.309 (§313): linux.rustdesk.rotate's escrow, as for localAdmin, account
  // 'rustdesk:permanent' (devsig.ResultStatement.Rustdesk).
  rustdesk: z.object({
    account: z.literal('rustdesk:permanent'), kid: z.string().regex(/^[0-9a-f]{16}$/), ciphertextSha256: Hex64, commitment: Hex64,
  }).strict().optional(),
}).strict();
export type ResultStatement = z.infer<typeof ResultStatement>;

/** What the agent signs about one Windows Update scan (devsig.ScanStatement). */
export const ScanStatement = z.object({
  schema: z.literal(SCAN_STATEMENT_SCHEMA),
  rustdeskId: z.string().max(32),
  deviceSecretSha256: z.union([Hex64, z.literal('')]),
  scannedAt: Iso,
  error: z.boolean(),
  rebootPending: z.boolean(),
  offered: z.array(UpdKey).max(100),
  installed: z.array(UpdKey).max(50),
}).strict();
export type ScanStatement = z.infer<typeof ScanStatement>;

/** A result's outcome as an ActionTarget status: one table, used by the portal and the signer alike. */
export const RESULT_STATUS = {
  succeeded: 'SUCCEEDED', already_running: 'SUCCEEDED', restart_required: 'SUCCEEDED', no_change: 'SUCCEEDED',
  failed: 'FAILED', partial: 'FAILED', refused: 'REFUSED_BY_ENDPOINT', not_executed: 'NOT_EXECUTED', uncertain: 'UNKNOWN',
  // windows.script.run (0.34): the script was killed at its timeout.
  timed_out: 'FAILED',
} as const satisfies Record<ResultStatement['outcome'], string>;

/** What a person compares with `rem0te-agent.exe status` on the computer: the first 16 hex of sha256(key), in fours. */
export function resultKeyFingerprint(key: string): string {
  const raw = Buffer.from(key, 'base64');
  return createHash('sha256').update(raw).digest('hex').slice(0, 16).replace(/(.{4})(?!$)/g, '$1-');
}

const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
function publicKey(key: string): KeyObject | null {
  const raw = Buffer.from(key, 'base64');
  if (raw.length !== 32) return null;
  try { return createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' }); } catch { return null; }
}

export type Opened<T> = { ok: true; statement: T } | { ok: false; code: 'result_signature_invalid' | 'result_wrong_device'; message: string };

/**
 * Verify a device statement under the key already trusted for this computer.
 * The key the envelope names is never trusted for itself: a statement signed
 * by any other key — a forger's, or another computer's — is `result_wrong_device`.
 */
export function openDeviceStatement(kind: 'result', blob: unknown, trustedKey: string): Opened<ResultStatement>;
export function openDeviceStatement(kind: 'scan', blob: unknown, trustedKey: string): Opened<ScanStatement>;
export function openDeviceStatement(kind: 'result' | 'scan', blob: unknown, trustedKey: string): Opened<ResultStatement | ScanStatement> {
  const what = kind === 'result' ? 'result' : 'scan';
  const env = DeviceSigned.safeParse(blob);
  if (!env.success) return { ok: false, code: 'result_signature_invalid', message: `The ${what}'s signature is not a device signature.` };
  if (env.data.key !== trustedKey) return { ok: false, code: 'result_wrong_device', message: `The ${what} is signed by a key other than the one approved for this device.` };
  const pub = publicKey(trustedKey);
  const bytes = Buffer.from(env.data.statement, 'base64');
  const ok = !!pub && edVerify(null, Buffer.concat([Buffer.from(kind === 'result' ? RESULT_PREFIX : SCAN_PREFIX, 'utf8'), bytes]), pub, Buffer.from(env.data.sig, 'base64'));
  if (!ok) return { ok: false, code: 'result_signature_invalid', message: `The ${what}'s signature does not verify under this device's key.` };
  let json: unknown;
  try { json = JSON.parse(bytes.toString('utf8')); } catch { return { ok: false, code: 'result_signature_invalid', message: `The signed ${what} does not parse.` }; }
  const st = (kind === 'result' ? ResultStatement : ScanStatement).safeParse(json);
  if (!st.success) return { ok: false, code: 'result_signature_invalid', message: `The signed ${what} is not a ${what} statement.` };
  return { ok: true, statement: st.data };
}

/**
 * The key a signed blob says it is from, if the blob verifies under that key.
 * This proves only that whoever sent it holds the key — not whose computer it
 * is. The portal uses it to learn which key to put in a policy for two people
 * to approve; the signer never trusts a key this way.
 */
export function selfSignedScanKey(blob: unknown, identity: { rustdeskId: string; deviceSecretSha256: string }): string | null {
  const env = DeviceSigned.safeParse(blob);
  if (!env.success) return null;
  const o = openDeviceStatement('scan', blob, env.data.key);
  if (!o.ok || o.statement.rustdeskId !== identity.rustdeskId || o.statement.deviceSecretSha256 !== identity.deviceSecretSha256) return null;
  return env.data.key;
}

/**
 * 0.258 (§260): the envelope around a Linux scan statement. The same shape as
 * DeviceSigned; only the statement may be larger (a full package list), and
 * the request body's own 1 MB limit still bounds it.
 */
export const LinuxScanSigned = z.object({
  schema: z.literal(DEVICE_SIGNED_SCHEMA),
  key: ResultKey,
  statement: z.string().regex(/^[A-Za-z0-9+/]*={0,2}$/).max(900_000),
  sig: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
}).strict();

export type OpenedBytes = { ok: true; bytes: Buffer; key: string } | { ok: false; code: 'scan_signature_invalid' | 'scan_wrong_device'; message: string };

/**
 * Verify a Linux scan envelope under `trustedKey` and return the exact bytes
 * signed (linux-updates.ts parses them). As openDeviceStatement: the key the
 * envelope names is never trusted for itself; another key is
 * `scan_wrong_device`.
 */
export function openLinuxScan(blob: unknown, trustedKey: string): OpenedBytes {
  const env = LinuxScanSigned.safeParse(blob);
  if (!env.success) return { ok: false, code: 'scan_signature_invalid', message: 'The scan\'s signature is not a device signature.' };
  if (env.data.key !== trustedKey) return { ok: false, code: 'scan_wrong_device', message: 'The scan is signed by a key other than the one pinned for this device.' };
  const pub = publicKey(trustedKey);
  const bytes = Buffer.from(env.data.statement, 'base64');
  const ok = !!pub && edVerify(null, Buffer.concat([Buffer.from(LINUX_SCAN_PREFIX, 'utf8'), bytes]), pub, Buffer.from(env.data.sig, 'base64'));
  if (!ok) return { ok: false, code: 'scan_signature_invalid', message: 'The scan\'s signature does not verify under this device\'s key.' };
  return { ok: true, bytes, key: trustedKey };
}

/** The key a Linux scan envelope names, when it is well formed: only a candidate, to be checked against a pin (or pinned) and then verified with openLinuxScan. */
export function linuxScanClaimedKey(blob: unknown): string | null {
  const env = LinuxScanSigned.safeParse(blob);
  return env.success ? env.data.key : null;
}

/**
 * 0.261 (§263): the Linux worker's signed check after a reboot it scheduled
 * (`rem0te-linux-reboot-check/1`, linux-updates/linux-reboot.ts), in the same
 * envelope, under its own prefix. Verified under `trustedKey` (the key
 * pinned for the computer by its first signed scan), never the key it names.
 */
const LINUX_REBOOT_CHECK_PREFIX = 'rem0te-device-linux-reboot-check-v1\n';
export type OpenedCheck = { ok: true; bytes: Buffer } | { ok: false; code: 'check_signature_invalid' | 'check_key_changed'; message: string };
export function openLinuxRebootCheck(blob: unknown, trustedKey: string): OpenedCheck {
  const env = DeviceSigned.safeParse(blob);
  if (!env.success) return { ok: false, code: 'check_signature_invalid', message: 'The check is not a device signature.' };
  if (env.data.key !== trustedKey) return { ok: false, code: 'check_key_changed', message: 'The check is signed by a key other than the one pinned for this device.' };
  const pub = publicKey(trustedKey);
  const bytes = Buffer.from(env.data.statement, 'base64');
  const ok = !!pub && edVerify(null, Buffer.concat([Buffer.from(LINUX_REBOOT_CHECK_PREFIX, 'utf8'), bytes]), pub, Buffer.from(env.data.sig, 'base64'));
  if (!ok) return { ok: false, code: 'check_signature_invalid', message: 'The check\'s signature does not verify under this device\'s key.' };
  return { ok: true, bytes };
}

/**
 * 0.262 (§265): session recording's three statements, signed with the same
 * device key and envelope as everything above, each under a prefix of its own
 * (devsig.RecordingStartPrefix, RecordingSegmentPrefix, RecordingEndPrefix):
 * a start can never be read as a segment or an end, nor any of them as a
 * result or a scan. session-recordings/recording-format.ts parses the bytes.
 */
const RECORDING_PREFIX = {
  start: 'rem0te-device-recording-start-v1\n',
  segment: 'rem0te-device-recording-segment-v1\n',
  end: 'rem0te-device-recording-end-v1\n',
} as const;
export type RecordingStatementKind = keyof typeof RECORDING_PREFIX;

export type OpenedRecording = { ok: true; bytes: Buffer; key: string } | { ok: false; code: 'recording_signature_invalid' | 'recording_wrong_key'; message: string };

/**
 * Verify a recording statement under `trustedKey` and return the exact bytes
 * signed. The key the envelope names is never trusted for itself: another
 * key is `recording_wrong_key`.
 */
export function openRecordingStatement(kind: RecordingStatementKind, blob: unknown, trustedKey: string): OpenedRecording {
  const env = DeviceSigned.safeParse(blob);
  if (!env.success) return { ok: false, code: 'recording_signature_invalid', message: 'The recording statement\'s signature is not a device signature.' };
  if (env.data.key !== trustedKey) return { ok: false, code: 'recording_wrong_key', message: 'The recording statement is signed by a key other than the one this recording started with.' };
  const pub = publicKey(trustedKey);
  const bytes = Buffer.from(env.data.statement, 'base64');
  const ok = !!pub && edVerify(null, Buffer.concat([Buffer.from(RECORDING_PREFIX[kind], 'utf8'), bytes]), pub, Buffer.from(env.data.sig, 'base64'));
  if (!ok) return { ok: false, code: 'recording_signature_invalid', message: 'The recording statement\'s signature does not verify under this device\'s key.' };
  return { ok: true, bytes, key: trustedKey };
}

/** The key a recording statement's envelope names, when well formed: a candidate only, checked against the pin and then verified with openRecordingStatement. */
export function recordingClaimedKey(blob: unknown): string | null {
  const env = DeviceSigned.safeParse(blob);
  return env.success ? env.data.key : null;
}

/**
 * 0.275 (§278, §280): a Proxmox VE node's signed discovery
 * (`rem0te-pve-discovery/1`) and a container's scan from its node
 * (`rem0te-pve-ct-scan/1`), each in the Linux scan's envelope under its own
 * prefix, so neither can be read as a scan, a check or a result. Verified
 * under `trustedKey` (the key pinned for the node by its first signed scan),
 * never the key it names.
 */
export const PVE_SIGNING_PREFIXES = { discovery: 'rem0te-device-pve-discovery-v1\n', ctScan: 'rem0te-device-pve-ct-scan-v1\n' } as const;
export type OpenedPve = { ok: true; bytes: Buffer } | { ok: false; code: 'pve_signature_invalid' | 'pve_key_changed'; message: string };
export function openPveStatement(blob: unknown, trustedKey: string, kind: keyof typeof PVE_SIGNING_PREFIXES): OpenedPve {
  const env = LinuxScanSigned.safeParse(blob);
  if (!env.success) return { ok: false, code: 'pve_signature_invalid', message: 'The statement is not a device signature.' };
  if (env.data.key !== trustedKey) return { ok: false, code: 'pve_key_changed', message: 'The statement is signed by a key other than the one pinned for this device.' };
  const pub = publicKey(trustedKey);
  const bytes = Buffer.from(env.data.statement, 'base64');
  const ok = !!pub && edVerify(null, Buffer.concat([Buffer.from(PVE_SIGNING_PREFIXES[kind], 'utf8'), bytes]), pub, Buffer.from(env.data.sig, 'base64'));
  if (!ok) return { ok: false, code: 'pve_signature_invalid', message: 'The statement\'s signature does not verify under this device\'s key.' };
  return { ok: true, bytes };
}

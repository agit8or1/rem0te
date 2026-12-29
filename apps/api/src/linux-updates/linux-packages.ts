/**
 * The Linux package actions, portal side (0.259, §261, pm.linux-package-actions).
 *
 * Pure: zod only, no clock but the one passed in, no I/O, no Nest, no Prisma.
 * The unit suite (scripts/unit-linux-packages.mjs) runs exactly what the API
 * runs. The catalog entries and the transaction manifest (rem0te-linux-txn/1)
 * live in actions/catalog.ts, which the approval signer loads; this file is
 * what only the portal needs:
 *
 *   1. The worker's result for a package action (`linuxPackages`), bounded.
 *   2. Which updates may be previewed for installation (eligible: approved by
 *      a person or a rule for exactly the candidate version, not held, not
 *      excluded, from the worker's signed scan).
 *   3. Whether a previewed transaction may be installed: every upgrade it
 *      performs is approved at exactly the version it installs; new
 *      dependencies (install operations) are allowed and listed.
 *   4. A transaction's status in words, from the device's result or, while it
 *      waits, from the action job.
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../integration/crypto';
import { LINUX_PKG_ARCH_RE, LINUX_PKG_NAME_RE, LINUX_PKG_VERSION_RE, LinuxSoftwareParams, LinuxTxn, LinuxTxnShape, MAX_LINUX_TXN_OPS, type LinuxTxn as LinuxTxnT } from '../actions/catalog';
import type { DecisionState } from './linux-updates';

export const LINUX_PACKAGE_ACTION_IDS = ['linux.packages.scan', 'linux.packages.refresh', 'linux.packages.download', 'linux.packages.install'] as const;
export const isLinuxPackageAction = (id: string) => (LINUX_PACKAGE_ACTION_IDS as readonly string[]).includes(id);
/** A preview older than this is not installed from: preview again. */
export const PREVIEW_MAX_AGE_HOURS = 24;
export const TXN_KINDS = ['scan', 'refresh', 'preview', 'verify', 'download', 'install'] as const;
/**
 * 0.315 (pm.linux-new-package-install): the result kinds of linux.software.*
 * (the worker's LinuxSoftwareKind). Never a LinuxPackageTxn kind: those
 * plans are recorded on their action job only.
 */
export const SOFTWARE_RESULT_KINDS = ['software_install', 'software_uninstall'] as const;
export const LINUX_SOFTWARE_ACTION_IDS = ['linux.software.install', 'linux.software.uninstall'] as const;
export const isLinuxSoftwareAction = (id: string) => (LINUX_SOFTWARE_ACTION_IDS as readonly string[]).includes(id);
export type TxnKind = (typeof TXN_KINDS)[number];
export const TXN_STATUSES = ['requested', 'succeeded', 'failed', 'refused', 'uncertain', 'not_executed', 'unknown', 'canceled'] as const;
export type TxnStatus = (typeof TXN_STATUSES)[number];

const isPrintable = (s: string) => {
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (c < 0x20 || c === 0x7f) return false; }
  return true;
};
const Text = (max: number) => z.string().max(max).refine(isPrintable, 'control characters are not allowed');
const Nullable = <T extends z.ZodTypeAny>(t: T) => z.union([t, z.null()]);
const Int = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const Name = z.string().regex(LINUX_PKG_NAME_RE);
const Version = z.string().regex(LINUX_PKG_VERSION_RE);
const Arch = z.string().regex(/^[A-Za-z0-9_]{0,32}$/);

const PkgVersion = z.object({ name: Name, arch: Arch, version: Nullable(Version) }).strict();

/**
 * The worker's `linuxPackages` result (internal/action LinuxPkgResult). Every
 * field is present; null or [] when it does not apply. The manifest is checked
 * for its shape here and for its hash, device and identity by the portal when
 * it is recorded (a result that does not parse is dropped, so the shape is
 * kept lenient enough that a bad manifest is reported, not lost).
 */
export const LinuxPackagesResult = z.object({
  kind: z.enum([...TXN_KINDS, ...SOFTWARE_RESULT_KINDS]),
  scan: Nullable(z.object({ scannedAt: Text(40), posted: z.boolean(), postError: Nullable(Text(200)), updates: Int, errors: z.array(Text(64)).max(20) }).strict()),
  refresh: Nullable(z.object({
    ok: Nullable(z.boolean()), at: Nullable(Text(40)),
    repos: z.array(z.object({ repo: Text(200), ok: Nullable(z.boolean()), error: Nullable(Text(300)) }).strict()).max(50),
    errors: z.array(Text(300)).max(20),
  }).strict()),
  manifest: Nullable(LinuxTxnShape),
  manifestSha256: Nullable(z.string().regex(/^[0-9a-f]{64}$/)),
  downloadBytes: Nullable(Int),
  changes: z.array(Text(300)).max(50),
  preflight: z.array(z.object({ code: z.string().regex(/^[a-z0-9_.-]{1,64}$/), message: Text(300) }).strict()).max(20),
  before: z.array(PkgVersion).max(MAX_LINUX_TXN_OPS),
  after: z.array(PkgVersion).max(MAX_LINUX_TXN_OPS),
  packages: z.array(z.object({ name: Name, arch: Arch, want: Version, installed: Nullable(Version), ok: Nullable(z.boolean()) }).strict()).max(MAX_LINUX_TXN_OPS),
  verified: Nullable(z.boolean()),
  // 0.300 (pm.linux-download-cache-verify): 'package-cache' is a download's files found in the package manager's cache; only 'package-db' verifies an install.
  verifiedBy: Nullable(z.enum(['package-db', 'package-cache'])),
  rebootRequired: Nullable(z.boolean()),
  restartServices: Nullable(z.array(z.string().regex(/^[A-Za-z0-9@._:\\-]{1,255}$/)).max(200)),
  recovery: Nullable(z.object({ state: z.enum(['interrupted', 'failed']), procedure: z.string().regex(/^docs\/[a-z0-9-]+\.md#[a-z0-9-]{1,80}$/) }).strict()),
  bandwidth: Nullable(z.object({ requestedKBps: Nullable(z.number().int().min(0).max(1_000_000)), applied: z.boolean(), note: Nullable(Text(200)) }).strict()),
  lockWaitedSec: Nullable(Int),
}).strict();
export type LinuxPackagesResult = z.infer<typeof LinuxPackagesResult>;

/**
 * 0.300 (pm.linux-txn-result-signature): the digest a device's result
 * statement carries for its linuxPackages: SHA-256 of the canonical JSON
 * (keys sorted at every level, no whitespace), the same encoding the
 * manifest hash already shares with the worker (linuxpkg.CanonicalJSON,
 * catalog.ts linuxManifestHash). Every string in a linuxPackages result is
 * printable ASCII, where Go's encoder and JSON.stringify agree byte for byte.
 */
export function linuxPackagesDigest(lp: unknown): string {
  return createHash('sha256').update(canonicalJson(lp ?? null), 'utf8').digest('hex');
}

/**
 * What the device's signature says about a package result (0.300):
 *   verified      the signed statement names this job, this outcome and this
 *                 computer's identity, and carries the digest of exactly the
 *                 linuxPackages received;
 *   mismatch      it is signed under the pinned key but something differs:
 *                 the result was altered, or is another job's;
 *   invalid       the signature does not verify under the pinned key;
 *   absent        signed, but by a worker before 0.300 (no digest);
 *   unverifiable  no signature, or no key pinned for this computer yet.
 * Mismatch, invalid and (from 0.312, pm.linux-txn-result-signature-required)
 * absent change the recorded status to uncertain; unverifiable does not.
 */
export type PackagesSignature = 'verified' | 'mismatch' | 'invalid' | 'absent' | 'unverifiable';
export function packagesSignature(
  opened: { ok: true; statement: { jobId: string; outcome: string; deviceSecretSha256: string; linuxPackagesSha256?: string } } | { ok: false; code: string } | null,
  r: { jobId: string; outcome: string; linuxPackages: unknown }, identity: string,
): PackagesSignature {
  if (!opened) return 'unverifiable';
  if (!opened.ok) return opened.code === 'result_wrong_device' ? 'mismatch' : 'invalid';
  const st = opened.statement;
  if (st.jobId !== r.jobId || st.outcome !== r.outcome || st.deviceSecretSha256 !== identity) return 'mismatch';
  if (!st.linuxPackagesSha256) return 'absent';
  return st.linuxPackagesSha256 === linuxPackagesDigest(r.linuxPackages ?? null) ? 'verified' : 'mismatch';
}

/** The kind of transaction a job is, from its action and parameters. */
export function txnKindOf(actionId: string, params: unknown): TxnKind | null {
  const mode = (params as { mode?: unknown } | null)?.mode;
  switch (actionId) {
    case 'linux.packages.scan': return mode === 'preview' ? 'preview' : mode === 'verify' ? 'verify' : mode === 'scan' ? 'scan' : null;
    case 'linux.packages.refresh': return 'refresh';
    case 'linux.packages.download': return 'download';
    case 'linux.packages.install': return 'install';
  }
  return null;
}

/** A device's result outcome as a transaction status. */
export function statusOfOutcome(outcome: string): TxnStatus {
  switch (outcome) {
    case 'succeeded': return 'succeeded';
    case 'refused': return 'refused';
    case 'uncertain': return 'uncertain';
    case 'not_executed': return 'not_executed';
    default: return 'failed';
  }
}

/**
 * What a waiting transaction is doing, in the console's words, from its job:
 * real progress, never a percentage.
 */
export function progressOf(status: TxnStatus, job: { status: string; targetStatus: string | null } | null): string {
  if (status !== 'requested' || !job) return status;
  switch (job.status) {
    case 'AWAITING_APPROVAL': return 'awaiting_approval';
    case 'APPROVED': return 'approved';
    case 'DISPATCHED': return job.targetStatus === 'PENDING' ? 'approved' : 'running';
    case 'REJECTED': case 'CANCELED': return 'canceled';
    case 'EXPIRED': return 'not_executed';
    case 'UNKNOWN': return 'unknown';
    default: return 'requested';
  }
}

/** A job that ended without a device result: the status the transaction is then recorded with. */
export function terminalWithoutResult(jobStatus: string): TxnStatus | null {
  if (jobStatus === 'REJECTED' || jobStatus === 'CANCELED') return 'canceled';
  if (jobStatus === 'EXPIRED') return 'not_executed';
  return null;
}

// ── Eligibility ─────────────────────────────────────────────────────────────

/** An inventory row with the decision decideUpdate made for it. */
export interface RowForEligibility {
  name: string; arch: string; installed: string | null; candidate: string; source: string; held: boolean;
  kernel: boolean; protected: boolean; security: boolean | null; state: DecisionState;
}

/** Whether a row may be previewed for installation now, or why not. */
export function eligibilityRefusal(r: RowForEligibility): string | null {
  if (r.source !== 'worker_signed') return 'reported by the read-only agent; the management worker must scan this device first';
  if (r.held) return 'held on the device';
  if (r.state !== 'approved' && r.state !== 'auto_approved') return r.state === 'excluded' ? 'excluded by this customer\'s rules' : 'not approved for this version';
  if (r.installed === null) return 'not installed (only upgrades are installed)';
  if (!LINUX_PKG_NAME_RE.test(r.name) || !LINUX_PKG_ARCH_RE.test(r.arch) || !LINUX_PKG_VERSION_RE.test(r.candidate)) return 'its name, architecture or version is outside the token rules';
  return null;
}

export const PreviewSelect = z.union([
  z.literal('all_eligible'),
  z.object({ packages: z.array(z.object({ name: Name, arch: z.string().regex(LINUX_PKG_ARCH_RE), version: Version }).strict()).min(1).max(MAX_LINUX_TXN_OPS) }).strict(),
]);
const Reason = z.string().trim().min(3).max(500).refine(isPrintable, 'control characters are not allowed');
export const ReasonInput = z.object({ reason: Reason }).strict();
export const PreviewInput = z.object({ reason: Reason, downloadOnly: z.boolean(), select: PreviewSelect }).strict();
export const TxnRequestInput = z.object({ reason: Reason, bandwidthKBps: z.union([z.number().int().min(0).max(1_000_000), z.null()]).default(null), windowHours: z.number().int().min(1).max(24).optional() }).strict();
/** 0.315: Install or remove a package: the operation, the package and its exact edition, and why. */
export const SoftwareInput = LinuxSoftwareParams.extend({ operation: z.enum(['install', 'uninstall']), reason: Reason }).strict();
export const PreviewManyInput = z.object({ businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/), endpointIds: z.array(z.string().regex(/^[A-Za-z0-9_-]{8,64}$/)).min(1).max(50), reason: Reason, downloadOnly: z.boolean() }).strict();

/**
 * The packages a preview names: all eligible ones, or the selection, each of
 * which must be eligible at exactly the version named.
 */
export function previewPackages(rows: RowForEligibility[], select: z.infer<typeof PreviewSelect>):
  { ok: true; packages: { name: string; arch: string; version: string }[] } | { ok: false; code: string; message: string } {
  const by = new Map(rows.map((r) => [`${r.name}\u0000${r.arch}`, r]));
  if (select === 'all_eligible') {
    const pk = rows.filter((r) => !eligibilityRefusal(r)).map((r) => ({ name: r.name, arch: r.arch, version: r.candidate }));
    if (!pk.length) return { ok: false, code: 'NOTHING_ELIGIBLE', message: 'No update on this device is approved for its current version and installable now.' };
    if (pk.length > MAX_LINUX_TXN_OPS) return { ok: false, code: 'TOO_MANY_PACKAGES', message: `${pk.length} updates are eligible; one transaction installs at most ${MAX_LINUX_TXN_OPS}. Select up to ${MAX_LINUX_TXN_OPS}.` };
    return { ok: true, packages: pk };
  }
  const seen = new Set<string>();
  for (const p of select.packages) {
    const k = `${p.name}\u0000${p.arch}`;
    if (seen.has(k)) return { ok: false, code: 'BAD_SELECTION', message: `${p.name} is named twice.` };
    seen.add(k);
    const r = by.get(k);
    if (!r) return { ok: false, code: 'NOT_AVAILABLE', message: `The device does not report ${p.name} (${p.arch}) as an available update.` };
    if (r.candidate !== p.version) return { ok: false, code: 'VERSION_CHANGED', message: `The device now reports ${p.name} ${r.candidate}, not ${p.version}.` };
    const why = eligibilityRefusal(r);
    if (why) return { ok: false, code: 'NOT_ELIGIBLE', message: `${p.name} ${p.version}: ${why}.` };
  }
  return { ok: true, packages: select.packages.map((p) => ({ name: p.name, arch: p.arch, version: p.version })) };
}

/**
 * Which of a previewed transaction's upgrades are not approved now at exactly
 * the version it installs (names, for the refusal). A row whose architecture
 * the manifest leaves empty (APK) is matched by name.
 */
export function unapprovedOps(m: Pick<LinuxTxnT, 'ops'>, rows: RowForEligibility[]): string[] {
  const out: string[] = [];
  for (const o of m.ops) {
    if (o.op !== 'upgrade') continue;
    const r = rows.find((x) => x.name === o.name && (o.arch === '' || x.arch === o.arch));
    if (!r || r.candidate !== o.to || eligibilityRefusal(r)) out.push(`${o.name} ${o.to}`);
  }
  return out;
}

/**
 * Why a preview's manifest is not one this device's transaction (hash,
 * device, identity, removals), or null. The worker checks the same again.
 */
export function manifestProblem(m: unknown, expect: { endpointId: string; identity: string; downloadOnly: boolean }): string | null {
  const p = LinuxTxn.safeParse(m);
  if (!p.success) return `the manifest is not a valid rem0te-linux-txn/1 (${p.error.issues[0]?.message ?? 'unreadable'})`;
  if (p.data.endpointId !== expect.endpointId || p.data.identity !== expect.identity) return 'the manifest names another device or enrolment identity';
  if (p.data.downloadOnly !== expect.downloadOnly) return 'the manifest\'s download-only flag is not the one asked for';
  return null;
}

/** The preview summary shown to the person who approves the install. */
export function previewSummary(m: LinuxTxnT, rows: RowForEligibility[], downloadBytes: number | null) {
  const unapproved = unapprovedOps(m, rows);
  return {
    ops: m.ops.map((o) => ({ ...o, approved: o.op === 'install' || !unapproved.includes(`${o.name} ${o.to}`) })),
    dependencies: m.ops.filter((o) => o.op === 'install').length,
    repos: m.repos, downloadBytes, kernel: m.kernel, pm: m.pm, os: m.os, unapproved,
    protectedPackages: m.ops.filter((o) => rows.find((r) => r.name === o.name && r.protected)).map((o) => o.name),
  };
}

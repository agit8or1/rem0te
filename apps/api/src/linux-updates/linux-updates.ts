/**
 * Linux update inventory, compliance and approval rules (0.258, §260,
 * pm.linux-update-inventory, pm.linux-approval-rules,
 * pm.linux-package-approvals).
 *
 * Pure: zod and node:crypto only, no clock but the one passed in, no I/O, no
 * Nest, no Prisma. The unit suite (scripts/unit-linux-updates.mjs) runs
 * exactly what the API runs.
 *
 * Three things live here:
 *
 *   1. The management worker's signed scan statement, `rem0te-linux-scan/1`
 *      (the contract in docs/linux-updates.md). Its signature is checked in
 *      actions/device-result.ts (openLinuxScan), the one file that holds the
 *      device statement prefixes (§38); this file parses and bounds what was
 *      signed. The read-only POSIX agent's UPDATE_SCAN is mapped into the
 *      same inventory with security and severity null and the source
 *      labelled `readonly_agent`: it is never security-complete.
 *
 *   2. Compliance. Unknown is never compliant: no scan, a failed scan, a scan
 *      with errors, a stale scan, a repository refresh that failed or is not
 *      known, security metadata that is missing or partial, and a restart
 *      state that is not known each make a device not compliant, with the
 *      reason in words.
 *
 *   3. Approval rules (editable templates, never defaults: a customer with no
 *      rule set has every update approved by a person) and the decision for
 *      one available update. A person's approval binds the exact candidate
 *      version and repository; a different candidate later is never covered
 *      by it and needs a new approval. Kernel, protected and essential
 *      packages, and updates whose security is unknown, are never approved
 *      by a rule.
 */
import { z } from 'zod';

export const LINUX_SCAN_SCHEMA = 'rem0te-linux-scan/1';
export const LINUX_RULES_SCHEMA = 'rem0te-linux-approval-rules/1';

/** Package names, versions and CTIDs exactly as the programme's contract allows (no shell ever sees them). */
export const PKG_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$/;
export const PKG_VERSION_RE = /^[A-Za-z0-9.+:~_-]{1,128}$/;
export const PKG_ARCH_RE = /^[A-Za-z0-9_.-]{1,32}$/;
const CVE_ID_RE = /^CVE-[0-9]{4}-[0-9]{4,7}$/;
const ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{1,63}$/;
const UNIT_RE = /^[A-Za-z0-9@._:\\-]{1,255}$/;
const ERROR_CODE_RE = /^[a-z0-9_.-]{1,64}$/;

/** A scan older than this is stale: its device is not compliant. */
export const LINUX_SCAN_STALE_HOURS = 24;
/** Bounds on one statement. */
export const MAX_LINUX_UPDATES = 2000;
/** A scan dated further ahead of the server's clock than this is refused. */
export const LINUX_SCAN_FUTURE_MS = 10 * 60_000;
/** A scan older than this when it arrives is refused (a replay of an old statement). */
export const LINUX_SCAN_MAX_AGE_MS = 7 * 24 * 3_600_000;

/** Text a device sent: printable, no control characters, bounded. */
function isPrintable(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}
const Text = (max: number) => z.string().min(1).max(max).refine(isPrintable, 'control characters are not allowed');
const TextOrNull = (max: number) => z.union([Text(max), z.null()]);
const Iso = z.string().datetime({ offset: true });
const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);
const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

export const SEVERITIES = ['critical', 'important', 'moderate', 'low', 'none'] as const;
export type LinuxSeverity = (typeof SEVERITIES)[number];
export const PM_KINDS = ['apt', 'dnf4', 'dnf5', 'yum', 'zypper', 'apk', 'none'] as const;
// 0.300 (pm.linux-dnf-excludepkgs-holds): 'excludepkgs', DNF's excludepkgs / exclude. Deploy the server before a worker that reports it: an older server refuses the kind.
export const HOLD_KINDS = ['apt-mark', 'pin', 'versionlock', 'zypper-lock', 'apk-pin', 'excludepkgs'] as const;
export const VIRT_KINDS = ['none', 'kvm', 'qemu', 'vmware', 'hyperv', 'xen', 'lxc', 'other', 'unknown'] as const;
export const OS_FAMILIES = ['debian', 'rhel', 'suse', 'alpine', 'unknown'] as const;

const Advisory = z.object({
  id: z.string().regex(ADVISORY_ID_RE),
  // Only an https address is kept; the console renders it as a plain link.
  url: z.union([z.string().max(500).url().refine((u) => u.startsWith('https://'), 'https only'), z.null()]),
}).strict();

export const LinuxUpdate = z.object({
  name: z.string().regex(PKG_NAME_RE),
  arch: z.string().regex(PKG_ARCH_RE),
  installed: z.union([z.string().regex(PKG_VERSION_RE), z.null()]),
  candidate: z.string().regex(PKG_VERSION_RE),
  repo: Text(200),
  origin: TextOrNull(200),
  sizeBytes: z.union([Count, z.null()]),
  security: z.union([z.boolean(), z.null()]),
  severity: z.union([z.enum(SEVERITIES), z.null()]),
  cves: z.array(z.string().regex(CVE_ID_RE)).max(200),
  advisories: z.array(Advisory).max(50),
  kernel: z.boolean(),
  essential: z.boolean(),
  held: z.boolean(),
  protected: z.boolean(),
}).strict();
export type LinuxUpdate = z.infer<typeof LinuxUpdate>;

const RefreshError = z.union([Text(300), z.object({ code: z.string().regex(ERROR_CODE_RE), message: Text(300) }).strict()]);

export const LinuxScanStatement = z.object({
  schema: z.literal(LINUX_SCAN_SCHEMA),
  endpointId: Id,
  identity: Hex64,
  scannedAt: Iso,
  bootId: z.string().regex(/^[0-9A-Fa-f-]{1,64}$/),
  uptimeSec: Count,
  os: z.object({
    id: z.string().regex(/^[a-z0-9._-]{1,32}$/),
    idLike: z.array(z.string().regex(/^[a-z0-9._-]{1,32}$/)).max(8),
    versionId: z.union([z.string().regex(/^[A-Za-z0-9._~+-]{1,32}$/), z.null()]),
    codename: z.union([z.string().regex(/^[A-Za-z0-9._-]{1,32}$/), z.null()]),
    family: z.enum(OS_FAMILIES),
    pretty: Text(128),
  }).strict(),
  arch: z.string().regex(PKG_ARCH_RE),
  kernel: z.object({ running: Text(128), newestInstalled: TextOrNull(128) }).strict(),
  virt: z.object({ kind: z.enum(VIRT_KINDS), container: z.union([z.boolean(), z.null()]), privileged: z.union([z.boolean(), z.null()]) }).strict(),
  proxmox: z.union([z.null(), z.object({ node: Text(64), pveVersion: Text(64), cluster: TextOrNull(64) }).strict()]),
  pm: z.object({
    kind: z.enum(PM_KINDS),
    version: z.string().max(64).refine(isPrintable),
    caps: z.object({
      security: z.enum(['full', 'partial', 'none']),
      severity: z.boolean(), cves: z.boolean(), downloadOnly: z.boolean(), versionSelect: z.boolean(), simulate: z.boolean(), holds: z.boolean(),
    }).strict(),
  }).strict(),
  refresh: z.object({ at: z.union([Iso, z.null()]), ok: z.union([z.boolean(), z.null()]), errors: z.array(RefreshError).max(20) }).strict(),
  updates: z.array(LinuxUpdate).max(MAX_LINUX_UPDATES),
  holds: z.array(z.object({ name: z.string().regex(PKG_NAME_RE), kind: z.enum(HOLD_KINDS) }).strict()).max(500),
  reboot: z.object({ required: z.union([z.boolean(), z.null()]), reason: TextOrNull(300), mechanism: z.string().max(64).refine(isPrintable) }).strict(),
  restartServices: z.union([z.array(z.string().regex(UNIT_RE)).max(200), z.null()]),
  autoUpdaters: z.array(z.object({ name: Text(64), enabled: z.union([z.boolean(), z.null()]), active: z.union([z.boolean(), z.null()]) }).strict()).max(20),
  health: z.object({
    rootFreeBytes: z.union([Count, z.null()]), rootInodesFree: z.union([Count, z.null()]), varFreeBytes: z.union([Count, z.null()]),
    pmLock: z.enum(['free', 'held', 'unknown']), pmDbOk: z.union([z.boolean(), z.null()]),
  }).strict(),
  errors: z.array(z.object({ code: z.string().regex(ERROR_CODE_RE), message: Text(500) }).strict()).max(50),
}).strict();
export type LinuxScanStatement = z.infer<typeof LinuxScanStatement>;

export type ParsedScan = { ok: true; statement: LinuxScanStatement } | { ok: false; code: string; message: string };

/**
 * The signed bytes as a statement for this computer, or why not. `expect` is
 * the authenticated computer: the statement must name its endpoint id and its
 * enrolment identity (§210), so one computer's statement can never be filed
 * under another. `latest` is the scan time already stored: an older or equal
 * one is a replay (equal is acknowledged, not stored again, by the caller).
 */
export function parseLinuxScan(bytes: Buffer | string, expect: { endpointId: string; identity: string }, now: Date): ParsedScan {
  let json: unknown;
  try { json = JSON.parse(typeof bytes === 'string' ? bytes : bytes.toString('utf8')); } catch { return { ok: false, code: 'scan_not_json', message: 'The signed scan does not parse.' }; }
  const st = LinuxScanStatement.safeParse(json);
  if (!st.success) {
    const first = st.error.issues[0];
    return { ok: false, code: 'scan_malformed', message: `The signed scan is not a ${LINUX_SCAN_SCHEMA} statement (${first ? `${first.path.join('.').slice(0, 80)}: ${first.message.slice(0, 80)}` : 'unreadable'}).` };
  }
  const s = st.data;
  if (s.endpointId !== expect.endpointId || s.identity !== expect.identity) return { ok: false, code: 'scan_wrong_device', message: 'The signed scan names another device or another enrolment identity.' };
  const at = Date.parse(s.scannedAt);
  if (at > now.getTime() + LINUX_SCAN_FUTURE_MS) return { ok: false, code: 'scan_in_future', message: 'The scan is dated in the future: the device clock is wrong.' };
  if (at < now.getTime() - LINUX_SCAN_MAX_AGE_MS) return { ok: false, code: 'scan_too_old', message: 'The scan is more than seven days old.' };
  const seen = new Set<string>();
  for (const u of s.updates) {
    const k = `${u.name}\u0000${u.arch}`;
    if (seen.has(k)) return { ok: false, code: 'scan_duplicate_package', message: `The scan lists ${u.name} (${u.arch}) twice.` };
    seen.add(k);
  }
  return { ok: true, statement: s };
}

// ── Inventory rows ──────────────────────────────────────────────────────────

export type InventorySource = 'worker_signed' | 'readonly_agent';

export interface InventoryFacts {
  source: InventorySource;
  scannedAt: Date;
  securityCoverage: 'full' | 'partial' | 'none' | null;
  refreshAt: Date | null;
  refreshOk: boolean | null;
  rebootRequired: boolean | null;
  restartServices: string[] | null;
  scanOk: boolean;
  errors: { code: string; message: string }[];
}

/** The stored Linux update inventory row's facts (LinuxUpdateInventory). Moved here from linux-updates.service.ts in 0.284 (§291). */
export function factsOf(inv: {
  source: string; scannedAt: Date; securityCoverage: string | null; refreshAt: Date | null; refreshOk: boolean | null;
  rebootRequired: boolean | null; restartServices: unknown; scanOk: boolean; errors: unknown;
} | null): InventoryFacts | null {
  if (!inv) return null;
  return {
    source: inv.source as InventoryFacts['source'], scannedAt: inv.scannedAt,
    securityCoverage: inv.securityCoverage as InventoryFacts['securityCoverage'], refreshAt: inv.refreshAt, refreshOk: inv.refreshOk,
    rebootRequired: inv.rebootRequired, restartServices: Array.isArray(inv.restartServices) ? inv.restartServices as string[] : null,
    scanOk: inv.scanOk, errors: Array.isArray(inv.errors) ? inv.errors as { code: string; message: string }[] : [],
  };
}

export interface PackageRow {
  name: string; arch: string; installed: string | null; candidate: string; repo: string; origin: string | null;
  sizeBytes: number | null; security: boolean | null; severity: LinuxSeverity | null; cves: string[];
  advisories: { id: string; url: string | null }[]; kernel: boolean; essential: boolean; held: boolean; protected: boolean;
}

/** The inventory facts a signed statement carries. A statement with errors, or no package manager, is a failed scan. */
export function inventoryFromStatement(s: LinuxScanStatement): InventoryFacts {
  const errors = s.errors.map((e) => ({ code: e.code, message: e.message }));
  if (s.pm.kind === 'none') errors.push({ code: 'no_package_manager', message: 'No supported package manager was found on this device.' });
  return {
    source: 'worker_signed',
    scannedAt: new Date(s.scannedAt),
    securityCoverage: s.pm.kind === 'none' ? null : s.pm.caps.security,
    refreshAt: s.refresh.at ? new Date(s.refresh.at) : null,
    refreshOk: s.refresh.ok,
    rebootRequired: s.reboot.required,
    restartServices: s.restartServices,
    scanOk: errors.length === 0,
    errors,
  };
}

/** A package as a row. A package manager that reports no security metadata leaves security unknown, whatever the row says. */
export function packageFromStatement(s: LinuxScanStatement, u: LinuxUpdate): PackageRow {
  const known = s.pm.caps.security !== 'none';
  return {
    name: u.name, arch: u.arch, installed: u.installed, candidate: u.candidate, repo: u.repo, origin: u.origin,
    sizeBytes: u.sizeBytes, security: known ? u.security : null, severity: known && s.pm.caps.severity ? u.severity : null,
    cves: [...new Set(u.cves)].sort(), advisories: u.advisories, kernel: u.kernel, essential: u.essential, held: u.held, protected: u.protected,
  };
}

/**
 * The read-only POSIX agent's UPDATE_SCAN, as inventory rows. Its titles are
 * `name version (installed old)` (apt, zypper) or `name version` (dnf), at
 * most 100. It never knows security, severity, the repository or the
 * architecture: those stay null or `unknown`, and a severity word it sends
 * (apt's `-security` pocket hint) is not read as security metadata. A title
 * that is not a package name and version in the contract's charsets is
 * dropped and counted.
 */
export function packagesFromReadonly(raw: unknown): { rows: PackageRow[]; dropped: number; rebootRequired: boolean | null } {
  const r = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
  const list = Array.isArray(r.pending) ? r.pending.slice(0, 100) : [];
  const rows: PackageRow[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  for (const it of list) {
    const title = it && typeof it === 'object' && typeof (it as Record<string, unknown>).title === 'string' ? ((it as Record<string, unknown>).title as string).slice(0, 300) : '';
    const parts = title.split(' ');
    const name = parts[0] ?? '';
    const candidate = parts[1] ?? '';
    let installed: string | null = null;
    if (parts.length === 4 && parts[2] === '(installed' && parts[3].endsWith(')')) installed = parts[3].slice(0, -1);
    else if (parts.length !== 2) { dropped++; continue; }
    if (!PKG_NAME_RE.test(name) || !PKG_VERSION_RE.test(candidate) || (installed !== null && !PKG_VERSION_RE.test(installed)) || seen.has(name)) { dropped++; continue; }
    seen.add(name);
    rows.push({
      name, arch: 'unknown', installed, candidate, repo: 'unknown', origin: null, sizeBytes: null, security: null, severity: null,
      cves: [], advisories: [], kernel: /^(linux-image|linux-modules|kernel|kernel-core|kernel-default)(-|$)/.test(name), essential: false, held: false, protected: false,
    });
  }
  const rb = r.rebootRequired;
  return { rows, dropped, rebootRequired: typeof rb === 'boolean' ? rb : null };
}

// ── Compliance ─────────────────────────────────────────────────────────────

export const COMPLIANCE_REASONS = {
  no_scan: 'No update scan has been received from this device.',
  scan_failed: 'The last scan failed or reported errors, so what is installed is not known.',
  scan_stale: `The last scan is more than ${LINUX_SCAN_STALE_HOURS} hours old.`,
  refresh_failed: 'The package manager could not refresh its repositories, so newer updates may be missing from the list.',
  refresh_unknown: 'Whether the repositories were refreshed before the scan is not known.',
  security_unknown: 'Which updates are security updates is not known for this device.',
  reboot_unknown: 'Whether this device needs a restart is not known.',
  reboot_required: 'This device needs a restart for installed updates to take effect.',
  security_pending: 'Security updates are available and not installed.',
} as const;
export type ComplianceReason = keyof typeof COMPLIANCE_REASONS;

export interface LinuxCompliance {
  /** True only when every fact is known and none is against it. Unknown is never compliant. */
  compliant: boolean;
  state: 'compliant' | 'not_compliant' | 'unknown';
  reasons: { code: ComplianceReason; words: string }[];
}

/**
 * Whether one Linux device is compliant. `inv` null is a device that never
 * reported. Any unknown fact makes the state `unknown` (never compliant); a
 * known fact against it makes it `not_compliant`.
 */
export function linuxCompliance(inv: InventoryFacts | null, updates: readonly Pick<PackageRow, 'security'>[], now: Date): LinuxCompliance {
  const reasons: ComplianceReason[] = [];
  let unknown = false;
  const add = (c: ComplianceReason, isUnknown: boolean) => { reasons.push(c); if (isUnknown) unknown = true; };
  if (!inv) add('no_scan', true);
  else {
    if (!inv.scanOk) add('scan_failed', true);
    if (now.getTime() - inv.scannedAt.getTime() > LINUX_SCAN_STALE_HOURS * 3_600_000) add('scan_stale', true);
    if (inv.refreshOk === false) add('refresh_failed', true);
    else if (inv.refreshOk === null) add('refresh_unknown', true);
    if (inv.source !== 'worker_signed' || inv.securityCoverage !== 'full' || updates.some((u) => u.security === null)) add('security_unknown', true);
    if (inv.rebootRequired === null) add('reboot_unknown', true);
    else if (inv.rebootRequired) add('reboot_required', false);
    if (updates.some((u) => u.security === true)) add('security_pending', false);
  }
  const state: LinuxCompliance['state'] = reasons.length === 0 ? 'compliant' : unknown ? 'unknown' : 'not_compliant';
  return { compliant: state === 'compliant', state, reasons: reasons.map((code) => ({ code, words: COMPLIANCE_REASONS[code] })) };
}

// ── Approval rules ─────────────────────────────────────────────────────────

const Hours = z.number().int().min(0).max(720);
const Reason = z.string().trim().min(3).max(200).refine(isPrintable, 'control characters are not allowed');

export const LinuxApprovalRules = z.object({
  schema: z.literal(LINUX_RULES_SCHEMA),
  /** Critical security updates are approved this many hours after the version was first seen; null: a person approves each. */
  criticalSecurityAfterHours: z.union([Hours, z.null()]),
  /** Other security updates; null: a person approves each. */
  securityAfterHours: z.union([Hours, z.null()]),
  /** Ordinary (known not security) updates are held this many days, then approved; null: a person approves each. */
  ordinaryAfterDays: z.union([z.number().int().min(0).max(90), z.null()]),
  /** How long a person's approval stands. */
  approvalValidDays: z.number().int().min(1).max(90),
  /** The customer requires a person for every update: no rule approves anything. */
  manualOnly: z.boolean(),
  /** Who may approve: anyone who may approve for this customer, or only its Business Owners. */
  approver: z.enum(['approver', 'business_owner']),
  /** Packages never approved, indefinitely (until null) or until a date. */
  exclusions: z.array(z.object({ name: z.string().regex(PKG_NAME_RE), until: z.union([Iso, z.null()]), reason: Reason }).strict()).max(200)
    .refine((a) => new Set(a.map((x) => x.name)).size === a.length, 'a package is excluded twice'),
  /** Repository rules: updates from `repo` always need a person, or are never approved. */
  repositories: z.array(z.object({ repo: Text(200), rule: z.enum(['manual', 'exclude']) }).strict()).max(50)
    .refine((a) => new Set(a.map((x) => x.repo)).size === a.length, 'a repository is listed twice'),
  /** An emergency policy: until `until`, security updates are approved this many hours after first seen. Never kernel, protected or essential ones, and never under manualOnly. */
  emergency: z.union([z.null(), z.object({ until: Iso, reason: Reason, securityAfterHours: z.number().int().min(0).max(24) }).strict()]),
}).strict();
export type LinuxApprovalRules = z.infer<typeof LinuxApprovalRules>;

/**
 * Templates for the rule editor. A template is a starting point a person
 * loads, edits and saves for one customer; nothing applies one by itself.
 */
export const LINUX_RULE_TEMPLATES: readonly { id: string; name: string; description: string; rules: LinuxApprovalRules }[] = Object.freeze([
  {
    id: 'balanced',
    name: 'Security first, ordinary updates held a week',
    description: 'Critical security updates approved 24 hours after they appear, other security updates after 72 hours, ordinary updates held 7 days. Kernel, protected and essential packages always need a person.',
    rules: { schema: LINUX_RULES_SCHEMA, criticalSecurityAfterHours: 24, securityAfterHours: 72, ordinaryAfterDays: 7, approvalValidDays: 14, manualOnly: false, approver: 'approver', exclusions: [], repositories: [], emergency: null },
  },
  {
    id: 'manual',
    name: 'A person approves every update',
    description: 'No update is approved by a rule.',
    rules: { schema: LINUX_RULES_SCHEMA, criticalSecurityAfterHours: null, securityAfterHours: null, ordinaryAfterDays: null, approvalValidDays: 14, manualOnly: true, approver: 'approver', exclusions: [], repositories: [], emergency: null },
  },
]);

/** Rules as stored, or null when unreadable (then nothing is approved by a rule). */
export function readRules(v: unknown): LinuxApprovalRules | null {
  const r = LinuxApprovalRules.safeParse(v);
  return r.success ? r.data : null;
}

/** Whether an emergency policy is in force. */
export function emergencyActive(rules: LinuxApprovalRules | null, now: Date): boolean {
  return !!rules?.emergency && Date.parse(rules.emergency.until) > now.getTime();
}

// ── The decision for one update ────────────────────────────────────────────

export const APPROVAL_STATUSES = ['requested', 'approved', 'denied', 'deferred', 'revoked', 'lapsed'] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];
export interface ApprovalRecord {
  id: string; version: string; repo: string; kind: 'package' | 'kernel'; status: ApprovalStatus;
  requestedById: string | null; decidedById: string | null; decidedAt: Date | null; reason: string | null;
  deferUntil: Date | null; expiresAt: Date | null;
}

export const DECISION_STATES = [
  'not_managed', 'held_on_device', 'excluded', 'denied', 'deferred', 'approved', 'requested', 'auto_approved', 'waiting', 'needs_approval',
] as const;
export type DecisionState = (typeof DECISION_STATES)[number];

export interface UpdateForDecision {
  name: string; arch: string; candidate: string; repo: string; source: InventorySource;
  security: boolean | null; severity: LinuxSeverity | null; kernel: boolean; essential: boolean; held: boolean; protected: boolean; firstSeenAt: Date;
}

export interface Decision {
  state: DecisionState;
  words: string;
  /** When a rule approves it (state `waiting` or `auto_approved`). */
  at: Date | null;
  /** The record in force for this exact version, if any. */
  approvalId: string | null;
  /** Whether a person may request, approve, deny or defer it now. */
  decidable: boolean;
  /** A kernel package: approved only on its own, as a kernel approval. */
  kernel: boolean;
  /** An approval for an earlier candidate that does not cover this one. */
  supersededVersion: string | null;
}

const fmt = (d: Date) => d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

/** Whether a record is in force for this version and repository at `now` (an approval past its expiry and a deferral past its date are not). */
export function inForce(a: ApprovalRecord, version: string, repo: string, now: Date): boolean {
  if (a.version !== version || a.repo !== repo) return false;
  if (a.status === 'approved') return !!a.expiresAt && a.expiresAt.getTime() > now.getTime();
  if (a.status === 'deferred') return !!a.deferUntil && a.deferUntil.getTime() > now.getTime();
  return a.status === 'requested' || a.status === 'denied';
}

/** Why a rule never approves this update, or null when a rule may. */
export function manualBecause(u: UpdateForDecision, rules: LinuxApprovalRules | null): string | null {
  if (u.kernel) return 'A kernel update: always approved by a person, as a separate kernel approval.';
  if (u.protected) return 'A protected (infrastructure) package: always approved by a person.';
  if (u.essential) return 'An essential package: always approved by a person.';
  if (!rules) return 'No approval rules are set for this customer: a person approves every update.';
  if (rules.manualOnly) return 'This customer requires a person to approve every update.';
  if (rules.repositories.some((r) => r.repo === u.repo && r.rule === 'manual')) return `Updates from ${u.repo} always need a person.`;
  if (u.security === null) return 'Whether this is a security update is not known, so no rule approves it.';
  return null;
}

/** The hours after first seen at which the rules approve this update, or null (a person approves it). */
export function ruleDelayHours(u: UpdateForDecision, rules: LinuxApprovalRules, now: Date): { hours: number; rule: string } | null {
  const emergency = emergencyActive(rules, now) && u.security === true ? rules.emergency!.securityAfterHours : null;
  let base: { hours: number; rule: string } | null = null;
  if (u.security === true && u.severity === 'critical' && rules.criticalSecurityAfterHours !== null) base = { hours: rules.criticalSecurityAfterHours, rule: 'critical security' };
  else if (u.security === true && rules.securityAfterHours !== null) base = { hours: rules.securityAfterHours, rule: 'security' };
  else if (u.security === false && rules.ordinaryAfterDays !== null) base = { hours: rules.ordinaryAfterDays * 24, rule: 'ordinary' };
  if (emergency !== null && (!base || emergency < base.hours)) return { hours: emergency, rule: 'emergency' };
  return base;
}

/**
 * The decision for one available update: what the rules, the device and the
 * people's records say about this exact candidate version. In order: the
 * read-only agent's rows are not managed; a hold on the device is respected;
 * an exclusion or an excluding repository rule; the record in force for this
 * exact version (denied, deferred, approved, requested); then the rules.
 * A record for any other version never applies: an approval of an earlier
 * candidate is reported as superseded and a new approval is needed.
 */
export function decideUpdate(u: UpdateForDecision, rules: LinuxApprovalRules | null, records: readonly ApprovalRecord[], now: Date): Decision {
  const base = { at: null as Date | null, approvalId: null as string | null, kernel: u.kernel, supersededVersion: null as string | null };
  if (u.source !== 'worker_signed') return { ...base, state: 'not_managed', decidable: false, words: 'Reported by the read-only agent: nothing is approved or installed until the Linux management worker reports this device.' };
  if (u.held) return { ...base, state: 'held_on_device', decidable: false, words: 'Held on the device (a package manager hold or pin). rem0te respects it.' };
  const ex = rules?.exclusions.find((e) => e.name === u.name && (e.until === null || Date.parse(e.until) > now.getTime()));
  if (ex) return { ...base, state: 'excluded', decidable: false, words: ex.until ? `Excluded until ${fmt(new Date(ex.until))}: ${ex.reason}` : `Excluded indefinitely: ${ex.reason}` };
  if (rules?.repositories.some((r) => r.repo === u.repo && r.rule === 'exclude')) return { ...base, state: 'excluded', decidable: false, words: `Updates from ${u.repo} are excluded by this customer's rules.` };

  const older = records.filter((a) => a.status === 'approved' && a.version !== u.candidate && !!a.expiresAt && a.expiresAt.getTime() > now.getTime())
    .sort((a, b) => (b.decidedAt?.getTime() ?? 0) - (a.decidedAt?.getTime() ?? 0))[0];
  const superseded = older ? older.version : null;
  const cur = records.find((a) => inForce(a, u.candidate, u.repo, now));
  if (cur) {
    const b = { ...base, approvalId: cur.id, supersededVersion: superseded };
    if (cur.status === 'denied') return { ...b, state: 'denied', decidable: true, words: `Denied: ${cur.reason ?? ''}`.trim() };
    if (cur.status === 'deferred') return { ...b, state: 'deferred', decidable: true, words: `Deferred until ${fmt(cur.deferUntil!)}: ${cur.reason ?? ''}`.trim() };
    if (cur.status === 'approved') return { ...b, state: 'approved', decidable: true, at: cur.decidedAt, words: `Approved by a person${cur.kind === 'kernel' ? ' (kernel approval)' : ''} for version ${u.candidate}, until ${fmt(cur.expiresAt!)}.` };
    return { ...b, state: 'requested', decidable: true, words: 'Approval requested: waiting for an approver (not the person who asked).' };
  }
  const changed = superseded ? ` An approval of ${superseded} does not cover ${u.candidate}: the candidate changed.` : '';
  const why = manualBecause(u, rules);
  if (why) return { ...base, supersededVersion: superseded, state: 'needs_approval', decidable: true, words: `Needs approval. ${why}${changed}` };
  const d = ruleDelayHours(u, rules!, now);
  if (!d) return { ...base, supersededVersion: superseded, state: 'needs_approval', decidable: true, words: `Needs approval. No rule approves ${u.security ? 'this security update' : 'ordinary updates'} for this customer.${changed}` };
  const at = new Date(u.firstSeenAt.getTime() + d.hours * 3_600_000);
  if (at.getTime() <= now.getTime()) return { ...base, supersededVersion: superseded, state: 'auto_approved', decidable: true, at, words: `Approved by the ${d.rule} rule (${d.hours} hours after version ${u.candidate} was first seen).` };
  return { ...base, supersededVersion: superseded, state: 'waiting', decidable: true, at, words: `The ${d.rule} rule approves it at ${fmt(at)} (${d.hours} hours after version ${u.candidate} was first seen).${changed}` };
}

// ── Requests and decisions by people ───────────────────────────────────────

export const DECISION_ACTIONS = ['request', 'approve', 'deny', 'defer', 'revoke'] as const;
export type DecisionAction = (typeof DECISION_ACTIONS)[number];
export const MAX_DECISION_ITEMS = 200;
export const MAX_DEFER_DAYS = 90;

const ItemRef = z.object({ endpointId: Id, name: z.string().regex(PKG_NAME_RE), arch: z.string().regex(PKG_ARCH_RE), version: z.string().regex(PKG_VERSION_RE) }).strict();
export type ItemRef = z.infer<typeof ItemRef>;

/** One request or decision, on one or many packages (bulk). */
export const DecisionInput = z.object({
  action: z.enum(['request', 'approve', 'deny', 'defer']),
  items: z.array(ItemRef).min(1).max(MAX_DECISION_ITEMS),
  reason: Reason,
  /** A deferral's end. */
  until: Iso.optional(),
  /** Set to approve kernel packages: they are approved on their own, never with anything else. */
  kernel: z.literal(true).optional(),
}).strict().superRefine((v, ctx) => {
  if (v.action === 'defer' && !v.until) ctx.addIssue({ code: 'custom', message: 'a deferral needs its end (until)' });
  if (v.action !== 'defer' && v.until) ctx.addIssue({ code: 'custom', message: 'only a deferral has an end' });
  if (v.kernel && v.action !== 'approve') ctx.addIssue({ code: 'custom', message: 'kernel is set only to approve kernel packages' });
  const keys = v.items.map((i) => `${i.endpointId}|${i.name}|${i.arch}`);
  if (new Set(keys).size !== keys.length) ctx.addIssue({ code: 'custom', message: 'a package is listed twice' });
});
export type DecisionInput = z.infer<typeof DecisionInput>;

export const RevokeInput = z.object({ ids: z.array(Id).min(1).max(MAX_DECISION_ITEMS), reason: Reason }).strict();

/** A deferral's end: after now, at most MAX_DEFER_DAYS ahead. */
export function deferUntilOk(until: string, now: Date): boolean {
  const t = Date.parse(until);
  return Number.isFinite(t) && t > now.getTime() + 60_000 && t <= now.getTime() + MAX_DEFER_DAYS * 86_400_000;
}

/**
 * Whether one item may take this action, given the current decision for the
 * exact version it names. Pure, so the unit suite proves the binding: an item
 * naming any version but the current candidate is refused (`version_changed`).
 */
export function itemRefusal(
  action: DecisionInput['action'],
  item: { version: string },
  cur: { candidate: string; decision: Decision; record: ApprovalRecord | null } | null,
  who: { userId: string; kernelAck: boolean },
): { code: string; message: string } | null {
  if (!cur) return { code: 'not_available', message: 'The device does not report this package as an available update.' };
  if (item.version !== cur.candidate) return { code: 'version_changed', message: `The device now reports version ${cur.candidate}, not ${item.version}: decide on the version it reports.` };
  const d = cur.decision;
  if (!d.decidable) return { code: 'not_decidable', message: d.words };
  if (action === 'approve') {
    if (d.kernel && !who.kernelAck) return { code: 'kernel_separate', message: 'A kernel update is approved on its own, as a kernel approval.' };
    if (!d.kernel && who.kernelAck) return { code: 'kernel_separate', message: 'A kernel approval names kernel packages only.' };
    if (!cur.record || cur.record.status !== 'requested') return { code: 'not_requested', message: 'An approval answers a request made by someone else: request it first.' };
    if (cur.record.requestedById === who.userId) return { code: 'self_approval', message: 'You requested this update: someone else must approve it.' };
    return null;
  }
  if (action === 'request') {
    if (cur.record && cur.record.status !== 'requested') return { code: 'already_decided', message: `Already ${cur.record.status} for this version.` };
    if (cur.record) return { code: 'already_requested', message: 'Already requested for this version.' };
    if (d.state === 'auto_approved') return { code: 'already_approved', message: 'Already approved by a rule.' };
    return null;
  }
  // deny, defer: on a request, or on an update nobody has decided.
  if (cur.record && cur.record.status !== 'requested') return { code: 'already_decided', message: `Already ${cur.record.status} for this version: revoke that first.` };
  return null;
}

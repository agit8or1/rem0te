import { z } from 'zod';
import { PolicyWindow, nextOccurrence } from '../actions/patch-policy';

/**
 * Linux reboots and service restarts, portal side (0.261, §263,
 * pm.linux-reboot, pm.linux-reboot-policy, pm.linux-reboot-verify,
 * pm.linux-services-restart). Pure: no Nest, no Prisma.
 *
 * The worker decides again on the computer (internal/action/linuxreboot.go):
 * this file decides what the portal will ask for at all. The rules that
 * never bend, whoever asks:
 *
 *  - Unknown never reboots on its own. A reboot on the "required" basis
 *    needs the latest signed scan to say `reboot.required: true`; null is not
 *    true. Automation (a schedule) asks only on that basis. Only people
 *    authorize a reboot whatever the scan says, and only where the policy
 *    allows it; their plan still needs its approvers.
 *  - Never a Proxmox VE node (batch 12's rolling-maintenance flow) and never
 *    a container (restarted from its host, batch 12).
 *  - One reboot in flight per computer; none again within the cooldown, and
 *    no more than the daily limit, unless a person explicitly overrides;
 *    automation halts at the limit.
 *  - Deferred while technicians or users are connected; past the policy's
 *    maximum deferrals it escalates (people are notified) and is never
 *    forced unless the policy says a person may.
 */

export const LINUX_REBOOT_POLICY_SCHEMA = 'rem0te-linux-reboot-policy/1';
/** A systemd service unit (internal/linuxpkg ServiceUnitRE). */
export const UNIT_RE = /^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,190}\.service$/;
/** Units never restarted through Rem0te (internal/linuxpkg neverRestart). */
const NEVER_RESTART = [
  /^rem0te-/,
  /^(dbus|dbus-broker|systemd-journald|systemd-logind|systemd-udevd|rustdesk|display-manager|gdm|gdm3|sddm|lightdm|xdm)\.service$/,
  /^(user|getty|serial-getty|container-getty|autovt)@/,
];
export function restartableUnit(u: string): boolean {
  return UNIT_RE.test(u) && !u.includes('..') && !NEVER_RESTART.some((re) => re.test(u));
}
export const KERNEL_RE = /^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/;
export const MAX_RESTART_UNITS = 16;
/** The id the package actions' install has (the contract's catalog list); D adds it. */
export const LINUX_INSTALL_ACTION = 'linux.packages.install';
/**
 * linux.packages.install's result field the ring gate reads. 0.261 named it
 * `linuxInstall` ahead of 0.259; at integration it is the field 0.259's worker
 * actually signs and the portal stores (internal/action LinuxPkgResult,
 * `linuxPackages`), read only when its `kind` is 'install' (installVerification).
 */
export const LINUX_INSTALL_RESULT_FIELD = 'linuxPackages';

/**
 * The policy options the owner's directive names (§7): never reboot; reboot
 * as soon as people authorize it; only when required; during the install
 * window; during a separate reboot window; manual approval required.
 */
export const REBOOT_MODES = ['never', 'when_authorized', 'when_required', 'install_window', 'reboot_window', 'manual_approval'] as const;
export type RebootMode = (typeof REBOOT_MODES)[number];
export const REBOOT_MODE_WORDS: Record<RebootMode, string> = {
  never: 'Never reboot through Rem0te',
  when_authorized: 'Reboot as soon as people authorize it',
  when_required: 'Only when the computer says a reboot is required',
  install_window: 'Only when required, inside the install plan\'s window',
  reboot_window: 'Only when required, inside a separate reboot window',
  manual_approval: 'Every reboot needs people\'s approval, never direct mode',
};

export const LinuxRebootPolicy = z.object({
  schema: z.literal(LINUX_REBOOT_POLICY_SCHEMA),
  mode: z.enum(REBOOT_MODES),
  /** The warning before the reboot, minutes (shutdown -r +N). */
  graceMinutes: z.number().int().min(1).max(240),
  /** Deferrals (people or technicians connected) before it escalates. */
  maxDeferrals: z.number().int().min(0).max(20),
  /** Past maxDeferrals, a person may ask for a reboot that does not wait for logged-in users. Never automation. */
  forceAfterMaxDeferrals: z.boolean(),
  /** No second reboot within this many hours unless a person overrides it. */
  cooldownHours: z.number().int().min(0).max(168),
  /** At most this many reboots of one computer in 24 hours; automation halts there. */
  maxPerDay: z.number().int().min(1).max(10),
  /** How long after the scheduled time the computer has to come back and report its check. */
  returnTimeoutMinutes: z.number().int().min(10).max(720),
  /** Services that must be active after the reboot. */
  requiredUnits: z.array(z.string().regex(UNIT_RE)).max(16).refine((u) => new Set(u).size === u.length, 'a unit is listed twice'),
  /** The separate reboot window, for mode reboot_window only. */
  rebootWindow: PolicyWindow.nullable(),
  /**
   * 0.301 (pm.linux-overdue-threshold-setting): a required reboot pending
   * longer than this many hours is overdue (the overview, the report and the
   * reboot_overdue notice). Optional: a policy saved before 0.301, or one
   * without it, is 72 h. Bounded 12 to 720 (linux-overview.ts).
   */
  overdueHours: z.number().int().min(12).max(720).optional(),
}).strict().superRefine((p, ctx) => {
  if ((p.mode === 'reboot_window') !== (p.rebootWindow !== null)) ctx.addIssue({ code: 'custom', path: ['rebootWindow'], message: 'a reboot window is set exactly when the mode is reboot_window' });
});
export type LinuxRebootPolicy = z.infer<typeof LinuxRebootPolicy>;

/**
 * What applies to a customer with no policy row: no automatic reboot at all;
 * people ask, and approvers approve. Not a template and not written anywhere.
 */
export const NO_POLICY: LinuxRebootPolicy = Object.freeze({
  schema: LINUX_REBOOT_POLICY_SCHEMA, mode: 'manual_approval', graceMinutes: 15, maxDeferrals: 3, forceAfterMaxDeferrals: false,
  cooldownHours: 6, maxPerDay: 2, returnTimeoutMinutes: 30, requiredUnits: [], rebootWindow: null,
}) as LinuxRebootPolicy;

/** Editable starting points, never applied unless someone saves one. The last is the owner's template (directive §5). */
export const REBOOT_POLICY_TEMPLATES: readonly { id: string; name: string; description: string; policy: LinuxRebootPolicy }[] = Object.freeze([
  { id: 'manual', name: 'People decide every reboot', description: 'Nothing reboots on its own; every reboot is asked for and approved by people, never in direct mode.', policy: { ...NO_POLICY } },
  { id: 'never', name: 'Never reboot', description: 'Rem0te never reboots these computers. Reboot them by hand.', policy: { ...NO_POLICY, mode: 'never' } },
  { id: 'required-install-window', name: 'When required, in the install window', description: 'A reboot only when the computer says one is required, inside the window of its install plan.', policy: { ...NO_POLICY, mode: 'install_window', graceMinutes: 10 } },
  {
    id: 'owner-sunday', name: 'Sunday 2–3 AM, New York, when required',
    description: 'Reboots only when required, Sundays 2–3 AM America/New_York (the owner\'s template: installs Saturday 10 PM to Sunday 2 AM, reboots Sunday 2–3 AM).',
    policy: { ...NO_POLICY, mode: 'reboot_window', graceMinutes: 10, rebootWindow: { days: ['sun'], start: '02:00', end: '03:00', timezone: 'America/New_York' } },
  },
]);

export function readPolicy(v: unknown): LinuxRebootPolicy | null {
  const p = LinuxRebootPolicy.safeParse(v);
  return p.success ? p.data : null;
}

/** What the decision reads about the computer, from its inventory (the latest scan). */
export interface RebootInventory {
  source: string;
  scannedAt: Date;
  rebootRequired: boolean | null;
  rebootReason: string | null;
  kernelRunning: string | null;
  kernelNewest: string | null;
  virt: unknown;
  proxmox: unknown;
}

export interface RebootContext {
  policy: LinuxRebootPolicy;
  /** No policy row: NO_POLICY applies. */
  policySet: boolean;
  trigger: 'person' | 'schedule';
  basis: 'required' | 'authorized';
  inventory: RebootInventory | null;
  /** A reboot already requested or scheduled. */
  inFlight: boolean;
  /** The last reboot that was scheduled (any outcome), and how many in the last 24 hours. */
  lastRebootAt: Date | null;
  rebootsLast24h: number;
  /** Deferrals since the last reboot that happened. */
  deferrals: number;
  technicianSessions: number;
  /** A person's explicit override of the cooldown and the daily limit. */
  overrideLimits: boolean;
  /** A person asking that logged-in users not stop the reboot. */
  ignoreSessions: boolean;
  /** linux.packages.install plans of this computer whose window is open or ahead. */
  installWindow: { notBefore: Date; notAfter: Date } | null;
  direct: boolean;
  now: Date;
}

export type RebootDecision =
  | { ok: true; expectedKernel: string | null; window: { startsAt: Date; endsAt: Date } }
  | { ok: false; code: string; message: string; defer?: true; escalate?: true };

const MAX_WINDOW_MS = 4 * 3_600_000;

/** The container and Proxmox facts of a scan, as stored. Unknown is null. */
export function hostKind(inv: Pick<RebootInventory, 'virt' | 'proxmox'>): { proxmoxNode: boolean; container: boolean | null } {
  const v = (inv.virt ?? null) as { kind?: unknown; container?: unknown } | null;
  const container = v?.kind === 'lxc' || v?.container === true ? true : v?.container === false ? false : null;
  return { proxmoxNode: inv.proxmox !== null && inv.proxmox !== undefined && typeof inv.proxmox === 'object', container };
}

/** The kernel a reboot is expected to come back on: the newest installed one when it is not the one running. */
export function expectedKernelOf(inv: Pick<RebootInventory, 'kernelRunning' | 'kernelNewest'>): string | null {
  const n = inv.kernelNewest;
  return n && KERNEL_RE.test(n) && n !== inv.kernelRunning ? n : null;
}

/** May a reboot be asked for now, and in which window? Every refusal says why, in words a technician can act on. */
export function rebootDecision(c: RebootContext): RebootDecision {
  const no = (code: string, message: string, extra: { defer?: true; escalate?: true } = {}): RebootDecision => ({ ok: false, code, message, ...extra });
  const inv = c.inventory;
  if (!inv || inv.source !== 'worker_signed') return no('NO_SIGNED_SCAN', 'This computer has no signed scan from the Linux management worker, so Rem0te does not know whether a reboot is required or what it is. Run Scan now first.');
  const k = hostKind(inv);
  if (k.proxmoxNode) return no('PROXMOX_NODE', 'This computer is a Proxmox VE node. Rem0te never reboots a node through linux.reboot@1: node reboots belong to the rolling-maintenance flow (one node per cluster at a time, with quorum, HA and migrations checked), which arrives with batch 12. Reboot it by hand following Proxmox\'s own procedure.');
  if (k.container === true) return no('LXC_CONTAINER', 'This computer is a container. Restart the container from its host: container restarts through the Proxmox host arrive with batch 12. linux.reboot@1 never reboots a container.');
  if (k.container === null) return no('CONTAINER_UNKNOWN', 'The latest scan could not tell whether this computer is a container, so Rem0te does not reboot it. Run Scan now; if it still cannot tell, reboot it by hand.');
  const p = c.policy;
  if (p.mode === 'never') return no('REBOOT_POLICY_NEVER', 'This customer\'s Linux reboot policy is "never reboot through Rem0te". Reboot by hand, or change the policy.');
  if (c.trigger === 'schedule') {
    if (c.basis !== 'required') return no('AUTOMATION_NEEDS_REQUIRED', 'Automation never authorizes a reboot: it asks only when the computer says one is required.');
    if (!['when_required', 'install_window', 'reboot_window'].includes(p.mode)) return no('AUTOMATION_NOT_ALLOWED', `This customer's policy (${REBOOT_MODE_WORDS[p.mode]}) does not let automation ask for a reboot.`);
  }
  if (c.basis === 'required') {
    if (inv.rebootRequired === null) return no('REBOOT_STATE_UNKNOWN', `The latest scan could not tell whether a reboot is required${inv.rebootReason ? ` (${inv.rebootReason})` : ''}. An unknown requirement never leads to a reboot: a person can authorize one explicitly where the policy allows it.`);
    if (inv.rebootRequired === false) return no('NO_REBOOT_REQUIRED', 'The latest scan says no reboot is required.');
  } else {
    if (['when_required', 'install_window', 'reboot_window'].includes(p.mode)) return no('AUTHORIZED_NOT_ALLOWED', `This customer's policy (${REBOOT_MODE_WORDS[p.mode]}) allows a reboot only when the computer says one is required.`);
  }
  if (p.mode === 'manual_approval' && c.direct) return no('DIRECT_NOT_ALLOWED', 'This customer\'s reboot policy needs people\'s approval for every reboot, and this customer is in direct mode on the approval signer. Ask the signer\'s operator to put it in signed mode, or change the policy.');
  if (c.inFlight) return no('REBOOT_IN_FLIGHT', 'A reboot of this computer is already requested or scheduled. One at a time: wait for it, or cancel its plan.');
  if (c.ignoreSessions) {
    if (c.trigger !== 'person') return no('IGNORE_SESSIONS_NOT_ALLOWED', 'Automation never reboots over logged-in users.');
    if (!p.forceAfterMaxDeferrals || c.deferrals < p.maxDeferrals) return no('IGNORE_SESSIONS_NOT_ALLOWED', `A reboot that does not wait for logged-in users is allowed only when the policy says so and after ${p.maxDeferrals} deferral(s); this computer has ${c.deferrals}.`);
  }
  if (c.trigger === 'schedule' && c.deferrals >= p.maxDeferrals && p.maxDeferrals > 0) return no('ESCALATED', `This computer's reboot was deferred ${c.deferrals} time(s), the policy's maximum. Automation stops here: a person decides.`, { escalate: true });
  if (c.technicianSessions > 0 && !c.ignoreSessions) {
    const escalate = c.deferrals + 1 >= p.maxDeferrals;
    return no('TECHNICIAN_CONNECTED', `${c.technicianSessions} technician session(s) are open on this computer, so the reboot is deferred.${escalate ? ' That is the policy\'s maximum deferrals: people are notified.' : ''}`, { defer: true, ...(escalate ? { escalate: true as const } : {}) });
  }
  const limits = !(c.trigger === 'person' && c.overrideLimits);
  if (c.rebootsLast24h >= p.maxPerDay && limits) return no('DAILY_LIMIT', `This computer was rebooted ${c.rebootsLast24h} time(s) in the last 24 hours, the policy's limit. Automation halts here; a person may override it explicitly.`);
  // A reboot scheduled for later still counts (its time is ahead of now); a cooldown of 0 is none.
  if (p.cooldownHours > 0 && c.lastRebootAt && c.now.getTime() - c.lastRebootAt.getTime() < p.cooldownHours * 3_600_000 && limits) {
    return no('COOLDOWN', `This computer was rebooted less than ${p.cooldownHours} hour(s) ago (cooldown). A person may override it explicitly.`);
  }
  const window = rebootWindow(c);
  if (!window) {
    if (p.mode === 'install_window') return no('NO_INSTALL_WINDOW', 'This policy reboots only inside an install plan\'s window, and this computer has no install plan whose window is open or ahead.');
    return no('NO_REBOOT_WINDOW', 'The policy\'s reboot window has no occurrence in the next five weeks.');
  }
  return { ok: true, expectedKernel: expectedKernelOf(inv), window };
}

/** The window the reboot plan is signed for: now (4 hours), the install plan's, or the next reboot window's. */
export function rebootWindow(c: Pick<RebootContext, 'policy' | 'installWindow' | 'now'>): { startsAt: Date; endsAt: Date } | null {
  const now = c.now;
  const cap = (s: Date, e: Date) => ({ startsAt: s, endsAt: new Date(Math.min(e.getTime(), s.getTime() + MAX_WINDOW_MS)) });
  switch (c.policy.mode) {
    case 'install_window': {
      const w = c.installWindow;
      if (!w || w.notAfter.getTime() <= now.getTime() + 5 * 60_000) return null;
      return cap(new Date(Math.max(now.getTime(), w.notBefore.getTime())), w.notAfter);
    }
    case 'reboot_window': {
      const w = c.policy.rebootWindow;
      const o = w ? nextOccurrence(now, w, new Date(now.getTime() + 35 * 86_400_000)) : null;
      if (!o) return null;
      return cap(new Date(Math.max(now.getTime(), o.start.getTime())), o.end);
    }
    default:
      return cap(now, new Date(now.getTime() + MAX_WINDOW_MS));
  }
}

// ── The check after the reboot ──────────────────────────────────────────────

export const REBOOT_CHECK_SCHEMA = 'rem0te-linux-reboot-check/1';
const BootId = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const Kernel = z.string().max(64);
export const RebootCheckStatement = z.object({
  schema: z.literal(REBOOT_CHECK_SCHEMA),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  identity: z.string().regex(/^[0-9a-f]{64}$/),
  jobId: z.string().regex(/^[a-f0-9]{32}$/),
  checkedAt: z.string().datetime(),
  scheduledFor: z.string().max(40),
  bootIdBefore: BootId,
  bootIdNow: z.union([BootId, z.literal('')]),
  rebooted: z.boolean(),
  kernelBefore: Kernel,
  kernelRunning: Kernel,
  expectedKernel: Kernel.nullable(),
  newestInstalled: Kernel.nullable(),
  pm: z.string().max(16),
  pmDbOk: z.boolean().nullable(),
  scanErrors: z.array(z.string().regex(/^[a-z_]{1,40}$/)).max(32).nullable(),
  units: z.array(z.object({ name: z.string().regex(UNIT_RE), state: z.string().regex(/^[a-z-]{1,24}$/) }).strict()).max(16).nullable(),
  verified: z.boolean(),
  failures: z.array(z.string().max(220)).max(40).nullable(),
}).strict();
export type RebootCheckStatement = z.infer<typeof RebootCheckStatement>;

/** What the portal recorded when the reboot was scheduled. */
export interface RebootRecordFacts {
  bootIdBefore: string | null;
  expectedKernel: string | null;
  requiredUnits: string[];
}

/** Words for each failure, for the console and the docs' recovery procedure. */
export const REBOOT_FAILURE_WORDS: Record<string, string> = {
  did_not_return: 'The computer did not come back and report within the policy\'s return timeout.',
  outcome_unknown: 'The computer took the reboot plan and never reported what it did.',
  boot_id_unchanged: 'The boot id did not change: the computer did not reboot.',
  boot_id_unreadable: 'The computer could not read its boot id after the reboot.',
  boot_id_mismatch: 'The check describes a different boot than the one this reboot recorded.',
  kernel_mismatch: 'The computer is not running the kernel the reboot was for.',
  pm_db_unknown: 'The package database\'s own check could not run, so consistency is unknown (never assumed).',
  pm_db_unhealthy: 'The package database reports unfinished or broken packages.',
  unit_not_active: 'A service that must be active after the reboot is not.',
  unit_not_reported: 'A service that must be active was not checked by the computer.',
};

/**
 * The portal's own verdict on a signed check: the worker's opinion is never
 * taken. Empty is verified. Unknown fails.
 */
export function rebootFailures(rec: RebootRecordFacts, s: RebootCheckStatement): string[] {
  const f: string[] = [];
  if (!rec.bootIdBefore || s.bootIdBefore !== rec.bootIdBefore) f.push('boot_id_mismatch');
  if (s.bootIdNow === '') f.push('boot_id_unreadable');
  else if (s.bootIdNow === s.bootIdBefore || !s.rebooted) f.push('boot_id_unchanged');
  if (rec.expectedKernel && s.kernelRunning !== rec.expectedKernel) f.push('kernel_mismatch');
  if (s.pmDbOk === null) f.push('pm_db_unknown');
  else if (!s.pmDbOk || (s.scanErrors ?? []).includes('pm_db_unhealthy')) f.push('pm_db_unhealthy');
  const units = new Map((s.units ?? []).map((u) => [u.name, u.state]));
  for (const u of rec.requiredUnits) {
    if (!units.has(u)) { if (s.rebooted) f.push(`unit_not_reported:${u}`); }
    else if (units.get(u) !== 'active') f.push(`unit_not_active:${u}`);
  }
  return [...new Set(f)];
}

/** One failure code in words. */
export function failureWords(code: string): string {
  const [k, unit] = code.split(':');
  const w = REBOOT_FAILURE_WORDS[k] ?? code;
  return unit ? `${w} (${unit})` : w;
}

// ── Service restarts ────────────────────────────────────────────────────────

/** Which of the asked units may be named in a plan: those the latest signed scan listed, restartable, each once. */
export function restartRefusal(units: unknown, listed: unknown): { ok: true; units: string[] } | { ok: false; code: string; message: string } {
  if (!Array.isArray(units) || units.length < 1 || units.length > MAX_RESTART_UNITS || units.some((u) => typeof u !== 'string')) return { ok: false, code: 'INVALID_REQUEST', message: `Name 1 to ${MAX_RESTART_UNITS} services.` };
  const us = units as string[];
  if (new Set(us).size !== us.length) return { ok: false, code: 'INVALID_REQUEST', message: 'A service is named twice.' };
  const bad = us.filter((u) => !restartableUnit(u));
  if (bad.length) return { ok: false, code: 'UNIT_NOT_RESTARTABLE', message: `${bad.slice(0, 3).join(', ')}: not a service Rem0te restarts (its own worker, the message bus, the journal, logind and session units are restarted by a reboot).` };
  if (!Array.isArray(listed)) return { ok: false, code: 'RESTART_STATE_UNKNOWN', message: 'The latest scan could not tell which services need a restart, so none can be named.' };
  const known = new Set((listed as unknown[]).filter((x): x is string => typeof x === 'string'));
  const not = us.filter((u) => !known.has(u));
  if (not.length) return { ok: false, code: 'UNIT_NOT_LISTED', message: `${not.slice(0, 3).join(', ')}: not listed by this computer's latest scan as needing a restart.` };
  return { ok: true, units: us };
}

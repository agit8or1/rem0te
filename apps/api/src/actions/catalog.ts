import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../integration/crypto';
import { LocalAdminRotateParams, RustdeskReinstallParams, RustdeskRotateParams } from './local-admin-params';
import { MAX_SCRIPT_OUTPUT_BYTES, ScriptBlock, ScriptRunParams, TIMEOUT_MINUTES, scriptPlanProblem } from './script-run';
import { AL_COLLECTIONS, AL_MAX_POLICY_BYTES, AL_MAX_RULES, composePolicy } from './applocker-policy';

/**
 * The approved-action catalog (v0.26) and the canonical plan an approver
 * signs. Shared, as code, by the portal and the approval signer; mirrored in
 * the Windows agent (tools/windows-installer/internal/action/catalog.go),
 * which is the copy that decides what actually runs.
 *
 * Thirty-eight actions. Starting the Print Spooler on one computer (0.26); installing
 * named Windows updates on a ring of computers (0.27); four maintenance
 * actions (0.32): restarting one service from a fixed allowlist, scheduling a
 * warned restart, canceling it, and collecting a fixed set of logs; (0.34)
 * running one approved script-library version whose exact SHA-256 is on
 * the approval signer's own allowlist; and (0.34) installing or
 * uninstalling one allowlisted winget package, pinned by version and
 * installer SHA-256; and (0.41) removing one installed program named by its
 * uninstall registry key, whose own registered uninstaller the agent runs;
 * and (0.45) controlling one Windows service (start, stop, restart, or its
 * startup type and nothing else) and ending one process named by its id,
 * name and creation time; and (0.250) removing the agent itself, with one
 * closed choice, RustDesk kept or removed; and (0.252) uninstalling one
 * installed Windows update named by its KB number; and (0.267) setting
 * the Removable Storage Access policy's read and write denial for a closed
 * list of device classes; and (0.268) rotating one
 * managed local administrator's password, escrowed encrypted to the portal's
 * key; and (0.269) applying
 * an AppLocker policy composed from closed rule rows in audit mode, and
 * enforcing chosen collections of that same policy; and (0.256) the Linux
 * worker's read-only health check, and (0.261) restarting Linux services that
 * need it and rebooting a Linux computer; and (0.275) the worker's Proxmox VE
 * discovery, a node's maintenance step and reboot, and a container's package
 * scan, install and restart (LXC Method B); and (0.276) a guest's named
 * snapshot before patching; and (0.309) the Linux RustDesk rotation and
 * script run; and (0.315, the owner's decision of 2026-12-28) installing or
 * removing one chosen Linux package, and (0.315.1) reinstalling RustDesk on
 * Linux from the signed release. Nothing here can carry a
 * command line, a path or a URL, and the script action names a hash, not
 * text — parameters are closed enums, bounded integers, update identities or
 * typed script arguments checked against a reviewed schema — so an AI
 * suggestion, a ticket or a compromised portal cannot turn a catalog entry
 * into arbitrary execution.
 */

export const PLAN_SCHEMA = 'rem0te-action-plan/1';
export const ENVELOPE_SCHEMA = 'rem0te-action-envelope/1';
/** Domain separation for the approval signature (also in the agent). */
export const PLAN_SIGNING_PREFIX = 'rem0te-action-plan-v1\n';

export type Risk = 'low' | 'high';

/** 0.293 (§300): the proposed ClientSt0r features a catalog action can be gated behind (P25). */
export const PEER_GATES = ['actions_r8_v1'] as const;
export type PeerGate = (typeof PEER_GATES)[number];

export interface CatalogAction {
  id: string;
  version: number;
  title: string;
  description: string;
  params: z.ZodType<Record<string, unknown>>;
  /** Shown on the approval page above the approve button, verbatim. */
  warnings: string[];
  /** What the agent checks afterwards. Nothing else is claimed. */
  verification: string;
  /** What this action can never tell you. */
  doesNotProve: string[];
  /** Risk from the plan alone: target class and count. */
  risk(targets: { deviceClass: string }[]): Risk;
  /** How many computers one signed plan may name. */
  maxTargets: number;
  /** How long after delivery a missing result becomes UNKNOWN. */
  resultDeadlineMinutes: number;
  /** Requestable one computer at a time from its Actions tab (false: only through its own workflow). */
  direct: boolean;
  /** 0.34: what ACTION_NOT_DIRECT tells someone who tries anyway (direct: false only). */
  indirectVia?: string;
  /**
   * Allowed for ClientSt0r (capabilities and action-proposals). The 0.32
   * maintenance actions are not: advertising them is a change to the
   * ticket-rmm contract that ClientSt0r has not agreed to. 0.280 (§287): it
   * is offered only when it is also `direct` (peerProposable below), because
   * a proposal goes through the one-computer Request path, which refuses
   * anything else with ACTION_NOT_DIRECT.
   */
  integration: boolean;
  /**
   * 0.293 (§300, cs.actions-r8-peer): a ClientSt0r feature that makes this
   * action proposable although `integration` is false. PROPOSED (P25,
   * `actions_r8_v1`) and NOT AGREED: it counts only when the caller says the
   * feature is active for that peer, which the integration layer decides from
   * P19's double opt-in (CLIENTST0R_PROPOSED_FEATURES names it AND the peer's
   * signed capabilities list it). Off, nothing changes: the action is not
   * advertised and a proposal for it is ACTION_NOT_IN_CATALOG. On, it is
   * still only a request: rem0te's approvers, signer, scope and risk rules
   * decide, as for any proposal.
   */
  peerGate?: PeerGate;
  /** Longest signed window, hours, when shorter than MAX_WINDOW_HOURS. The agent enforces the same. */
  maxWindowHours?: number;
  /** A capability the requester needs on top of actions:request — and that a reader needs to see the result's content. */
  requiresCapability?: 'computers:event_logs';
  /** What the requester ticks to confirm they read the warnings. */
  acknowledge: string;
  /** The one parameter a requester chooses, if any, and every value it may take. */
  choice?: { field: string; label: string; options: { value: string | number; label: string }[] };
  /**
   * 0.250 (§251): never signed in direct mode, so it always carries the
   * approvals its risk needs (two). validatePlanAction refuses a direct plan
   * for it, which the portal and the signer both run; the agent refuses one
   * too (its Precheck). windows.agent.remove, (0.267, the owner's decision
   * of 2026-12-22) windows.storage.removable, and (0.268, §271)
   * windows.localadmin.rotate, and (0.269, §272)
   * windows.applocker.apply and windows.applocker.enforce.
   */
  neverDirect?: true;
  /** 0.250: one sentence the approval page shows above everything else, as a destructive warning. 0.269: also windows.applocker.enforce. */
  destructive?: string;
  /**
   * 0.256 (§258): 'linux' for an action of the Linux management worker
   * (tools/windows-installer/cmd/rem0te-linux-worker). Its plans name the
   * worker build as their artifact and are handed only to the worker's own
   * poll; the Windows agent's catalog never contains one, and the worker's
   * contains nothing else (Action.Linux in catalog.go).
   */
  platform?: 'linux';
  /** 0.79 (§89): how this action is undone, the same kind and action as the agent's catalog. */
  rollback: Rollback;
  /** 0.79 (§89): whether running it again for the same parameters is harmless, the same flag as the agent's Repeatable. */
  repeat: Repeat;
}

/**
 * 0.79 (§89): how a catalog action is undone. `none`: nothing Rem0te can
 * send undoes it (`how` says what a person can do); `inverse`: another
 * catalog action, or the same one with other parameters, named by `via`;
 * `read_only`: it changes nothing. The agent's RollbackKinds, in the same
 * order (tools/windows-installer/internal/action/catalog.go).
 */
export const ROLLBACK_KINDS = ['none', 'inverse', 'read_only'] as const;
export type RollbackKind = (typeof ROLLBACK_KINDS)[number];
export interface Rollback {
  kind: RollbackKind;
  /** The catalog action that undoes it; only for `inverse`. */
  via?: string;
  /** One or two sentences for the console and the docs. */
  how: string;
}
/**
 * 0.79 (§89): safe to repeat means a second run of the same action with the
 * same parameters changes nothing the first did not, so the bounded retry
 * planned next (roadmap 2.2) may run it again. Nothing retries yet; this is
 * data, shown before the request and on the job.
 */
export interface Repeat { safe: boolean; why: string }

export const SERVICE_START: CatalogAction = {
  id: 'windows.service.start',
  version: 1,
  title: 'Start the Windows Print Spooler',
  description: 'Starts the Print Spooler service (Spooler) once. If it is already running, nothing is changed.',
  params: z.object({ service: z.literal('Spooler') }).strict(),
  warnings: [
    'Documents already waiting in the print queue may print immediately when the spooler starts. They cannot be recalled once sent to the printer.',
    'This starts the service once. It does not change its startup type, so it may be stopped again after a restart.',
  ],
  verification: 'The agent confirms the service is running 10 seconds after starting it and again 30 seconds after.',
  doesNotProve: ['that any document printed', 'that the printer works', 'why the spooler had stopped'],
  // Anything but a single standard workstation is high impact: two approvers.
  risk: (targets) => (targets.length !== 1 || targets.some((t) => t.deviceClass !== 'WORKSTATION') ? 'high' : 'low'),
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: true,
  acknowledge: 'I understand that documents already waiting may print as soon as the spooler starts, and cannot be recalled.',
  rollback: { kind: 'inverse', via: 'windows.service.control', how: 'Stop the spooler again from the Services tab. Anything that printed when it started cannot be recalled.' },
  repeat: { safe: true, why: 'Starting a running spooler changes nothing: the computer reports it was already running.' },
};

export const UPDATE_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Most updates one plan names; the agent enforces the same (patch.MaxPerPlan). */
export const MAX_UPDATES_PER_PLAN = 20;
/** Most computers in one ring plan; the agent enforces the same (action.MaxRingTargets). */
export const MAX_RING_TARGETS = 25;

export const UpdateIdentity = z.object({ updateId: z.string().regex(UPDATE_ID_RE), revision: z.number().int().min(1).max(1_000_000) }).strict();

/** Installable classifications (the agent's patch.Installable). */
export const INSTALLABLE_CLASSES = ['0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4', '28bc880e-0592-4cbf-8f95-c79b17911d5f', 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83'] as const;
const uniq = <T>(a: T[]) => new Set(a).size === a.length;
/** A patch policy's narrowing, as the agent parses it (internal/action/updates.go updateFilter). */
export const UpdateFilter = z.object({
  classifications: z.array(z.enum(INSTALLABLE_CLASSES)).min(1).max(4).refine(uniq, 'duplicate'),
  severities: z.array(z.enum(['Critical', 'Important', 'Moderate', 'Low', 'Unrated'])).min(1).max(5).refine(uniq, 'duplicate').optional(),
  excludeKbs: z.array(z.string().regex(/^KB[0-9]{4,10}$/)).min(1).max(50).refine(uniq, 'duplicate').optional(),
}).strict();

/**
 * An update plan's restart rule (0.34). Two fixed values, nothing to choose
 * beyond them: no delay, time, message or command. The agent has the same
 * two (updates.go RebootNever / RebootInWindow) and refuses anything else.
 *
 *   never                  the computer is never restarted (0.27–0.33).
 *   if_required_in_window  after the install, and only if Windows then says
 *                          a restart is required, the agent schedules one
 *                          through windows.reboot.schedule's own path: the
 *                          fixed warning, UPDATE_RESTART_WARNING_MINUTES
 *                          later, never while a RustDesk session is open (or
 *                          when it cannot tell), never after the plan's
 *                          signed window closes. Otherwise restart_deferred.
 */
export const UPDATE_REBOOT_RULES = ['never', 'if_required_in_window'] as const;
export type UpdateRebootRule = (typeof UPDATE_REBOOT_RULES)[number];
export const UpdateReboot = z.enum(UPDATE_REBOOT_RULES);
/** The fixed warning before an update plan's restart; the agent uses the same (UpdateRestartWarningMinutes). */
export const UPDATE_RESTART_WARNING_MINUTES = 15;
/** Does a plan's rule ask for no more than `allowed`? (never ≤ if_required_in_window) */
export const rebootWithin = (plan: unknown, allowed: UpdateRebootRule) =>
  UpdateReboot.safeParse(plan).success && UPDATE_REBOOT_RULES.indexOf(plan as UpdateRebootRule) <= UPDATE_REBOOT_RULES.indexOf(allowed);
/**
 * 0.54, at the owner's request ("no restart while someone is signed in — this
 * shouldn't be a thing as people leave themselves logged in"): a signed-in
 * Windows user never holds a restart back. Only a technician's RustDesk
 * session does, and only without the signed exception. Said wherever a
 * restart is offered.
 */
export const SIGNED_IN_USER_NOTE = `A signed-in user does not stop the restart. They see the ${UPDATE_RESTART_WARNING_MINUTES}-minute warning, and unsaved work is lost.`;
/**
 * 0.54, at the owner's request ("there should be an override exception
 * checkbox"): the explicit, per-request exception to the RustDesk-session
 * rule. A closed boolean, `ignoreRemoteSession: true`, present only when
 * ticked; never ticked by default. The agent still shows the fixed warning.
 */
export const IGNORE_REMOTE_SESSION_LABEL = 'Restart even if a technician is connected through RustDesk (their session is dropped)';
/** 0.54: the restart flags an agent before 0.54 refuses (closed params), and the version that accepts them. */
export const RESTART_FLAGS = ['onlyIfRequired', 'ignoreRemoteSession'] as const;
export const RESTART_FLAGS_MIN_AGENT = '0.54.0';
export const restartFlagsUsed = (params: unknown): string[] => RESTART_FLAGS.filter((k) => (params as Record<string, unknown> | null)?.[k] !== undefined);
/** Said wherever the restart rule is offered or described. */
export const REBOOT_UNPROVEN = 'The in-window restart has been tested against a simulated Windows only; it has not yet run on a real Windows computer.';

export const UPDATE_INSTALL: CatalogAction = {
  id: 'windows.update.install',
  version: 1,
  title: 'Install Windows updates',
  description: 'Downloads and installs the named Windows updates from Windows Update on each named device, then reports each update\'s result. It restarts a device only if the plan\'s restart rule allows it and Windows says a restart is required; by default it never does.',
  params: z.object({
    updates: z.array(UpdateIdentity).min(1).max(MAX_UPDATES_PER_PLAN)
      .refine((u) => new Set(u.map((x) => `${x.updateId}@${x.revision}`)).size === u.length, 'duplicate update'),
    reboot: UpdateReboot,
    // 0.54: the owner's exception to the RustDesk-session rule (see
    // IGNORE_REMOTE_SESSION_LABEL). Present only when true, and only beside
    // if_required_in_window; the agent honours it only from the signed plan.
    ignoreRemoteSession: z.literal(true).optional(),
    // 0.32: a plan signed under a patch policy carries the policy's filter,
    // and the agent applies it to Windows Update's own answer
    // (patch.InstallFiltered). It can only narrow what Eligible allows.
    allow: UpdateFilter.optional(),
  }).strict().refine((p) => !p.ignoreRemoteSession || p.reboot === 'if_required_in_window', 'ignoreRemoteSession only with if_required_in_window'),
  warnings: [
    'Installing updates changes the computer. An update can break a driver or an application, and some cannot be uninstalled.',
    'Many updates need a restart before they take effect. With the restart rule "never", the computer is not restarted: until someone restarts it, it keeps running the old code and reports "restart required".',
    `With the restart rule "restart if required, inside the window", a computer that Windows says needs a restart after the install shows the fixed restart warning and restarts ${UPDATE_RESTART_WARNING_MINUTES} minutes later: programs still open are closed without saving. ${SIGNED_IN_USER_NOTE} It does not restart while a technician is connected through RustDesk (or when it cannot tell) unless the plan carries the RustDesk-session exception, or if the restart would fall after the plan's window closes; it reports the restart deferred and leaves the computer as it is. ${REBOOT_UNPROVEN}`,
    'Updates download from Microsoft. People using the computer may notice it slow down while they install.',
    'Each computer installs only the named updates that Windows Update offers it and that are security, critical, rollup, ordinary, driver or definition updates. Feature upgrades, feature and service packs, tools and optional updates are never installed, and no licence is accepted on anyone\'s behalf.',
  ],
  verification: 'Each computer reports what Windows Update said for every named update, whether a restart is pending, and — under the in-window rule — whether it scheduled a restart and for when, or why it deferred it. A later scan, after any restart, shows whether the update took effect.',
  doesNotProve: ['that the update fixed any problem', 'that applications still work afterwards', 'that a scheduled restart happened (a later scan with no restart pending shows that)'],
  // Software installation is high impact on any computer, at any count.
  risk: () => 'high',
  maxTargets: MAX_RING_TARGETS,
  resultDeadlineMinutes: 6 * 60,
  direct: false,
  indirectVia: 'Windows updates are installed through a patch deployment, ring by ring, not one computer at a time.',
  integration: true,
  acknowledge: 'I understand that these updates change the computers, may need a restart, and that under the in-window rule the computers restart after a fixed warning.',
  rollback: { kind: 'inverse', via: 'windows.update.uninstall', how: 'Uninstall it from the device\'s Patches tab (Update history), one KB at a time, where Windows allows it. Servicing stack updates and permanent packages cannot be removed by anyone.' },
  repeat: { safe: true, why: 'Windows Update skips an update that is already installed, so a second run installs nothing and so restarts nothing for this plan.' },
};

// ── Maintenance actions (0.32) ──────────────────────────────────────────────
// Every one is high impact on any computer: two distinct approvers, always,
// and the agent recomputes that itself. Keep in step with
// tools/windows-installer/internal/action/{catalog,maintenance}.go.

/**
 * The only services windows.service.restart may name (the agent has the same
 * list and refuses anything else). Left out on purpose: security products and
 * the security subsystem, RPC, the event log, DNS Client (Windows 10+ will
 * not stop it) and Workstation (stopping it drops open files and mapped
 * drives). See docs/approved-actions.md.
 */
export const RESTARTABLE_SERVICES = [
  { name: 'Spooler', label: 'Print Spooler' },
  { name: 'wuauserv', label: 'Windows Update' },
  { name: 'BITS', label: 'Background Intelligent Transfer Service' },
  { name: 'W32Time', label: 'Windows Time' },
  { name: 'WinRM', label: 'Windows Remote Management' },
  { name: 'RustDesk', label: 'RustDesk (remote support)' },
] as const;
const SERVICE_NAMES = RESTARTABLE_SERVICES.map((s) => s.name) as unknown as [string, ...string[]];

/**
 * 0.192 ("Unlock remote desktop", the owner's request of 2026-12-12): the one
 * service whose restart may carry the signed `ignoreRemoteSession: true`.
 * RustDesk refuses every new connection while a session holds privacy mode,
 * and the agent's session check refused the restart that would end it. With
 * the flag the agent restarts RustDesk with sessions open, dropping them.
 * The agent's UnlockService is the same; agents before
 * UNLOCK_MIN_AGENT_VERSION refuse the field.
 */
export const UNLOCK_SERVICE = 'RustDesk' as const;
export const UNLOCK_MIN_AGENT_VERSION = '0.192.0';
export const UNLOCK_REASON = 'Unlock remote desktop: end RustDesk sessions (privacy mode)';
/** The plan is the RustDesk restart with the signed exception. */
export function restartUnlocks(params: unknown): boolean {
  return SERVICE_RESTART.params.safeParse(params).success
    && (params as Record<string, unknown>).ignoreRemoteSession === true;
}

export const SERVICE_RESTART: CatalogAction = {
  id: 'windows.service.restart',
  version: 1,
  title: 'Restart a Windows service',
  description: 'Stops one service from a fixed list and starts it again, then checks it is running. If it was stopped, it is only started.',
  // Exactly { service }, or (0.192) exactly { service: 'RustDesk',
  // ignoreRemoteSession: true }. The flag is never false and never beside
  // another service.
  params: z.union([
    z.object({ service: z.enum(SERVICE_NAMES) }).strict(),
    z.object({ service: z.literal(UNLOCK_SERVICE), ignoreRemoteSession: z.literal(true) }).strict(),
  ]),
  warnings: [
    'Whatever the service was doing stops: print jobs being sent, a download in progress, a Windows Update scan, a WinRM session.',
    'Restarting RustDesk disconnects anyone connected through it. The computer skips it if a RustDesk session is open, or if it cannot tell, unless the request is Unlock remote desktop (0.192), which ends every open RustDesk session on purpose and with it privacy mode. If RustDesk does not come back, nobody can connect remotely until someone at the computer fixes it.',
    'Windows refuses to stop a service that other running services depend on; the restart then fails and nothing else is stopped.',
    'The startup type is not changed: a disabled service stays disabled and the start fails.',
  ],
  verification: 'The agent records the state before, after the stop, and 10 and 30 seconds after the start.',
  doesNotProve: ['that whatever was failing now works', 'why the service had stopped or misbehaved'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: false,
  peerGate: 'actions_r8_v1',
  acknowledge: 'I understand that the service stops for a moment, and that restarting RustDesk disconnects anyone connected.',
  choice: { field: 'service', label: 'Service', options: RESTARTABLE_SERVICES.map((s) => ({ value: s.name, label: `${s.label} (${s.name})` })) },
  rollback: { kind: 'none', how: 'Usually nothing to undo: the service ends running, as it was. If it had been stopped, it can be stopped again from the Services tab (except RustDesk, which is kept running).' },
  repeat: { safe: true, why: 'It always ends with the service running. Each run interrupts the service once more, and a RustDesk restart still waits for no open session unless it is an Unlock remote desktop request.' },
};

/** Restart warning bounds, minutes; the agent enforces the same. */
export const MIN_RESTART_DELAY_MINUTES = 5;
export const MAX_RESTART_DELAY_MINUTES = 24 * 60;
const DELAYS = [5, 15, 30, 60, 120, 240, 480, 1440];

export const REBOOT_SCHEDULE: CatalogAction = {
  id: 'windows.reboot.schedule',
  version: 1,
  title: 'Schedule a restart',
  description: 'Shows a fixed restart warning on the device and restarts it when the chosen delay has passed (5 minutes to 24 hours after the device receives the plan). Never immediately. It can be scheduled for a date and time up to 14 days ahead (0.54), and asked to restart only if Windows reports a restart required.',
  // 0.54: two optional flags, each present only when true (RestartFlags on the agent).
  params: z.object({
    delayMinutes: z.number().int().min(MIN_RESTART_DELAY_MINUTES).max(MAX_RESTART_DELAY_MINUTES),
    onlyIfRequired: z.literal(true).optional(),
    ignoreRemoteSession: z.literal(true).optional(),
  }).strict(),
  warnings: [
    'When the delay ends, Windows closes every program still open without saving. Anything not saved by then is lost.',
    SIGNED_IN_USER_NOTE.replace(`the ${UPDATE_RESTART_WARNING_MINUTES}-minute warning`, 'the warning'),
    'The person at the computer sees this warning, in this wording: "Your IT support provider has scheduled a restart of this computer for <time> (in <N> minutes). Please save your work and close your programs before then: programs still open will be closed without saving. Approved maintenance, reference <job>."',
    'The delay counts from when the computer receives the approved plan, at its next check-in after approval. The plan expires unrun if that is not within 2 hours of its start.',
    'The computer skips the restart if a technician is connected through RustDesk, or if it cannot tell — unless the plan carries the RustDesk-session exception, which restarts anyway and drops the session. It checks once, when it schedules: someone who connects afterwards sees the Windows warning on screen.',
    'With "only if a restart is required", the computer decides when it receives the plan, from Windows\' own pending-restart state; if none is pending it does nothing. That option needs the 0.54 agent.',
    'It can be canceled with "Cancel a scheduled restart", which needs its own approvals: approve that early if you may need it.',
  ],
  verification: 'The agent reports the time it scheduled the restart for. It cannot report the restart itself: that is seen as a new boot time in the inventory afterwards.',
  doesNotProve: ['that the computer restarted', 'that a restart fixed anything', 'that nobody lost unsaved work'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: false,
  peerGate: 'actions_r8_v1',
  maxWindowHours: 2,
  acknowledge: 'I understand that programs still open when the delay ends are closed without saving.',
  choice: { field: 'delayMinutes', label: 'Warning before the restart', options: DELAYS.map((m) => ({ value: m, label: m < 60 ? `${m} minutes` : m === 60 ? '1 hour' : `${m / 60} hours` })) },
  rollback: { kind: 'inverse', via: 'windows.reboot.cancel', how: 'Cancel the scheduled restart before its warning runs out. Once the computer has restarted there is nothing to undo, and unsaved work does not come back.' },
  repeat: { safe: false, why: 'Once the first restart has happened, a second run restarts the computer again. While the first is still pending, Windows refuses the second (restart already scheduled).' },
};

export const REBOOT_CANCEL: CatalogAction = {
  id: 'windows.reboot.cancel',
  version: 1,
  title: 'Cancel a scheduled restart',
  description: 'Cancels the restart or shutdown Windows has pending on this device, if there is one.',
  params: z.object({}).strict(),
  warnings: [
    'This cancels whatever restart or shutdown is pending on the computer, including one a person or another tool scheduled there, not only one scheduled from here.',
    'It needs its own two approvals and runs at the computer\'s next check-in after them. A restart whose delay ends first is not stopped.',
  ],
  verification: 'The agent reports whether a pending restart was canceled, or that none was pending.',
  doesNotProve: ['that no restart happens later for another reason'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: false,
  peerGate: 'actions_r8_v1',
  acknowledge: 'I understand that this cancels any pending restart on the computer.',
  rollback: { kind: 'inverse', via: 'windows.reboot.schedule', how: 'Schedule a new restart. It cannot bring back the canceled one at its original time or with its original message.' },
  repeat: { safe: true, why: 'With no restart pending the computer reports no change and does nothing.' },
};

export const LOGS_COLLECT: CatalogAction = {
  id: 'windows.logs.collect',
  version: 1,
  title: 'Collect logs',
  description: 'Collects a fixed set of logs: Critical and Error events from the System and Application logs in the last 24 hours (at most 50 each), the agent\'s record of approved actions, the end of the agent\'s own log, and the end of the newest RustDesk service log. At most 12 KB from each and 40 KB in all.',
  params: z.object({}).strict(),
  warnings: [
    'Event and log text can name people, computers, files and network addresses. User-profile paths, long tokens and anything written as a password, secret, token or key are redacted, on the computer and again on receipt; other personal details may remain.',
    'Only people who may read this computer\'s event logs see what is collected.',
  ],
  verification: 'The collected text is shown on this computer\'s Actions tab, source by source, with what was shortened or missing.',
  doesNotProve: ['that the logs are complete', 'that nothing else went wrong outside the collected sources'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: false,
  requiresCapability: 'computers:event_logs',
  acknowledge: 'I understand that the collected text may include personal details that redaction does not catch.',
  rollback: { kind: 'read_only', how: 'Nothing to undo: it only reads. Nothing on the computer changes.' },
  repeat: { safe: true, why: 'It only reads; a second run collects a newer copy.' },
};

// ── Running an approved library script (0.34) ───────────────────────────────
// The one entry whose effect is not fixed by the catalog: it runs a script.
// It can only name a library version whose exact SHA-256 the approval signer
// put on its OWN allowlist after its approvers read the content
// (script-run.ts, docs/script-library.md). Parameters are closed — a
// version, its hash, typed arguments, a timeout from a fixed list — and the
// arguments are checked against the version's declared schema by the
// portal, the signer and the agent. Always high impact; never offered to
// ClientSt0r; requested through the script-run module, not the Actions tab.

export const SCRIPT_RUN: CatalogAction = {
  id: 'windows.script.run', // = SCRIPT_RUN_ACTION; written out so the catalog's ids read as one list (§ 14)
  version: 1,
  title: 'Run an approved script',
  description: `Runs one approved script-library version, whose exact SHA-256 the approval signer has on its own allowlist, as SYSTEM in Windows PowerShell (no profile, not interactive) in a fresh temporary folder, with the declared arguments. Stopped at the timeout (${TIMEOUT_MINUTES.join(', ')} minutes); the first ${MAX_SCRIPT_OUTPUT_BYTES / 1024} KB of each of its output and error streams are kept, redacted.`,
  params: ScriptRunParams,
  warnings: [
    'The script runs as SYSTEM with full PowerShell: it can do anything an administrator can on each computer. The timeout, the output limits and the temporary folder limit accidents; they do not stop a script that means harm. Read the script before you approve.',
    'The agent runs exactly the bytes whose SHA-256 is shown here and refuses any others. Approving this plan approves those bytes, with these arguments, on these computers.',
    'A script stopped at its timeout may have done part of its work. Everything it started is stopped with it.',
    'Its output can contain personal details redaction does not catch. Output is kept for 90 days and shown on each computer\'s Actions tab.',
  ],
  verification: 'Each computer reports the script\'s exit code, whether it was stopped at the timeout, how long it ran, and its output and errors (bounded and redacted, on the computer and again on receipt).',
  doesNotProve: ['that the script did what its description says', 'that a zero exit code means success, unless the script makes it so', 'that nothing else changed'],
  risk: () => 'high',
  maxTargets: MAX_RING_TARGETS,
  // The longest timeout, plus a heartbeat or two either side.
  resultDeadlineMinutes: 90,
  direct: false,
  indirectVia: 'Scripts are run from an approved version in the script library, which names the script and its allowlist entry.',
  integration: false,
  acknowledge: 'I understand that this runs the script as SYSTEM on every computer named, and that a stopped script may have done part of its work.',
  rollback: { kind: 'none', how: 'What a script changes is its own. Its library version should say how to undo it, and undoing it is another approved script.' },
  repeat: { safe: false, why: 'The catalog cannot know whether a script does the same thing twice, so a run is never treated as safe to repeat.' },
};

// ── Software deployment (0.34) ─────────────────────────────────────────────
// Install or uninstall one allowlisted winget package, pinned by version and
// installer SHA-256. Keep in step with
// tools/windows-installer/internal/action/software.go: the agent re-checks
// every value below, downloads with winget, hashes the installer itself and
// refuses a mismatch before installing (docs/software-deployment.md).

/** A winget package identifier: dot-separated segments; never starts with '-', no spaces, quotes or shell characters. */
// eslint-disable-next-line security/detect-unsafe-regex -- every repetition starts with a literal '.', which the segment class excludes: no overlap to backtrack over
export const PACKAGE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9+_-]{0,63}(\.[A-Za-z0-9+_-]{1,64}){1,7}$/;
export const PACKAGE_ID_MAX = 128;
/** A package (or detected) version: never starts with '-'. */
export const SOFTWARE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
export const SHA256_RE = /^[0-9a-f]{64}$/;
/** An installed program's display name, as Programs and Features shows it. */
export const DISPLAY_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()+&,'-]{0,119}$/;
/** An uninstall registry subkey name (no backslash: one key, never a path). */
export const UNINSTALL_KEY_RE = /^[A-Za-z0-9{}][A-Za-z0-9{}._+ -]{0,127}$/;
const FILE_SEGMENT_RE = /^[A-Za-z0-9 ._()+-]{1,64}$/;
/** A file under Program Files: up to 8 plain segments, the last an .exe or .dll. Read for its version only. */
export function fileUnderBaseOk(f: string): boolean {
  if (typeof f !== 'string' || f.length < 1 || f.length > 200) return false;
  const segs = f.split('\\');
  if (segs.length > 8) return false;
  if (!segs.every((s) => FILE_SEGMENT_RE.test(s) && s !== '.' && s !== '..' && !s.startsWith(' ') && !s.endsWith(' ') && !s.endsWith('.'))) return false;
  return /\.(exe|dll)$/i.test(segs[segs.length - 1]);
}
const SwVersion = z.string().regex(SOFTWARE_VERSION_RE);
const Compare = z.enum(['gte', 'eq']);
/** How a computer tells the package is there: three closed forms, nothing that runs. */
export const Detection = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('display_name'), name: z.string().regex(DISPLAY_NAME_RE), match: z.enum(['exact', 'prefix']), compare: Compare, version: SwVersion }).strict(),
  z.object({ kind: z.literal('uninstall_key'), key: z.string().regex(UNINSTALL_KEY_RE), compare: Compare, version: SwVersion }).strict(),
  z.object({ kind: z.literal('file_version'), base: z.enum(['ProgramFiles', 'ProgramFilesX86']), file: z.string().refine(fileUnderBaseOk, 'a file under the base: plain segments, ending .exe or .dll'), compare: Compare, version: SwVersion }).strict(),
]);
export type Detection = z.infer<typeof Detection>;
/** The closed parameters both software actions sign. */
export const SoftwareParams = z.object({
  packageId: z.string().max(PACKAGE_ID_MAX).regex(PACKAGE_ID_RE),
  version: SwVersion,
  installerSha256: z.string().regex(SHA256_RE),
  scope: z.literal('machine'),
  detection: Detection,
}).strict();
export type SoftwareParams = z.infer<typeof SoftwareParams>;
/** What the approval page shows about a software plan. Signed, never consulted by the agent. */
export const SoftwareDisplay = z.object({
  name: z.string().max(120), publisher: z.string().max(120).nullable(),
  hashSource: z.enum(['winget_pkgs', 'admin_pasted']), manifestSha256: z.string().regex(SHA256_RE).nullable(),
  entryId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/), entryRevision: z.number().int().min(1),
}).strict();

export const SOFTWARE_INSTALL: CatalogAction = {
  id: 'windows.software.install',
  version: 1,
  title: 'Install software (winget)',
  description: 'Installs one allowlisted winget package at one exact version, machine-wide and silently. The device downloads it from winget\'s own source, hashes the installer itself and installs only if the hash is the one pinned here.',
  params: SoftwareParams,
  warnings: [
    'Installing software changes the computer. An installer can replace files, add services or startup items, and change other programs.',
    'The installer comes from the winget community source (winget-pkgs), not from rem0te. Its hash is pinned and checked by each computer before installing; who published the package is the package\'s own claim.',
    'Some installers close running copies of the program, or need a restart before the program works. This plan never restarts a computer.',
    'Dependencies are not installed. A package that needs another one needs it as its own catalog entry, installed first.',
    'Accepting the package and source agreements is part of the plan: winget is told the agreements are accepted on the business\'s behalf.',
  ],
  verification: 'Each computer reports the hash it computed, winget\'s exit code, and what the detection rule saw before and after.',
  doesNotProve: ['that the program works', 'that the publisher is who the package claims', 'that nothing else changed on the computer'],
  // Software installation is high impact on any computer, at any count.
  risk: () => 'high',
  maxTargets: MAX_RING_TARGETS,
  resultDeadlineMinutes: 90,
  direct: false,
  indirectVia: 'Software is installed from the software catalog, as a deployment (one computer, or a canary and rings).',
  integration: false,
  acknowledge: 'I understand that this installs software on the computers, and that I accept the package and source agreements on the business\'s behalf.',
  rollback: { kind: 'inverse', via: 'windows.software.uninstall', how: 'Uninstall the same package from the Software tab. An install that upgraded an older version does not bring that version back.' },
  repeat: { safe: true, why: 'The computer checks the detection rule first: a package already installed is reported as no change and nothing is run.' },
};

export const SOFTWARE_UNINSTALL: CatalogAction = {
  id: 'windows.software.uninstall',
  version: 1,
  title: 'Uninstall software (winget)',
  description: 'Uninstalls one allowlisted winget package, machine-wide and silently, then checks with the detection rule that it is gone.',
  params: SoftwareParams,
  warnings: [
    'Uninstalling removes the program for everyone on the computer. Its settings and data may be removed with it.',
    'Running copies of the program may be closed without saving.',
    'It removes whatever version of the package winget finds installed, not only the version pinned here.',
  ],
  verification: 'Each computer reports winget\'s exit code and whether the detection rule still finds the program afterwards.',
  doesNotProve: ['that every file and setting was removed', 'that nothing depended on the program'],
  risk: () => 'high',
  maxTargets: MAX_RING_TARGETS,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Software is uninstalled from the software catalog, as a deployment (one computer, or a canary and rings).',
  integration: false,
  acknowledge: 'I understand that this removes the program for everyone on the computers.',
  rollback: { kind: 'inverse', via: 'windows.software.install', how: 'Install the catalog\'s pinned version again. That may not be the version removed, and settings or data the uninstaller deleted do not come back.' },
  repeat: { safe: true, why: 'The computer checks the detection rule first: a package not installed is reported as no change and nothing is run.' },
};

// Remove one installed program by its uninstall key (0.41). Keep in step with
// tools/windows-installer/internal/action/remove.go: the plan names the key,
// its registry view and the DisplayName expected there — never a command —
// and the agent reads the key itself, refuses if it names another program,
// and runs only msiexec /x for an MSI product, the key's own
// QuietUninstallString, or (0.42) one of the closed silent forms it
// recognises in the key's UninstallString — Inno Setup, NSIS, Chromium
// (docs/software-deployment.md). RustDesk and Rem0te are never removed.

/** An uninstall subkey name, as Programs and Features lists it (no backslash: one key, never a path). */
export const PROGRAM_KEY_RE = /^[A-Za-z0-9{}][A-Za-z0-9{}()._+ ,&'!-]{0,127}$/;
/** The DisplayName the plan expects to find there. Compared on the computer, never run. */
// eslint-disable-next-line no-control-regex -- refusing control characters is the point
export const PROGRAM_NAME_RE = /^[^\x00-\x1f\x7f"<>\\]{1,200}$/;
export const programNameOk = (s: string) => PROGRAM_NAME_RE.test(s) && s.trim() === s;
/**
 * 0.42: never removed from here — RustDesk is how the computer is reached at
 * all, and Rem0te is the agent and tray. The same expression as the agent's
 * ProtectedProgramPattern (remove.go), case-insensitive, matched against the
 * display name and the key.
 */
export const PROTECTED_PROGRAM_RE = /^(?:rustdesk|rem0te|reboot ?remote)(?:[^a-z0-9]|$)/i;
export const isProtectedProgram = (key: string | null | undefined, name: string | null | undefined) =>
  PROTECTED_PROGRAM_RE.test((name ?? '').trim()) || PROTECTED_PROGRAM_RE.test(key ?? '');
/** The removal kinds the inventory collector reports (0.42); the first five are removable. */
export const REMOVAL_KINDS = ['msi', 'quiet', 'inno', 'nsis', 'chromium', 'office', 'driver', 'none'] as const;
export type RemovalKind = (typeof REMOVAL_KINDS)[number];
export const REMOVABLE_KINDS: ReadonlySet<RemovalKind> = new Set(['msi', 'quiet', 'inno', 'nsis', 'chromium']);
/** The closed parameters windows.software.remove signs. */
export const RemoveParams = z.object({
  key: z.string().regex(PROGRAM_KEY_RE),
  view: z.enum(['64', '32']),
  displayName: z.string().refine(programNameOk, 'a display name without control characters, quotes, angle brackets or backslashes'),
}).strict();
export type RemoveParams = z.infer<typeof RemoveParams>;

export const SOFTWARE_REMOVE: CatalogAction = {
  id: 'windows.software.remove',
  version: 1,
  title: 'Remove an installed program',
  description: 'Removes one program Programs and Features lists, by its uninstall registry key. The device reads the key itself and runs only Windows Installer (msiexec /x, for an MSI product), the program\'s own registered silent uninstall command, or its registered uninstaller in one of the silent forms the agent recognises (Inno Setup, NSIS, Chromium). RustDesk and Rem0te are never removed.',
  params: RemoveParams,
  warnings: [
    'Uninstalling removes the program for everyone on the computer. Its settings and data may be removed with it.',
    'Running copies of the program may be closed without saving.',
    'For a program that is not a Windows Installer product, what runs is the uninstaller the program registered: its QuietUninstallString, or its UninstallString with the silent switch that installer type defines (Inno Setup /VERYSILENT, NSIS /S, Chromium --force-uninstall). rem0te did not write it and cannot vouch for what it does. A program whose uninstaller is of no form the agent recognises is refused rather than left waiting for a click.',
    'This plan never restarts the computer.',
  ],
  verification: 'The computer checks that the uninstall key names the program this plan was made for before running anything, and reports whether the key is gone afterwards.',
  doesNotProve: ['that every file and setting was removed', 'that nothing depended on the program'],
  risk: () => 'high',
  // A key is one computer's.
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'An installed program is removed from the computer\'s Software tab (Installed software, Uninstall).',
  integration: false,
  acknowledge: 'I understand that this removes the program for everyone on the computer, by running its own uninstaller.',
  rollback: { kind: 'none', how: 'The program\'s own uninstaller ran. Reinstall it from its vendor, or install its package if it is in the software catalog. What the uninstaller deleted does not come back.' },
  repeat: { safe: true, why: 'The computer reads the uninstall key first: once it is gone, a second run reports no change and runs nothing, and a key whose name changed is refused.' },
};

// ── Service control and ending a process (0.45) ────────────────────────────
// Keep in step with tools/windows-installer/internal/action/{svcctl,procstop}.go:
// the same charsets, operations, start types and protected lists, which
// § 60 of scripts/check-security-invariants.mjs compares. The agent reads
// the service or process itself and refuses one that changed; the portal
// first refuses anything its own latest snapshot does not list.

/** Said wherever these two actions are offered or described. */
export const SERVICE_PROCESS_UNPROVEN = 'Service control and ending a process have been tested against a simulated Windows only; they have not yet run on a real Windows computer.';

/** A service name: the same charset as windows.service.restart (the agent's ServiceNameRE). */
export const SERVICE_NAME_RE = /^[A-Za-z0-9_]{1,64}$/;
/** The display name the plan expects to find. Compared on the computer, never run. */
// eslint-disable-next-line no-control-regex -- refusing control characters is the point
export const SERVICE_DISPLAY_NAME_RE = /^[^\x00-\x1f\x7f"<>\\]{1,256}$/;
export const serviceDisplayNameOk = (s: string) => SERVICE_DISPLAY_NAME_RE.test(s) && s.trim() === s;
export const SERVICE_OPS = ['start', 'stop', 'restart', 'set_start_type'] as const;
export type ServiceOp = (typeof SERVICE_OPS)[number];
export const SERVICE_START_TYPES = ['automatic', 'automatic_delayed', 'manual', 'disabled'] as const;
export type ServiceStartType = (typeof SERVICE_START_TYPES)[number];

/**
 * Never started, stopped, restarted or reconfigured from here, whatever the
 * operation (the agent's ProtectedServices; svcctl.go says why each group).
 * Security: Defender, Defender for Endpoint, Windows Security, the firewall
 * and its filtering engine, System Guard, web threat defence, the event log,
 * the security accounts manager, key isolation, the credential vault, domain
 * logon, cryptographic services, Group Policy. Core: RPC, DCOM, the session
 * manager, Plug and Play, Power, user profiles, WMI, the Modules Installer,
 * the shell's brokers, elevation. Task Scheduler, which runs the agent's
 * heartbeat. DHCP, DNS Client, Network Store Interface and Workstation, which
 * keep the computer reachable.
 */
export const PROTECTED_SERVICES = [
  // Security
  'WinDefend', 'WdNisSvc', 'MDCoreSvc', 'Sense', 'SecurityHealthService', 'wscsvc', 'mpssvc', 'BFE', 'SgrmBroker', 'webthreatdefsvc',
  'EventLog', 'SamSs', 'KeyIso', 'VaultSvc', 'Netlogon', 'CryptSvc', 'gpsvc',
  // Core
  'RpcSs', 'RpcEptMapper', 'DcomLaunch', 'LSM', 'PlugPlay', 'Power', 'ProfSvc', 'Winmgmt', 'TrustedInstaller',
  'BrokerInfrastructure', 'SystemEventsBroker', 'CoreMessagingRegistrar', 'StateRepository', 'UserManager', 'EventSystem', 'Appinfo',
  // The heartbeat
  'Schedule',
  // Reachability
  'Dhcp', 'Dnscache', 'nsi', 'LanmanWorkstation',
] as const;
/** Any service whose name starts with this is Rem0te's own (the agent's OwnServicePrefix). */
export const OWN_SERVICE_PREFIX = 'Rem0te';
/** Started, restarted or set to start automatically, never stopped or set to Manual or Disabled: how the computer is reached. */
export const KEEP_RUNNING_SERVICES = ['RustDesk'] as const;
/** Never set to Disabled: Windows Update and what it needs to deliver updates. */
export const NO_DISABLE_SERVICES = ['wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'BITS'] as const;

const inFold = (list: readonly string[], s: string) => list.some((x) => x.toLowerCase() === s.toLowerCase());
export type ServiceRefusalCode = 'own' | 'protected' | 'keep_running' | 'no_disable';
/** Why this operation on this service is refused, or null. The same rules as the agent's ServiceRefusal. */
export function serviceRefusal(name: string, op: ServiceOp, startType?: ServiceStartType | null): { code: ServiceRefusalCode; reason: string } | null {
  if (name.slice(0, OWN_SERVICE_PREFIX.length).toLowerCase() === OWN_SERVICE_PREFIX.toLowerCase()) return { code: 'own', reason: 'This is Rem0te\'s own service; it is never changed from here.' };
  if (inFold(PROTECTED_SERVICES, name)) return { code: 'protected', reason: 'A protected security or core Windows service: stopping, restarting or reconfiguring it can leave the device unprotected, unbootable or unreachable.' };
  if (inFold(KEEP_RUNNING_SERVICES, name) && (op === 'stop' || (op === 'set_start_type' && startType !== 'automatic' && startType !== 'automatic_delayed'))) return { code: 'keep_running', reason: 'RustDesk is how this device is reached: it can be started, restarted or set to start automatically, never stopped or set to Manual or Disabled.' };
  if (inFold(NO_DISABLE_SERVICES, name) && op === 'set_start_type' && startType === 'disabled') return { code: 'no_disable', reason: 'A Windows Update service: disabling it stops the device receiving updates.' };
  return null;
}

/**
 * The closed parameters windows.service.control signs: the service, the
 * display name the snapshot showed, the operation, and for set_start_type
 * the start type. Nothing else — never a binary path, account, password,
 * recovery action or dependency, each of which would be code execution as
 * SYSTEM.
 */
export const ServiceControlParams = z.union([
  z.object({ service: z.string().regex(SERVICE_NAME_RE), displayName: z.string().refine(serviceDisplayNameOk), op: z.enum(['start', 'stop', 'restart']) }).strict(),
  z.object({ service: z.string().regex(SERVICE_NAME_RE), displayName: z.string().refine(serviceDisplayNameOk), op: z.literal('set_start_type'), startType: z.enum(SERVICE_START_TYPES) }).strict(),
]);
export type ServiceControlParams = z.infer<typeof ServiceControlParams>;

export const SERVICE_CONTROL: CatalogAction = {
  id: 'windows.service.control',
  version: 1,
  title: 'Control a Windows service',
  description: 'Starts, stops or restarts one Windows service, or changes its startup type (Automatic, Automatic (delayed), Manual, Disabled). Nothing else about the service is ever changed: not its program, the account it runs as, its password, recovery actions or dependencies. The device reads the service itself and refuses if its display name is not the one shown here.',
  params: ServiceControlParams,
  warnings: [
    'Whatever the service was doing stops while it is stopped or restarting. Programs and other services that depend on it may stop working until it is started again.',
    'Windows refuses to stop a service that other running services depend on; the stop then fails and nothing else is stopped.',
    'A startup type change takes effect at the next restart of the computer (or of the service); it does not start or stop the service now. A Disabled service cannot be started until its startup type is changed back.',
    'Security and core Windows services, Rem0te\'s own, stopping or disabling RustDesk, and disabling Windows Update are refused here and again on the computer. Restarting RustDesk waits until no RustDesk session is open (or the computer cannot tell).',
    SERVICE_PROCESS_UNPROVEN,
  ],
  verification: 'The computer reports the service\'s state and startup type before and after; a change that did not take is reported as a failure.',
  doesNotProve: ['that whatever was failing now works', 'that programs depending on the service noticed'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Services are controlled from the computer\'s Services tab, which names a service from its latest service list.',
  integration: false,
  acknowledge: 'I understand that this changes a service on the computer, and that anything depending on it may stop working.',
  rollback: { kind: 'inverse', via: 'windows.service.control', how: 'The opposite operation from the Services tab: stop after a start, start after a stop, or the earlier startup type, which the result shows.' },
  repeat: { safe: true, why: 'A start of a running service, a stop of a stopped one and an unchanged startup type are reported as no change. A restart interrupts the service once more.' },
};

/** A process name as the process list shows it (the image name without .exe): a name, never a path. */
export const PROCESS_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 _.()+-]{0,63}$/;
/** The process's creation time as the portal stores it: UTC, to the millisecond. */
export const PROCESS_STARTED_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
/**
 * Never ended from here (the agent's ProtectedProcesses; procstop.go says
 * why): the kernel's own, the session and logon chain, the security
 * subsystem, every service host (svchost: stop the service instead), the
 * security products, and Rem0te's agent and tray and RustDesk.
 */
export const PROTECTED_PROCESSES = [
  'System', 'Idle', 'Registry', 'Memory Compression', 'Secure System',
  'smss', 'csrss', 'wininit', 'winlogon', 'services', 'fontdrvhost', 'dwm',
  'lsass', 'lsaiso',
  'svchost',
  'MsMpEng', 'NisSrv', 'MpDefenderCoreService', 'MsSense', 'SecurityHealthService', 'SgrmBroker',
  'rem0te-agent', 'rem0te-tray', 'rustdesk',
] as const;
/** The most processes one tree plan ends; the agent enforces the same (MaxTreeProcesses). */
export const MAX_TREE_PROCESSES = 64;
export const imageBase = (n: string) => (n.length > 4 && n.slice(-4).toLowerCase() === '.exe' ? n.slice(0, -4) : n);
/** Why this process is never ended, or null. The same rules as the agent's ProcessRefusal. */
export function processRefusal(name: string, pid: number): { code: 'kernel' | 'svchost' | 'rem0te' | 'protected'; reason: string } | null {
  const base = imageBase(name.trim()).toLowerCase();
  if (pid === 0 || pid === 4) return { code: 'kernel', reason: 'The System and Idle processes are the kernel\'s own; they cannot be ended.' };
  if (base === 'svchost') return { code: 'svchost', reason: 'svchost hosts Windows services: stop the service instead, from the Services tab.' };
  if (base === 'rem0te-agent' || base === 'rem0te-tray' || base === 'rustdesk') return { code: 'rem0te', reason: 'Rem0te and RustDesk are how this device is reached; they are never ended from here.' };
  if (inFold(PROTECTED_PROCESSES, base)) return { code: 'protected', reason: 'A protected Windows or security process: ending it can stop Windows, sign everyone out or leave the device unprotected.' };
  return null;
}
/** The closed parameters windows.process.stop signs: the process id, its name and creation time from the snapshot, and optionally its tree. */
export const ProcessStopParams = z.object({
  pid: z.number().int().min(1).max(4_294_967_295),
  name: z.string().regex(PROCESS_NAME_RE).refine((s) => s.trim() === s),
  startedAt: z.string().regex(PROCESS_STARTED_RE).refine((s) => !Number.isNaN(Date.parse(s))),
  tree: z.boolean().optional(),
}).strict();
export type ProcessStopParams = z.infer<typeof ProcessStopParams>;

export const PROCESS_STOP: CatalogAction = {
  id: 'windows.process.stop',
  version: 1,
  title: 'End a process',
  description: 'Ends one process, as Task Manager\'s End task does, optionally with the processes it started. The plan names the process id, its name and when it started; the device refuses unless all three still match, so a process id Windows has since given to another process is never ended.',
  params: ProcessStopParams,
  warnings: [
    'The process is ended at once, without being asked to close: anything it had not saved is lost.',
    'Ending a program someone is using closes it in front of them.',
    'With "and the processes it started", every process it started (and they started) is ended too, children first. If any of them is protected, nothing is ended.',
    'Windows and security processes, every service host (svchost: stop the service instead), Rem0te and RustDesk are refused here and again on the computer.',
    SERVICE_PROCESS_UNPROVEN,
  ],
  verification: 'The computer reports whether that process (that id, started at that time) is still running afterwards.',
  doesNotProve: ['that the program will not start again', 'that whatever it was doing was undone'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'A process is ended from the computer\'s Processes tab, which names it from its latest process list.',
  integration: false,
  acknowledge: 'I understand that the process is ended at once and anything it had not saved is lost.',
  rollback: { kind: 'none', how: 'An ended process cannot be resumed, and what it had not saved is lost. Start the program again, or restart its service.' },
  repeat: { safe: true, why: 'The plan names the process id and its start time: once it has ended, a second run reports it is not running and changes nothing, and a new process given the same id is refused.' },
};

// ── Removing the agent from the console (0.250, §251) ───────────────────────
// Keep in step with tools/windows-installer/internal/action/agentremove.go
// and catalog.go. The removal is internal/agent's, the same as
// `rem0te-agent.exe uninstall` at the computer, entered as SYSTEM from the
// action runner instead of by an administrator (who is the only one the
// command accepts, §236).

/** The one closed choice windows.agent.remove signs: RustDesk kept or removed (the command's --keep-rustdesk / --remove-rustdesk). */
export const AgentRemoveParams = z.object({ rustdesk: z.enum(['keep', 'remove']) }).strict();
export type AgentRemoveParams = z.infer<typeof AgentRemoveParams>;
/** Said wherever the action is offered or described. */
export const AGENT_REMOVE_UNPROVEN = 'Removing the agent from the console has been tested against a simulated Windows only; it has not yet run on a real Windows computer.';
/**
 * How long after the computer said it was starting the removal its last
 * report may take before the outcome is recorded as unknown. The removal
 * itself takes a few minutes at most (RustDesk's uninstaller is given three).
 */
export const AGENT_REMOVE_SILENCE_MINUTES = 30;

export const AGENT_REMOVE: CatalogAction = {
  id: 'windows.agent.remove',
  version: 1,
  title: 'Remove the Rem0te agent',
  description: 'Removes the signed Rem0te agent from this Windows computer: its scheduled tasks, the tray, its running processes, C:\\Program Files\\Rem0te, C:\\ProgramData\\Rem0te (its state, keys, logs and journals) and HKLM\\SOFTWARE\\Rem0te, by exact name, as `rem0te-agent.exe uninstall` does at the computer. RustDesk is kept or removed as chosen here. The computer reports that it is starting before it removes anything, and the outcome in its last report.',
  params: AgentRemoveParams,
  warnings: [
    'After this the computer has no Rem0te agent: no heartbeat, monitoring, patching, approved actions, terminal or file transfer, and nothing in the console can reach it again until the agent is reinstalled at the computer (the device page\'s reinstall link) and enrolled again.',
    'Nothing can undo it from here: the agent that would carry out any further request is the one removed.',
    'With RustDesk removed too, remote support through RustDesk ends with it. Kept, RustDesk stays as it is; keeping it is refused where Managed Secure Access changed its settings.',
    'The computer\'s record, its history and its device secret stay in the console until someone archives or forgets the computer.',
    'If the computer goes silent after it says it is starting, the outcome is recorded as unknown, never as removed.',
    AGENT_REMOVE_UNPROVEN,
  ],
  verification: 'The computer reports that it is starting, with what it will remove, before it removes anything; afterwards its last report says what happened to RustDesk and how many items were left for a restart or could not be removed.',
  doesNotProve: ['that nothing of the agent was left behind', 'that the computer is still reachable through RustDesk', 'anything at all, if the last report never arrives'],
  risk: () => 'high',
  maxTargets: 1,
  // From delivery to a report: several heartbeats for the starting report.
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'The agent is removed from the device page (Agent card, Remove agent).',
  integration: false,
  maxWindowHours: 4,
  acknowledge: 'I understand that this removes the Rem0te agent from the computer, and that nothing in the console can reach it again until the agent is reinstalled there.',
  rollback: { kind: 'none', how: 'Nothing Rem0te sends can undo it. Reinstall the agent at the computer from the device page\'s reinstall link; it enrols with a new device secret.' },
  repeat: { safe: false, why: 'A second plan cannot reach an agent that removed itself, and after a part-way removal a retry would act on what is left without anyone looking. It is never retried.' },
  neverDirect: true,
  destructive: 'This removes the Rem0te agent from the computer. Nothing in the console can reach it again until someone reinstalls the agent there.',
};

// ── Uninstalling an installed Windows update (0.252, §253) ──────────────────
// Keep in step with tools/windows-installer/internal/action/updateuninstall.go
// and catalog.go. The plan names a KB number and nothing else; the device
// finds the KB's one installed servicing package itself (DISM's list and the
// package's manifest), refuses what Windows cannot remove, removes it with
// DISM (never wusa) without restarting, and reports "succeeded" only when
// DISM's list afterwards no longer shows it installed.

/** The one parameter: KB and six to eight digits, never a leading zero (the agent's UninstallKBRE). */
export const UNINSTALL_KB_RE = /^KB[1-9][0-9]{5,7}$/;
/** The closed parameters windows.update.uninstall signs. */
export const UpdateUninstallParams = z.object({ kb: z.string().regex(UNINSTALL_KB_RE) }).strict();
export type UpdateUninstallParams = z.infer<typeof UpdateUninstallParams>;
/** Said wherever the action is offered or described. */
export const UPDATE_UNINSTALL_UNPROVEN = 'Uninstalling an update has been tested against a simulated Windows only, and its Windows lab step is a dry run that removes nothing; it has not yet removed an update on a real Windows computer.';
/**
 * Why the device refuses, in the words the console shows beside a result
 * (the agent's reasons, updateuninstall.go). Nothing decides on these.
 */
export const UPDATE_UNINSTALL_REFUSALS: Record<string, string> = {
  permanent: 'Windows does not allow this update to be uninstalled: it is a servicing stack update, or Microsoft marks it permanent.',
  not_found: 'The device lists no Windows servicing package for this KB: it was removed already, or it is not a Windows update this action can remove (a Defender definition, an Office, driver or Store update).',
  not_installed: 'The update is listed but not installed: superseded by a later update, staged, or waiting for a restart to finish installing.',
  ambiguous: 'More than one installed package names this KB; removing one would leave the update part-installed. Remove it at the device.',
  manifest_unreadable: 'The package\'s servicing manifest could not be read, so whether Windows allows it to be removed is unknown.',
  not_an_update: 'The package is part of Windows (a feature, language or foundation package), not an update.',
  servicing_unreadable: 'The device could not read its list of installed packages (DISM).',
  direct_not_allowed: 'Uninstalling an update always needs its approvers; it is never signed in direct mode.',
  uninstall_pending: 'Windows already has it marked for removal at the next restart.',
};

export const UPDATE_UNINSTALL: CatalogAction = {
  id: 'windows.update.uninstall',
  version: 1,
  title: 'Uninstall a Windows update',
  description: 'Uninstalls one installed Windows update, named by its KB number, where Windows allows it. The device finds the update\'s installed servicing package itself, refuses one Windows cannot remove (a servicing stack update, a permanent package, one that is superseded or not an update), removes it with DISM, never restarts, and checks afterwards that Windows no longer lists it installed.',
  params: UpdateUninstallParams,
  warnings: [
    'Uninstalling an update removes its fixes, security fixes included: the device is exposed again to whatever the update closed, until it is installed again.',
    'Windows Update offers the update again at its next scan, and a patch policy or deployment may install it again. To keep it off, add a KB hold for it (Patching).',
    'Most updates are removed only at the next restart. The device is not restarted: until someone restarts it, the result says restart pending and the update stays in effect.',
    'Windows cannot remove every update. A servicing stack update (including the servicing stack part of a combined cumulative update) and packages Microsoft marks permanent are refused on the device; nothing is run for them. After a component-store clean-up with /ResetBase, Windows refuses to remove updates installed before it.',
    'If the device cannot read back what Windows lists afterwards, the outcome is recorded as unknown, never as uninstalled.',
    UPDATE_UNINSTALL_UNPROVEN,
  ],
  verification: 'The device reports the package it found and its state before, DISM\'s exit code, and the package\'s state in a fresh list afterwards; "succeeded" only when it is no longer listed installed and no restart is needed.',
  doesNotProve: ['that whatever the update broke is fixed', 'that the update will not be installed again', 'that a restart pending was finished (a later scan shows it)'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 120,
  direct: false,
  indirectVia: 'An installed update is uninstalled from the device\'s Patches tab (Update history, Uninstall).',
  integration: false,
  acknowledge: 'I understand that this removes the update and its security fixes from the device, and that it may need a restart to finish.',
  rollback: { kind: 'none', how: 'Install the update again with a patch deployment when Windows Update offers it (remove any KB hold first).' },
  repeat: { safe: true, why: 'The device reads its package list first: once the update is gone, a second run is refused as not found and runs nothing.' },
};

// ── Removable storage (0.267, §270) ─────────────────────────────────────────
// Keep in step with tools/windows-installer/internal/action/removablestorage.go
// and catalog.go. The plan names a mode and a closed list of device classes
// (and, to restore, the recorded values) and nothing else: never a key, a
// value name, a GUID, a device or a path. The device writes only Deny_Read
// and Deny_Write of the Removable Storage Access policy for those classes,
// refuses where an MDM, the local Group Policy object or anything but Rem0te
// set them, and reports "succeeded" only when every value reads back as
// written.

/** The device classes, in the order a plan names them (the agent's StorageClasses). */
export const STORAGE_CLASSES = ['removable_disks', 'cd_dvd', 'wpd', 'tape'] as const;
export type StorageClass = (typeof STORAGE_CLASSES)[number];
/** Each class's Removable Storage Access ADMX GUID, and its words. */
export const STORAGE_CLASS_INFO: Readonly<Record<StorageClass, { guid: string; label: string }>> = {
  removable_disks: { guid: '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', label: 'Removable disks (USB drives, memory cards)' },
  cd_dvd: { guid: '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', label: 'CD and DVD' },
  wpd: { guid: '{6AC27878-A6FA-4155-BA85-F98F491D4F33}', label: 'Phones, cameras and media players (WPD)' },
  tape: { guid: '{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', label: 'Tape drives' },
};
/** The modes a person may ask for; restore is only ever built from a recorded run. */
export const STORAGE_MODES = ['block', 'read_only', 'allow'] as const;
export type StorageMode = (typeof STORAGE_MODES)[number];
/** One value as read, written or restored: no value, or a REG_DWORD of 0 or 1. */
export const STORAGE_TOKENS = ['absent', '0', '1'] as const;
export type StorageToken = (typeof STORAGE_TOKENS)[number];
/** What each mode sets, per class (the agent's StorageTarget). */
export const STORAGE_TARGET: Readonly<Record<StorageMode, { read: StorageToken; write: StorageToken }>> = {
  block: { read: '1', write: '1' },
  read_only: { read: 'absent', write: '1' },
  allow: { read: 'absent', write: 'absent' },
};
/** Classes: one to four, each once, in STORAGE_CLASSES' order. */
const StorageClassList = z.array(z.enum(STORAGE_CLASSES)).min(1).max(STORAGE_CLASSES.length)
  .refine((a) => a.every((c, i) => i === 0 || STORAGE_CLASSES.indexOf(c) > STORAGE_CLASSES.indexOf(a[i - 1])), 'each class once, in the catalog\'s order');
const StoragePair = z.object({ read: z.enum(STORAGE_TOKENS), write: z.enum(STORAGE_TOKENS) }).strict();
/** The closed parameters windows.storage.removable signs. */
export const RemovableStorageParams = z.union([
  z.object({ mode: z.enum(STORAGE_MODES), classes: StorageClassList }).strict(),
  z.object({ mode: z.literal('restore'), classes: StorageClassList, previous: z.partialRecord(z.enum(STORAGE_CLASSES), StoragePair) }).strict()
    .refine((p) => Object.keys(p.previous).length === p.classes.length && p.classes.every((c) => p.previous[c] !== undefined), 'previous names exactly the classes'),
]);
export type RemovableStorageParams = z.infer<typeof RemovableStorageParams>;
/** Said wherever the action is offered or described. */
export const REMOVABLE_STORAGE_UNPROVEN = 'Changing removable-storage policy has been tested against a simulated Windows registry only; its Windows lab step writes and removes the values on a disposable runner with no drive attached. It has not yet blocked a real USB drive on a real Windows computer.';
/**
 * Why the device refuses or stops, in the words the console shows beside a
 * result (the agent's reasons, removablestorage.go). Nothing decides on these.
 */
export const REMOVABLE_STORAGE_REFUSALS: Record<string, string> = {
  mdm_managed: 'An MDM (such as Intune) sets removable-storage policy on this device. Change it in the MDM; Rem0te does not overwrite another manager\'s policy.',
  gpo_managed: 'The device\'s local Group Policy sets removable-storage policy. Change it there; Rem0te does not overwrite Group Policy.',
  set_elsewhere: 'A value is already set, and Rem0te did not set it: a domain Group Policy, an MDM, a script or a person did. Change it where it is managed, or remove it at the device first.',
  changed_elsewhere: 'Something other than Rem0te has changed a value since Rem0te set it (a Group Policy refresh, an MDM, a script or a person). Find out what, before asking again.',
  deny_all_set: 'All Removable Storage classes: Deny all access is set on this device, so every class stays denied whatever Rem0te writes. Rem0te does not change that setting.',
  unexpected_value: 'A value is of a type or number Windows\' policy does not use (not a DWORD of 0 or 1). Nothing was written; look at the device.',
  registry_unreadable: 'The device could not read its removable-storage policy, so nothing was written.',
  mdm_unreadable: 'The device could not read whether an MDM sets removable-storage policy, so nothing was written.',
  gpo_unreadable: 'The device could not read its local Group Policy, so whether it sets removable-storage policy is unknown; nothing was written.',
  direct_not_allowed: 'Changing removable-storage policy always needs its approvers; it is never signed in direct mode.',
  write_failed: 'Writing a value failed. The values already written were put back where the result says so.',
  not_effective: 'The values read back are not the ones written. Nothing more was written.',
  unverified: 'The values were written but could not be read back, so whether the policy is in place is unknown.',
};

export const REMOVABLE_STORAGE: CatalogAction = {
  id: 'windows.storage.removable',
  version: 1,
  title: 'Set removable-storage access',
  description: 'Blocks, makes read-only or allows removable storage on one Windows device, through Windows\' own Removable Storage Access policy (Deny_Read and Deny_Write for the chosen device classes). The device refuses where an MDM or Group Policy sets it, or a value was set by anything but Rem0te; it reads every value back and reports success only when each is as written. Its earlier values are recorded, and the same action puts them back.',
  params: RemovableStorageParams,
  warnings: [
    'Blocking removable storage stops everyone on the device from reading or writing USB drives and memory cards (and the other classes chosen), including people who rely on them for their work, until it is allowed again.',
    'Drives already connected may keep the access they had until they are reconnected or the device restarts. The device is not restarted.',
    'This writes local policy values. A domain Group Policy or an MDM that sets the same policy later replaces them at its next refresh; the device page then says the values changed since Rem0te set them.',
    'Where an MDM or Group Policy already sets removable-storage policy, or a value was set by something other than Rem0te, the device refuses and writes nothing: it never fights another manager.',
    'Removing the Rem0te agent leaves the policy as it is. Allow removable storage first if it should not stay.',
    REMOVABLE_STORAGE_UNPROVEN,
  ],
  verification: 'The device reports each value before and after for every class named, and "succeeded" only when every value reads back exactly as the mode sets it.',
  doesNotProve: ['that a particular drive is now refused or allowed (Windows applies the policy when the drive is next connected)', 'that a Group Policy or MDM refresh will leave the values alone', 'that Defender for Endpoint device control or a third-party tool agrees'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Removable storage is set from the device\'s Security tab (Removable storage).',
  integration: false,
  acknowledge: 'I understand that this changes who can use removable storage on this device until it is changed again.',
  // 0.267 (§270, owner decision 2026-12-22): never signed in direct mode, refused by validatePlanAction at the portal and the signer.
  neverDirect: true,
  rollback: { kind: 'inverse', via: 'windows.storage.removable', how: 'Restore from the device\'s Security tab puts back the values the device recorded before Rem0te changed them, through this same action and the same approvals.' },
  repeat: { safe: true, why: 'The device reads the values first: once they are as the mode sets them, a second run writes nothing.' },
};

// ── Local administrator passwords (0.268, §271) ─────────────────────────────
// Keep in step with tools/windows-installer/internal/action/localadmin.go and
// catalog.go. The plan names the managed account (from the customer's policy,
// a strict local-account name), whether a missing one is created, the
// password's length and character set (closed values) and the portal's
// escrow public key with its id. Never a password: the device draws it,
// encrypts it to that key before it changes anything, sets it and checks it
// with a network logon. The result carries only the ciphertext and a
// commitment; local-admin/ seals and stores it, and nothing else may read it.

// The closed parameters and their values live beside the catalog, as the
// script run's do (local-admin-params.ts); re-exported here.
export { LOCAL_ADMIN_LENGTHS, LOCAL_ADMIN_CHARSETS, LOCAL_ADMIN_ACCOUNT_RE, LOCAL_ADMIN_RESERVED, localAdminAccountOk, LocalAdminRotateParams, RustdeskReinstallParams, RustdeskRotateParams, RUSTDESK_ESCROW_ACCOUNT } from './local-admin-params';
export type { LocalAdminCharset } from './local-admin-params';
/** Said wherever the action is offered or described. */
export const LOCAL_ADMIN_UNPROVEN = 'Rotating a local administrator password has been tested against a simulated Windows computer only; its Windows lab step creates, rotates and deletes a throwaway account on a disposable runner. It has not yet rotated a password on a managed Windows computer.';
/**
 * Why the device refuses or stops, in the words the console shows beside a
 * result (the agent's reasons, localadmin.go). Nothing decides on these.
 */
export const LOCAL_ADMIN_REFUSALS: Record<string, string> = {
  windows_laps_configured: 'Windows LAPS manages local administrator passwords on this device (backed up to Microsoft Entra ID or Active Directory). Rem0te does not compete with it: manage the password there, or turn Windows LAPS off for this device first.',
  legacy_laps_configured: 'Legacy Microsoft LAPS (AdmPwd) manages the local administrator password on this device. Rem0te does not compete with it.',
  laps_unreadable: 'The device could not tell whether Windows LAPS manages local administrator passwords, so nothing was changed. Unknown is never treated as "not configured".',
  account_missing: 'The managed account does not exist on this device, and the customer\'s policy does not create a missing one.',
  not_administrator: 'The account exists but is not a member of the local Administrators group. Rem0te manages only an administrator, and never adds an existing account to the group.',
  account_unreadable: 'The device could not read the account, so nothing was changed.',
  account_changed: 'The account changed between the device\'s check and the change; nothing was changed.',
  domain_controller: 'A domain controller has no local accounts; Rem0te does not manage its passwords.',
  direct_not_allowed: 'Rotating a local administrator password always needs its approvers; it is never signed in direct mode.',
  generate_failed: 'The device could not draw a password; nothing was changed.',
  escrow_failed: 'The device could not encrypt the password to the escrow key; nothing was changed.',
  escrow_key_not_published: 'The escrow key this plan names is not in the escrow key list published in the signed update chain, so nothing was changed. Ask the release owner to publish the current list (shown to Platform Admins on each customer policy card), then rotate again.',
  escrow_keys_unreadable: 'The signed update chain lists an escrow key list that the device could not read, so it refuses every rotation until it can. Nothing was changed.',
  escrow_not_kept: 'The device could not keep the encrypted password before changing it, so it changed nothing.',
  create_failed: 'Creating the account failed (Windows\' words are in the detail); no account was left behind.',
  set_failed: 'Windows refused the new password (its words are in the detail); the old password is unchanged.',
  unverified: 'The password was set, but the logon check could not tell whether it works. Its encrypted copy is kept as unconfirmed, beside the previous one.',
  logon_rejected: 'Windows said the password was set, but a logon check refused it. Its encrypted copy is kept as unconfirmed, beside the previous one.',
  no_local_admin: 'This agent cannot manage local administrator passwords.',
};

export const LOCAL_ADMIN_ROTATE: CatalogAction = {
  id: 'windows.localadmin.rotate',
  version: 1,
  title: 'Rotate the local administrator password',
  description: 'Sets a new, unique password on one Windows device\'s managed local administrator account, named by the customer\'s policy. The device draws the password itself, encrypts it to this server\'s escrow key before it changes anything, sets it, and checks it with a network logon that opens no session. Only the ciphertext comes back; this server keeps it sealed, and the previous password stays escrowed until the new one is confirmed. The device refuses where Windows LAPS or legacy LAPS manages the password, or where it cannot tell.',
  params: LocalAdminRotateParams as unknown as z.ZodType<Record<string, unknown>>,
  warnings: [
    'Anyone signed in to the device with the managed account keeps their session, but its old password stops working at once: a script, scheduled task or service that uses it will fail.',
    'Where the account is missing and the policy creates it, the device creates a new local administrator.',
    'The new password is known to nobody until someone with permission reveals it, and every reveal is audited.',
    'Where Windows LAPS or legacy LAPS manages local administrator passwords, the device refuses and changes nothing: it never fights Windows LAPS.',
    LOCAL_ADMIN_UNPROVEN,
  ],
  verification: 'The device reads the LAPS policy and the account before, and reports "succeeded" only when a network logon check accepted the new password (a logon restriction Windows applies after accepting it, such as a disabled account, counts as accepted). It reports a SHA-256 commitment to the password, signed, beside the ciphertext.',
  doesNotProve: ['that nobody else knows another way into the device', 'that other local administrator accounts are managed', 'that a cached copy of the old password is gone from tools that stored it'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'The local administrator password is rotated from the device\'s Security tab (Local administrator password), or on the customer\'s schedule.',
  integration: false,
  acknowledge: 'I understand that this replaces the managed local administrator\'s password on this device, and that anything using the old one stops working.',
  // 0.268 (§271): never signed in direct mode, refused by validatePlanAction at the portal and the signer.
  neverDirect: true,
  rollback: { kind: 'none', how: 'A rotation cannot be undone: the old password is not kept once the new one is confirmed. Reveal the new one, or rotate again.' },
  repeat: { safe: true, why: 'A second run draws another password and escrows it the same way; nothing else changes.' },
};

// ── Application control (0.269, §272) ───────────────────────────────────────
// Keep in step with tools/windows-installer/internal/action/applocker.go and
// catalog.go, and with applocker-policy.ts, which both sides of the portal
// (the API and the approval signer) use to recompose the policy from the
// signed rule rows. The plan names closed rule rows, the collections, and the
// SHA-256 and length of the policy composed from them; the XML travels beside
// the envelope and the agent refuses it unless it hashes to that value and
// passes its own strict check. Never a free-form rule, path or XML.

const AlHex64 = z.string().regex(/^[0-9a-f]{64}$/);
const AlCollections = z.array(z.enum(AL_COLLECTIONS)).min(1).max(AL_COLLECTIONS.length);
const AlRules = z.array(z.record(z.string(), z.unknown())).max(AL_MAX_RULES);
const AlBytes = z.number().int().min(1).max(AL_MAX_POLICY_BYTES);

/** windows.applocker.apply@1: every collection AuditOnly. */
export const AppLockerApplyParams = z.object({ collections: AlCollections, rules: AlRules, policySha256: AlHex64, policyBytes: AlBytes }).strict()
  .superRefine((p, ctx) => {
    const c = composePolicy(p.collections, p.rules);
    if (!c.ok) ctx.addIssue({ code: 'custom', message: c.reason });
    else if (c.sha256 !== p.policySha256 || c.bytes !== p.policyBytes) ctx.addIssue({ code: 'custom', message: 'policySha256 is not the hash of the policy composed from these rules' });
  });
/** windows.applocker.enforce@1: the audited policy's rules, unchanged, with `enforce` set to Enabled. */
export const AppLockerEnforceParams = z.object({ collections: AlCollections, rules: AlRules, enforce: AlCollections, auditedSha256: AlHex64, policySha256: AlHex64, policyBytes: AlBytes }).strict()
  .superRefine((p, ctx) => {
    const audited = composePolicy(p.collections, p.rules);
    const c = composePolicy(p.collections, p.rules, p.enforce);
    if (!audited.ok || !c.ok) ctx.addIssue({ code: 'custom', message: (!audited.ok ? audited : c as { reason: string }).reason });
    else if (audited.sha256 !== p.auditedSha256) ctx.addIssue({ code: 'custom', message: 'auditedSha256 is not the hash of the audit-only policy composed from these rules' });
    else if (c.sha256 !== p.policySha256 || c.bytes !== p.policyBytes) ctx.addIssue({ code: 'custom', message: 'policySha256 is not the hash of the policy composed from these rules and collections' });
  });

/** Said wherever the actions are offered or described. */
export const APPLOCKER_UNPROVEN = 'Application control has been tested against a simulated Windows only (a fake AppLocker policy store and service manager); its Windows lab step reads the policy and writes nothing. It has not yet applied or enforced an AppLocker policy on a real Windows computer.';
/** The warning enforcement carries everywhere: the console, the approval page, the docs. */
export const APPLOCKER_ENFORCE_DESTRUCTIVE = 'Enforcing application control blocks every program, installer, script or app in the chosen collections that no rule allows, for every user of the device, from the moment it is applied. Software that was not seen during the audit period will stop starting.';
/**
 * Why the device refuses or stops, in the words the console shows beside a
 * result (the agent's reasons, applocker.go). Nothing decides on these.
 */
export const APPLOCKER_REFUSALS: Record<string, string> = {
  mdm_managed: 'An MDM (such as Intune\'s AppLocker CSP) sets an AppLocker policy on this device. Change it in the MDM; Rem0te does not overwrite another manager\'s policy.',
  gpo_managed: 'A domain Group Policy sets an AppLocker policy on this device (the effective policy is not the local one). Change it in Group Policy; Rem0te does not fight it.',
  set_elsewhere: 'The device\'s local AppLocker policy has rules Rem0te did not write (a person, a script or another tool did). Remove them at the device, or manage AppLocker there.',
  changed_elsewhere: 'The local AppLocker policy is not the one Rem0te last applied: something else has changed it since. Find out what before asking again.',
  policy_mismatch: 'The policy delivered with the plan is not the one the approvers signed (its hash or length differs). Nothing was applied.',
  policy_invalid: 'The policy delivered with the plan failed the device\'s strict check (an element, attribute, rule kind, path or mode outside the closed list, or a missing default rule). Nothing was applied.',
  policy_unreadable: 'The device could not read its AppLocker policy, so nothing was applied.',
  not_audited: 'Enforcement changes only the policy Rem0te applied in audit mode: this device does not hold that audited policy (or it changed since).',
  service_failed: 'The Application Identity service could not be set to start automatically or did not start; AppLocker logs and enforces nothing without it.',
  apply_failed: 'Windows refused the policy. The previous local policy was put back where the result says so.',
  not_effective: 'The policy read back is not the one applied. Nothing more was changed.',
  unverified: 'The policy was applied but could not be read back, so whether it is in place is unknown.',
  direct_not_allowed: 'Application control always needs its approvers; it is never signed in direct mode.',
  mdm_unreadable: 'The device could not read whether an MDM sets AppLocker, so nothing was applied.',
  gpo_unreadable: 'The device could not read whether a domain Group Policy sets AppLocker, so nothing was applied.',
  service_unreadable: 'The device could not read the Application Identity service, so nothing was applied.',
  not_supported: 'This device has no Application Identity service (AppIDSvc), which AppLocker needs; nothing was applied.',
  no_applocker: 'This agent cannot reach AppLocker on this device.',
  state_unwritable: 'The agent could not write its own record of the policy, so nothing was applied.',
  params_not_allowed: 'The plan\'s parameters are outside this agent\'s catalog. Nothing was applied.',
};

export const APPLOCKER_APPLY: CatalogAction = {
  id: 'windows.applocker.apply',
  version: 1,
  title: 'Apply application control (audit only)',
  description: 'Applies the customer\'s application-control rule set to one Windows device as its local AppLocker policy, with every rule collection in audit mode: nothing is blocked, and every program that would have been blocked is logged (events 8003, 8006 and 8021). It sets the Application Identity service to start automatically and starts it. The device refuses where an MDM, a domain Group Policy or anything but Rem0te sets AppLocker policy, checks the policy against its own strict allowlist and the signed hash, and reports success only when the policy reads back exactly as applied. The same action, with the audit-only policy, is how enforcement is rolled back.',
  params: AppLockerApplyParams,
  warnings: [
    'This replaces the device\'s local AppLocker policy. Every collection is in audit mode: nothing is blocked, but every program, installer or script that the rules would not allow is logged on the device.',
    'The Application Identity service is set to start automatically and started. It stays that way; set it back by hand if application control is no longer wanted.',
    'Applying this audit-only policy to a device whose collections Rem0te enforces puts them back in audit mode: it is the rollback for enforcement.',
    'Where an MDM or a domain Group Policy sets AppLocker policy, or the local policy has rules Rem0te did not write, the device refuses and changes nothing: it never fights another manager.',
    'Removing the Rem0te agent leaves the policy as it is.',
    APPLOCKER_UNPROVEN,
  ],
  verification: 'The device checks the delivered policy against the signed SHA-256 and its strict allowlist, reads the local and effective policy back after applying, and reports "succeeded" only when both are exactly the policy applied and the Application Identity service is running and automatic.',
  doesNotProve: ['that every program in use was seen (only what ran during the audit period is logged)', 'that a Group Policy or MDM refresh will leave the local policy alone', 'that App Control for Business (WDAC) or another tool agrees'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Application control is applied from Security → Application control, or the device\'s Security tab.',
  integration: false,
  acknowledge: 'I understand that this replaces the device\'s local AppLocker policy with the audit-only rule set and starts the Application Identity service.',
  neverDirect: true,
  rollback: { kind: 'inverse', via: 'windows.applocker.apply', how: 'Applying the audit-only policy again returns enforced collections to audit mode. Removing the policy altogether is done at the device (Local Security Policy, AppLocker, clear the rules).' },
  repeat: { safe: true, why: 'The device reads the local policy first: once it is exactly this policy and the service is running, a second run changes nothing.' },
};

export const APPLOCKER_ENFORCE: CatalogAction = {
  id: 'windows.applocker.enforce',
  version: 1,
  title: 'Enforce application control',
  description: 'Switches chosen rule collections of the audit-only AppLocker policy Rem0te applied on one Windows device to Enabled, so programs the rules do not allow are blocked (events 8004, 8007 and 8022). Only the collections\' modes change: the device refuses unless it holds exactly that audited policy, unchanged, and the portal refuses unless the audit period has passed and someone recorded a review of the device\'s would-have-been-blocked events. Rolled back by applying the audit-only policy again.',
  params: AppLockerEnforceParams,
  warnings: [
    APPLOCKER_ENFORCE_DESTRUCTIVE,
    'Everything that was logged as "would have been blocked" during the audit period and was not turned into an allow rule will be blocked.',
    'Software installed or updated after the audit (a new version signed differently, a program in a user\'s folder) can be blocked too.',
    'To roll back, apply the audit-only policy again (Security → Application control, Return to audit mode). It needs its own two approvals, and the device must be online to receive it.',
    APPLOCKER_UNPROVEN,
  ],
  verification: 'The device checks that the plan\'s policy is the audited one with only the modes changed, applies it, and reports "succeeded" only when the local and effective policy read back exactly as applied and the Application Identity service is running.',
  doesNotProve: ['that nothing needed will be blocked', 'that a Group Policy or MDM refresh will leave the local policy alone', 'that users cannot run what an allow rule permits from a user-writable subfolder of Windows'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Enforcement is requested from Security → Application control, after the audit period and a recorded review.',
  integration: false,
  acknowledge: 'I understand that this blocks every program in the chosen collections that no rule allows, and how to return the device to audit mode.',
  neverDirect: true,
  destructive: APPLOCKER_ENFORCE_DESTRUCTIVE,
  rollback: { kind: 'inverse', via: 'windows.applocker.apply', how: 'Return to audit mode: apply the audit-only policy again through windows.applocker.apply, with its own approvals.' },
  repeat: { safe: true, why: 'The device reads the local policy first: once it is exactly this policy, a second run changes nothing.' },
};

// ── Disk cleanup (0.293, §300, au.disk-cleanup) ─────────────────────────────
// Keep in step with tools/windows-installer/internal/action/maintenance.go
// (CleanupCategories, DiskCleanupCategories, cleanDisk) and catalog.go. The
// plan names categories from a closed list and nothing else: where each one
// lives is compiled into the agent, and no path, pattern, drive or age can be
// named. It never touches a user's documents.

/** The categories, in the order a plan lists them; the agent's CleanupCategories. */
export const DISK_CLEANUP_CATEGORIES = ['temp', 'windows_update_cache', 'recycle_bin', 'delivery_optimization'] as const;
export type DiskCleanupCategory = (typeof DISK_CLEANUP_CATEGORIES)[number];
export const DISK_CLEANUP_LABELS: Record<DiskCleanupCategory, string> = {
  temp: 'Windows temporary files older than 7 days (%SystemRoot%\\Temp)',
  windows_update_cache: 'Windows Update download cache (the Windows Update service is stopped and started again around it)',
  recycle_bin: 'Recycle bin items deleted more than 7 days ago (system drive)',
  delivery_optimization: 'Delivery Optimization cache',
};
export const DISK_CLEANUP_UNPROVEN = 'Disk cleanup has been tested against a simulated Windows only; it has not yet run on a real Windows computer.';

/** One to four categories, each once, in DISK_CLEANUP_CATEGORIES' order (one plan, one byte form). */
export const DiskCleanupParams = z.object({
  categories: z.array(z.enum(DISK_CLEANUP_CATEGORIES)).min(1).max(DISK_CLEANUP_CATEGORIES.length),
}).strict().refine((p) => p.categories.every((c, i) => i === 0 || DISK_CLEANUP_CATEGORIES.indexOf(c) > DISK_CLEANUP_CATEGORIES.indexOf(p.categories[i - 1])), { message: 'each category once, in the listed order' });

export const DISK_CLEANUP: CatalogAction = {
  id: 'windows.disk.cleanup',
  version: 1,
  title: 'Clean up disk space',
  description: 'Deletes files from chosen system caches on one Windows device: Windows temporary files older than 7 days, the Windows Update download cache, recycle bin items deleted more than 7 days ago on the system drive, and the Delivery Optimization cache. Nothing else: no folder, pattern or drive can be named, and no user\'s documents, desktop or downloads are read or deleted. The device records the free space before and after.',
  params: DiskCleanupParams,
  warnings: [
    'What is deleted cannot be restored by Rem0te. Recycle bin items older than 7 days are gone for good.',
    'The Windows Update service is stopped while its download cache is emptied and started again afterwards; updates being downloaded start their download again.',
    'Files in use are left where they are and counted as skipped.',
    DISK_CLEANUP_UNPROVEN,
  ],
  verification: 'The device reports, category by category, how many files and bytes it removed and how many it skipped, the Windows Update service\'s state before and after, and the system drive\'s free space before and after.',
  doesNotProve: ['that the space stays free', 'that whatever filled the disk has stopped', 'that nothing outside the chosen categories is using space'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: true,
  integration: false,
  peerGate: 'actions_r8_v1',
  acknowledge: 'I understand that the files removed from the chosen categories cannot be restored.',
  rollback: { kind: 'none', how: 'Nothing to undo and nothing to bring back: deleted cache and temporary files are recreated by Windows as needed; deleted recycle bin items are gone.' },
  repeat: { safe: true, why: 'A second run removes only what has appeared in the chosen categories since the first, under the same rules.' },
};

// ── The Linux management worker's health check (0.256, §258) ────────────────
// Keep in step with tools/windows-installer/internal/action/linuxhealth.go
// and catalog.go. The first and only action of the Linux worker in 0.256: it
// reads and changes nothing, so it is low risk on any computer.

/** Said wherever the action is offered or described. */
export const LINUX_HEALTH_UNPROVEN = 'The Linux health check has been tested against a simulated Linux computer and recorded fixtures only; it has not yet run on a real Linux server.';
/** The TUF targets the Linux worker is published as, by architecture. */
export const LINUX_WORKER_TARGETS = { amd64: 'linux/amd64/rem0te-linux-worker', arm64: 'linux/arm64/rem0te-linux-worker' } as const;
export type LinuxWorkerArch = keyof typeof LINUX_WORKER_TARGETS;
/** 0.310 (macos.management-worker): the signed macOS management worker's TUF targets, by architecture. */
export const MACOS_WORKER_TARGETS = { amd64: 'macos/amd64/rem0te-macos-worker', arm64: 'macos/arm64/rem0te-macos-worker' } as const;

export const LINUX_HEALTH_CHECK: CatalogAction = {
  id: 'linux.health.check',
  version: 1,
  title: 'Check Linux health',
  description: 'Reads this Linux computer\'s health before anything is changed on it: its boot id, kernel and uptime, free space and inodes on / and /var, whether a package manager holds its lock, the package database\'s own read-only check (dpkg --audit or rpmdb --verifydb), and the automatic updaters that could compete with patching (unattended-upgrades, dnf-automatic, PackageKit, transactional-update, YaST online update). Nothing is changed: no lock is taken, deleted or broken, and no process is signalled.',
  params: z.object({}).strict(),
  warnings: [
    'This needs the Linux management worker on the computer (installed with the installer\'s --worker option). The read-only Rem0te agent cannot run it.',
    'A fact the computer cannot read is reported as unknown, never as fine.',
    LINUX_HEALTH_UNPROVEN,
  ],
  verification: 'The worker reports what it read and when; a lock is "held" only when /proc/locks or the package manager\'s pid file says so, and the database check reports its own exit status.',
  doesNotProve: ['that updates would install cleanly', 'that the repositories are reachable', 'anything about the computer after the moment it was read'],
  risk: () => 'low',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: true,
  integration: false,
  acknowledge: 'I understand that this reads the computer\'s health and changes nothing.',
  rollback: { kind: 'read_only', how: 'Nothing to undo: the health check only reads.' },
  platform: 'linux',
  repeat: { safe: true, why: 'It only reads, so a second run changes nothing the first did not.' },
};

// ── The Linux management worker's package actions (0.259, §261) ────────────
// Keep in step with tools/windows-installer/internal/action/linuxpkgs.go and
// catalog.go. The transaction manifest (rem0te-linux-txn/1) is defined here,
// not in linux-updates/, because the approval signer loads this file and may
// load nothing else of the portal's (scripts/build-approval-signer.mjs).

export const LINUX_TXN_SCHEMA = 'rem0te-linux-txn/1';
/** Most operations one transaction (and one preview or verify request) carries; the worker enforces the same (action.MaxLinuxTxnOps). */
export const MAX_LINUX_TXN_OPS = 200;
/** The programme's token rules (2026-12-21): package names, versions (led by a letter or digit, as the worker's ValidVersion), architectures. */
export const LINUX_PKG_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$/;
export const LINUX_PKG_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$/;
export const LINUX_PKG_ARCH_RE = /^[A-Za-z0-9_]{1,32}$/;
const printableAscii = (s: string) => /^[\x20-\x7e]*$/.test(s);
const LinuxVersion = z.string().regex(LINUX_PKG_VERSION_RE);

/** One package a preview or a verification names: the exact version. */
export const LinuxPkgRef = z.object({ name: z.string().regex(LINUX_PKG_NAME_RE), arch: z.string().regex(LINUX_PKG_ARCH_RE), version: LinuxVersion }).strict();
const LinuxPkgRefs = z.array(LinuxPkgRef).min(1).max(MAX_LINUX_TXN_OPS)
  .refine((a) => new Set(a.map((p) => `${p.name}\u0000${p.arch}`)).size === a.length, 'a package is named twice');

export const LinuxTxnOp = z.object({
  op: z.enum(['upgrade', 'install']),
  name: z.string().regex(LINUX_PKG_NAME_RE),
  // APK names no architecture.
  arch: z.string().regex(/^[A-Za-z0-9_]{0,32}$/),
  from: z.union([LinuxVersion, z.null()]),
  to: LinuxVersion,
}).strict();
export const LinuxTxnRepo = z.object({ id: z.string().min(1).max(200).refine(printableAscii), origin: z.string().max(200).refine(printableAscii), signed: z.boolean() }).strict();

/** rem0te-linux-txn/1 as the worker's simulation made it (linuxpkg.Manifest), shape only. */
export const LinuxTxnShape = z.object({
  schema: z.literal(LINUX_TXN_SCHEMA),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  identity: z.string().regex(/^[0-9a-f]{64}$/),
  pm: z.enum(['apt', 'dnf4', 'dnf5', 'yum', 'zypper', 'apk']),
  os: z.object({ id: z.string().regex(/^[a-z0-9._-]{1,32}$/), versionId: z.string().regex(/^[A-Za-z0-9._~+-]{0,32}$/) }).strict(),
  arch: z.string().regex(LINUX_PKG_ARCH_RE),
  repos: z.array(LinuxTxnRepo).max(100),
  ops: z.array(LinuxTxnOp).min(1).max(MAX_LINUX_TXN_OPS),
  removals: z.array(z.string()).max(0),
  kernel: z.boolean(),
  downloadOnly: z.boolean(),
  simulatedAt: z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/),
  manifestSha256: z.string().regex(/^[0-9a-f]{64}$/),
}).strict();
export type LinuxTxn = z.infer<typeof LinuxTxnShape>;

/** manifestSha256: SHA-256 of the canonical JSON without that field (linuxpkg.Manifest.Hash gives the same bytes). */
export function linuxManifestHash(m: Omit<LinuxTxn, 'manifestSha256'> & { manifestSha256?: string }): string {
  const { manifestSha256: _omit, ...rest } = m;
  return createHash('sha256').update(canonicalJson(rest)).digest('hex');
}
const opKey = (o: { name: string; arch: string; to: string }) => [o.name, o.arch, o.to];
/** Sorted as the worker sorts (Go byte order, the same as UTF-16 order for the ASCII these fields allow). */
const inOrder = <T>(a: T[], key: (x: T) => string[]) => a.every((x, i) => i === 0 || key(a[i - 1]).join('\u0000') <= key(x).join('\u0000'));
/** A manifest as a plan may carry it: in the worker's canonical order, its hash its own. */
export const LinuxTxn = LinuxTxnShape
  .refine((m) => inOrder(m.ops, opKey) && inOrder(m.repos, (r) => [r.id]), 'operations and repositories in canonical order')
  .refine((m) => new Set(m.ops.map((o) => `${o.name}\u0000${o.arch}`)).size === m.ops.length, 'an operation is named twice')
  .refine((m) => linuxManifestHash(m) === m.manifestSha256, 'manifestSha256 is not the hash of the manifest');
const Bandwidth = z.union([z.number().int().min(0).max(1_000_000), z.null()]);

/** Said wherever a Linux package action is offered or described. */
export const LINUX_PACKAGES_UNPROVEN = 'The Linux package actions have been tested with recorded and transcribed package-manager fixtures, a simulated worker and (where the CI job has run) official distribution containers only; they have not yet run on a real managed Linux server.';
const LINUX_WORKER_NEEDED = 'This needs the Linux management worker on the computer (installed with the installer\'s --worker option). The read-only Rem0te agent cannot run it.';

export const LINUX_PACKAGES_SCAN: CatalogAction = {
  id: 'linux.packages.scan',
  version: 1,
  title: 'Scan Linux packages',
  description: 'Reads this Linux computer\'s package manager without changing anything and sends the signed scan (rem0te-linux-scan/1) to the portal. Mode "preview" also asks the package manager to simulate installing the named versions and returns the exact transaction (rem0te-linux-txn/1) with its hash, its dependencies, repositories and download size. Mode "verify" reads the named packages\' installed versions from the package database.',
  params: z.discriminatedUnion('mode', [
    z.object({ mode: z.literal('scan') }).strict(),
    z.object({ mode: z.literal('preview'), downloadOnly: z.boolean(), packages: LinuxPkgRefs }).strict(),
    z.object({ mode: z.literal('verify'), packages: LinuxPkgRefs }).strict(),
  ]),
  warnings: [
    LINUX_WORKER_NEEDED,
    'A scan does not refresh the repositories first (that is its own action): what it reports is what the package manager already knows.',
    'A preview only simulates. Nothing is downloaded or installed, and the transaction it returns is installed only after its own approval, and only if a new simulation on the computer then gives exactly the same transaction.',
    LINUX_PACKAGES_UNPROVEN,
  ],
  verification: 'The worker signs the scan with its device key and the portal verifies it under the key pinned for this computer; a preview returns the manifest and its SHA-256, which the portal recomputes; a verification reads each package\'s installed version from the package database.',
  doesNotProve: ['that the repositories are current (refresh them first)', 'that a previewed transaction will still be the same when it is installed', 'anything about the computer after the moment it was read'],
  risk: () => 'low',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Requested from the device\'s Patches tab (Linux updates card) or Patching → Linux.',
  integration: false,
  acknowledge: 'I understand that this reads the package manager (and only simulates a transaction) and changes nothing.',
  rollback: { kind: 'read_only', how: 'Nothing to undo: a scan, a preview and a verification only read.' },
  platform: 'linux',
  repeat: { safe: true, why: 'It only reads, so a second run changes nothing the first did not.' },
};

export const LINUX_PACKAGES_REFRESH: CatalogAction = {
  id: 'linux.packages.refresh',
  version: 1,
  title: 'Refresh Linux repositories',
  description: 'Asks the package manager to refresh its repository metadata (apt-get update, dnf makecache, zypper refresh, apk update) and reports each repository that failed. A refresh that failed, or whose result is unknown, is never reported as clean.',
  params: z.object({}).strict(),
  warnings: [
    LINUX_WORKER_NEEDED,
    'This downloads repository metadata. It installs, upgrades and removes nothing, and changes no repository configuration.',
    LINUX_PACKAGES_UNPROVEN,
  ],
  verification: 'The worker reports the package manager\'s own result and every repository it could not read, one by one.',
  doesNotProve: ['that every repository is trustworthy', 'that updates are available', 'that a repository will still be reachable at install time'],
  risk: () => 'low',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Requested from the device\'s Patches tab (Linux updates card) or Patching → Linux.',
  integration: false,
  acknowledge: 'I understand that this refreshes repository metadata and installs nothing.',
  rollback: { kind: 'none', how: 'Nothing to undo: only the repository metadata changed; no package was installed or removed.' },
  platform: 'linux',
  repeat: { safe: true, why: 'Refreshing twice only fetches the same metadata again.' },
};

const LINUX_TXN_WARNINGS = [
  LINUX_WORKER_NEEDED,
  'The plan carries the exact transaction that was previewed (every package, version, dependency and repository) and its SHA-256. Before anything runs, the worker checks the package manager\'s lock (it waits a bounded time and never deletes a lock or ends a process), free disk space and inodes, the package database\'s health and the signed pause, then simulates again. If anything differs it refuses with transaction_changed and runs nothing: a new preview and approval are needed.',
  'A transaction that names a kernel, a protected (infrastructure) package such as the package manager, a bootloader or, on a Proxmox VE node, the platform, Ceph, ZFS or LVM, can stop the computer booting or its guests running. Read the preview\'s kernel and protected flags before approving.',
  LINUX_PACKAGES_UNPROVEN,
];

export const LINUX_PACKAGES_DOWNLOAD: CatalogAction = {
  id: 'linux.packages.download',
  version: 1,
  title: 'Download Linux packages (stage only)',
  description: 'Downloads the packages of one previewed download-only transaction into the package manager\'s cache, after the same checks and the same new simulation as an install. Nothing is installed. Not every package manager can stage (APK cannot); the console says so.',
  params: z.object({ manifest: LinuxTxn.refine((m) => m.downloadOnly, 'a download names a download-only manifest'), bandwidthKBps: Bandwidth }).strict(),
  warnings: [...LINUX_TXN_WARNINGS, 'A bandwidth limit applies where the package manager supports one (APT, DNF); Zypper and APK do not, and the result says so rather than ignore it.'],
  verification: 'The worker reports the package manager\'s result. Downloaded files are not verified one by one; the later install simulates and checks again.',
  doesNotProve: ['that the packages will install', 'that the cache still holds them later (the package manager may clean it)'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 120,
  direct: false,
  indirectVia: 'Requested from a download-only preview on the device\'s Patches tab (Linux updates card) or Patching → Linux.',
  integration: false,
  acknowledge: 'I understand that this downloads exactly the previewed packages and installs nothing.',
  rollback: { kind: 'none', how: 'Nothing is installed. The downloaded files stay in the package manager\'s cache until it cleans it.' },
  platform: 'linux',
  repeat: { safe: true, why: 'The worker simulates again before every run and downloads only the same transaction; files already in the cache are not fetched again.' },
};

export const LINUX_PACKAGES_INSTALL: CatalogAction = {
  id: 'linux.packages.install',
  version: 1,
  title: 'Install Linux updates',
  description: 'Installs exactly one previewed transaction: the approved package versions, pinned, with the package manager\'s own argument list (no shell). Configuration files the administrator changed are kept. Success is reported only when the package database shows every package at its approved version, never on the exit code alone; a fresh signed scan follows. It never restarts the computer or a service.',
  params: z.object({ manifest: LinuxTxn.refine((m) => !m.downloadOnly, 'an install names an install manifest'), bandwidthKBps: Bandwidth }).strict(),
  warnings: [
    ...LINUX_TXN_WARNINGS,
    'If the plan\'s window closes while the package manager is running, the transaction finishes: the worker never aborts a running package manager. An install that is interrupted (the computer or the worker stopped) is reported as uncertain with a technician-reviewed recovery procedure; the worker never runs a repair on its own.',
    'Services and the computer are not restarted. A kernel or library update takes effect only after the restart that the result and the next scan report as needed.',
  ],
  verification: 'The worker reads every package\'s installed version from the package database after the install and reports success only when each is the approved version; it reports whether a restart and which service restarts are needed, then sends a fresh signed scan.',
  doesNotProve: ['that applications and services still work afterwards', 'that a kernel update is running (only a restart does that)', 'that the update fixed a vulnerability'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 240,
  direct: false,
  indirectVia: 'Requested from a preview on the device\'s Patches tab (Linux updates card) or Patching → Linux.',
  integration: false,
  acknowledge: 'I understand that this installs exactly the previewed transaction, that a changed transaction is refused, and that nothing is restarted.',
  rollback: { kind: 'none', how: 'Package managers have no safe automatic downgrade. A technician follows the recovery procedure for the package manager (docs/linux-updates.md, Recovery) to repair or pin a version by hand.' },
  platform: 'linux',
  repeat: { safe: false, why: 'A second install is previewed and approved again (Retry safely), never re-run from the old plan: the transaction may have changed.' },
};

/** The four package actions, by id. */
export const LINUX_PACKAGE_ACTIONS = [LINUX_PACKAGES_SCAN, LINUX_PACKAGES_REFRESH, LINUX_PACKAGES_DOWNLOAD, LINUX_PACKAGES_INSTALL] as const;


// ── Linux service restarts and reboots (0.261, §263) ────────────────────────
// Keep in step with tools/windows-installer/internal/action/linuxreboot.go
// and catalog.go. Both are requested only through their own workflow
// (linux-updates/linux-reboot.service.ts), which names units from the
// computer's latest signed scan and decides a reboot's basis, window and
// expected kernel from it and the customer's reboot policy.

/** Said wherever either action is offered or described. */
export const LINUX_REBOOT_UNPROVEN = 'Linux service restarts and reboots have been tested against a simulated Linux computer and recorded fixtures only; neither has run on a real Linux server.';
/** A systemd service unit (internal/linuxpkg ServiceUnitRE). */
const LinuxUnit = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,190}\.service$/);

export const LINUX_SERVICES_RESTART: CatalogAction = {
  id: 'linux.services.restart',
  version: 1,
  title: 'Restart Linux services that need it',
  description: 'Restarts named systemd services with `systemctl try-restart <unit>`, which restarts a running service and never starts a stopped one. Only services the computer\'s latest signed scan listed as needing a restart (after an update replaced libraries they use) can be named, and the computer restarts only those its own detection still lists. Each is checked active afterwards. On a computer without systemd it is refused: Rem0te does not guess another init system.',
  params: z.object({ units: z.array(LinuxUnit).min(1).max(16) }).strict().refine((p) => new Set(p.units).size === p.units.length, { message: 'each unit once' }),
  warnings: [
    'A service restart interrupts whoever is using that service for a moment: open connections to it may drop.',
    'Rem0te never restarts its own worker, the message bus, the journal, logind or a unit whose restart ends people\'s sessions; a reboot restarts those.',
    LINUX_REBOOT_UNPROVEN,
  ],
  verification: 'The worker reads each unit\'s state with systemctl is-active before the restart and twice after it; "succeeded" only when every restarted unit was active at every check.',
  doesNotProve: ['that the service works for its users', 'that no other service still uses the old libraries', 'anything a later scan does not show'],
  // The contract (2026-12-21) calls this medium risk. The catalog has two
  // levels, and a Linux computer counts as a server, so it is high: two approvers.
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Restart services is offered on the device\'s Linux updates panel, for the services its latest scan listed.',
  integration: false,
  peerGate: 'actions_r8_v1',
  acknowledge: 'I understand that these services restart, and that connections to them may drop for a moment.',
  rollback: { kind: 'none', how: 'Nothing to undo: a restarted service runs the libraries now installed. A service that did not come back is started or repaired on the computer.' },
  platform: 'linux',
  repeat: { safe: true, why: 'try-restart restarts only what is running, and only what the computer still lists: a second run restarts nothing the first did not leave needing it.' },
};

export const LINUX_REBOOT: CatalogAction = {
  id: 'linux.reboot',
  version: 1,
  title: 'Reboot a Linux computer',
  description: 'Schedules a reboot after a warning: `shutdown -r +N` with a fixed message. Its basis is either "required" (the computer must itself say a reboot is required at that moment; unknown is never required) or "authorized" (people approved a reboot whatever the detection says). It is refused on a container (restart it from its host) and on a Proxmox VE node (the rolling-maintenance flow), and deferred while anyone is logged in unless the plan says otherwise. After it comes back, the worker checks the boot id changed, the expected kernel is running, the package database is consistent and the required services are active.',
  params: z.object({
    basis: z.enum(['required', 'authorized']),
    graceMinutes: z.number().int().min(1).max(240),
    ignoreSessions: z.boolean(),
    expectedKernel: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/).nullable(),
    requiredUnits: z.array(LinuxUnit).max(16),
  }).strict().refine((p) => new Set(p.requiredUnits).size === p.requiredUnits.length, { message: 'each unit once' }),
  warnings: [
    'The computer restarts: everything running on it stops, and anyone logged in loses unsaved work. They see a fixed warning first.',
    'If it does not come back, or comes back with the wrong kernel, a broken package database or a required service down, the reboot is recorded as failed and nothing else happens automatically: follow the recovery procedure (Linux updates, Failed reboot recovery).',
    LINUX_REBOOT_UNPROVEN,
  ],
  verification: 'The worker records the boot id and kernel before, and after the reboot signs a check: a new boot id, the expected kernel, the package database\'s own check from a fresh read-only scan, and each required service active. The portal decides again from those facts.',
  doesNotProve: ['that applications on the computer work', 'that a kernel module or driver loaded correctly', 'anything about the computer after the check'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Reboot is offered on the device\'s Linux updates panel, under the customer\'s Linux reboot policy.',
  integration: false,
  peerGate: 'actions_r8_v1',
  maxWindowHours: 4,
  acknowledge: 'I understand that this computer restarts, that anyone logged in loses unsaved work, and that a failed reboot is left for a person to recover.',
  rollback: { kind: 'none', how: 'A reboot cannot be undone. One that is still in its warning can be cancelled on the computer with `shutdown -c`.' },
  platform: 'linux',
  repeat: { safe: false, why: 'A second run reboots the computer again.' },
};

// ── Proxmox VE (0.275, §278, §279, §280) ────────────────────────────────────
// Keep in step with tools/windows-installer/internal/action/pve.go and
// catalog.go. The ids start with "linux." because the worker's poll is handed
// exactly the actions whose id does (§258); the programme brief's "pve.*" ids
// are these. Requested only through their own workflow
// (proxmox/proxmox.service.ts and proxmox/pve-rollout.service.ts).

/** Said wherever a Proxmox action is offered or described. */
export const LINUX_PVE_UNPROVEN = 'Proxmox VE discovery, node maintenance and container patching have been tested against transcribed pvesh, pvecm, ha-manager and ceph output shaped from Proxmox VE\'s documented interfaces and a simulated worker only; none of it has run against a real Proxmox VE node or cluster.';
/** A node name is a DNS label: letters, digits and hyphens, 1 to 63, not starting or ending with a hyphen (internal/pve nodeRE). */
const PVE_NODE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const PveNode = z.string().regex(PVE_NODE_RE).refine((s) => !s.endsWith('-'), 'a node name does not end with a hyphen');
const PveCluster = z.union([z.literal(''), PveNode]);
const PveCtid = z.string().regex(/^[1-9][0-9]{2,8}$/);
const PveFingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const PveVmid = z.number().int().min(100).max(999_999_999);
const PVE_WORKER_NEEDED = 'This needs the Linux management worker on the Proxmox VE node (installed with the installer\'s --worker option).';

export const LINUX_PVE_DISCOVER: CatalogAction = {
  id: 'linux.pve.discover',
  version: 1,
  title: 'Discover a Proxmox VE node',
  description: 'Reads this Proxmox VE node, its cluster and its guests and sends the signed discovery (rem0te-pve-discovery/1): cluster membership, quorum, votes and QDevice (pvesh, pvecm), the HA manager\'s state (ha-manager status), Ceph\'s health (ceph status), every VM and container with its node, state, lock and HA state, and running migrations and backups. Nothing is changed.',
  params: z.object({}).strict(),
  warnings: [PVE_WORKER_NEEDED, 'A fact the node cannot read is reported as unknown, and every safety rule refuses on unknown.', LINUX_PVE_UNPROVEN],
  verification: 'The worker signs the discovery with its device key; the portal verifies it under the key pinned for this node by its first signed scan.',
  doesNotProve: ['anything about the cluster after the moment it was read', 'that a guest\'s own services are healthy', 'that backups can be restored'],
  risk: () => 'low',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Discover is offered on Patching → Proxmox, for each node whose worker reports it.',
  integration: false,
  acknowledge: 'I understand that this reads the node and its cluster and changes nothing.',
  rollback: { kind: 'read_only', how: 'Nothing to undo: the discovery only reads.' },
  platform: 'linux',
  repeat: { safe: true, why: 'It only reads, so a second run changes nothing the first did not.' },
};

export const LINUX_PVE_NODE_MAINTENANCE: CatalogAction = {
  id: 'linux.pve.node.maintenance',
  version: 1,
  title: 'Proxmox VE node maintenance step',
  description: 'One step of a rolling maintenance, one node at a time. "enter": the node discovers its cluster again and refuses on any failed safety rule (quorum and quorum without this node, a two-node cluster without a QDevice, offline nodes, HA, Ceph, running migrations and backups, room on the other nodes); then HA maintenance mode on (ha-manager crm-command node-maintenance enable), each running guest the HA manager does not manage moved as the plan says (qm migrate --online; pct migrate --restart only with downtime authorized), and a bounded wait until nothing runs on the node. "exit": the node is back (online, a new boot id, the expected kernel, its cluster services active), Ceph has recovered, quorum and HA are sound; then maintenance mode off and the guests it moved moved back. Quorum votes, fencing and corosync are never touched.',
  params: z.object({
    step: z.enum(['enter', 'exit']),
    cluster: PveCluster,
    node: PveNode,
    vmPolicy: z.enum(['migrate', 'operator']),
    ctPolicy: z.enum(['migrate_restart', 'operator']),
    downtime: z.boolean(),
    expectedKernel: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/).nullable(),
    bootIdBefore: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/).nullable(),
    restore: z.array(z.object({ kind: z.enum(['qemu', 'lxc']), vmid: PveVmid, from: PveNode, to: PveNode }).strict()).max(200),
  }).strict()
    .refine((p) => new Set(p.restore.map((r) => `${r.kind}:${r.vmid}`)).size === p.restore.length, { message: 'each guest once' })
    .refine((p) => p.step === 'exit' || (p.expectedKernel === null && p.bootIdBefore === null && p.restore.length === 0), { message: 'entering names nothing to verify or restore' }),
  warnings: [
    'Guests on the node are moved to other nodes while it is maintained. A container cannot move while running without a restart: that is downtime, and it moves only when people authorized downtime.',
    'If any safety rule fails, or a guest cannot be moved, the step stops and the node is left as it is (possibly in maintenance mode) for a person; the rolling maintenance halts and never goes on to another node.',
    PVE_WORKER_NEEDED,
    LINUX_PVE_UNPROVEN,
  ],
  verification: 'The node makes its own discovery before the step and after it, signed, and the portal decides the next step only from that.',
  doesNotProve: ['that guests work after moving', 'that the node\'s hardware is sound', 'anything about the cluster after the step'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 180,
  direct: false,
  indirectVia: 'Steps are requested by a rolling maintenance on Patching → Proxmox, one node at a time.',
  integration: false,
  neverDirect: true,
  acknowledge: 'I understand that this node enters or leaves maintenance, that its guests move, and that a failed step halts the rolling maintenance for a person.',
  rollback: { kind: 'inverse', via: 'linux.pve.node.maintenance', how: 'Entering is undone by the exit step, and the exit by entering again: both are this action with the other step.' },
  platform: 'linux',
  repeat: { safe: false, why: 'A step moves guests; it is asked for again by the rolling maintenance (Resume), never re-run from the old plan.' },
};

export const LINUX_PVE_NODE_REBOOT: CatalogAction = {
  id: 'linux.pve.node.reboot',
  version: 1,
  title: 'Reboot a Proxmox VE node in maintenance',
  description: 'Reboots a node only while it is in HA maintenance mode with nothing running on it, quorum holds without it and Ceph is healthy (a standalone host only with downtime authorized), after a warning: `shutdown -r +N` with a fixed message. The exit step checks it came back.',
  params: z.object({ cluster: PveCluster, node: PveNode, downtime: z.boolean(), graceMinutes: z.number().int().min(1).max(60) }).strict(),
  warnings: [
    'The node restarts. On a standalone host every guest stops until it is back.',
    'A node that does not come back is left for a person: the rolling maintenance halts.',
    LINUX_PVE_UNPROVEN,
  ],
  verification: 'The worker records the boot id before; the exit step requires a new one, the expected kernel and the cluster services active.',
  doesNotProve: ['that the node will come back', 'that its hardware is sound'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Requested by a rolling maintenance on Patching → Proxmox, between the install and the exit step.',
  integration: false,
  maxWindowHours: 4,
  neverDirect: true,
  acknowledge: 'I understand that this node restarts and that a node that does not come back halts the maintenance for a person.',
  rollback: { kind: 'none', how: 'A reboot cannot be undone. One still in its warning can be cancelled on the node with `shutdown -c`.' },
  platform: 'linux',
  repeat: { safe: false, why: 'A second run reboots the node again.' },
};

/** A container's packages (Method B): the same manifest as linux.packages.*, re-simulated inside the container. */
const PveCtPkgRefs = z.array(LinuxPkgRef).min(1).max(MAX_LINUX_TXN_OPS).refine((a) => new Set(a.map((p) => `${p.name}\u0000${p.arch}`)).size === a.length, 'a package is named twice');

export const LINUX_PVE_CT_PACKAGES_SCAN: CatalogAction = {
  id: 'linux.pve.ct.packages.scan',
  version: 1,
  title: 'Scan a container\'s packages (from its node)',
  description: 'LXC Method B. The node\'s worker reads one container it hosts through `pct exec <ctid> -- <package tool>` (never a shell) and sends the container\'s signed scan; "preview" also simulates installing the named versions inside it and returns the exact transaction, "verify" reads their installed versions. Only a running, unlocked container that is not a template, whose fingerprint matches, with no Rem0te worker inside it (Method A).',
  params: z.discriminatedUnion('mode', [
    z.object({ ctid: PveCtid, fingerprint: PveFingerprint.nullable(), mode: z.literal('scan') }).strict(),
    z.object({ ctid: PveCtid, fingerprint: PveFingerprint, mode: z.literal('preview'), downloadOnly: z.literal(false), packages: PveCtPkgRefs }).strict(),
    z.object({ ctid: PveCtid, fingerprint: PveFingerprint, mode: z.literal('verify'), packages: PveCtPkgRefs }).strict(),
  ]),
  warnings: ['A stopped container is never started to be scanned.', PVE_WORKER_NEEDED, LINUX_PVE_UNPROVEN],
  verification: 'The node signs the container\'s scan with its device key; a preview returns the manifest and its SHA-256, which the portal recomputes.',
  doesNotProve: ['that the container\'s repositories are current', 'anything about the container afterwards'],
  risk: () => 'low',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Requested from a container on Patching → Proxmox.',
  integration: false,
  acknowledge: 'I understand that this reads the container\'s packages from its node and changes nothing.',
  rollback: { kind: 'read_only', how: 'Nothing to undo: it only reads and simulates.' },
  platform: 'linux',
  repeat: { safe: true, why: 'It only reads and simulates, so a second run changes nothing the first did not.' },
};

export const LINUX_PVE_CT_PACKAGES_INSTALL: CatalogAction = {
  id: 'linux.pve.ct.packages.install',
  version: 1,
  title: 'Install a container\'s updates (from its node)',
  description: 'LXC Method B. Installs exactly one previewed transaction inside one container through `pct exec` of its package manager, after the same checks as a computer\'s install and a new simulation inside the container that must match (transaction_changed otherwise). Never a transaction that names a kernel: a container shares its node\'s kernel. Success only when the container\'s package database shows every approved version.',
  params: z.object({ ctid: PveCtid, fingerprint: PveFingerprint, manifest: LinuxTxn.refine((m) => !m.downloadOnly && !m.kernel, 'a container installs, never a kernel'), bandwidthKBps: Bandwidth }).strict(),
  warnings: [...LINUX_TXN_WARNINGS, 'The container is not restarted; restart it on its own (Restart container) if its services need it.'],
  verification: 'The node reads every package\'s installed version from the container\'s package database after the install and sends a fresh signed scan of the container.',
  doesNotProve: ['that the container\'s applications still work', 'that the update fixed a vulnerability'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 240,
  direct: false,
  indirectVia: 'Requested from a container\'s preview on Patching → Proxmox.',
  integration: false,
  acknowledge: 'I understand that this installs exactly the previewed transaction in this container and that a changed transaction is refused.',
  rollback: { kind: 'none', how: 'Package managers have no safe automatic downgrade; follow the recovery procedure for the container\'s package manager (docs/linux-updates.md, Recovery).' },
  platform: 'linux',
  repeat: { safe: false, why: 'A second install is previewed and approved again, never re-run from the old plan.' },
};

export const LINUX_PVE_CT_RESTART: CatalogAction = {
  id: 'linux.pve.ct.restart',
  version: 1,
  title: 'Restart a container (from its node)',
  description: 'Restarts one running container with `pct reboot <ctid> --timeout 120`, never its node and never a stopped container, then checks it is running again with a new init process.',
  params: z.object({ ctid: PveCtid, fingerprint: PveFingerprint }).strict(),
  warnings: ['Everything in the container stops and starts again.', LINUX_PVE_UNPROVEN],
  verification: 'The node reads the container\'s state until it runs with a new init process, for up to five minutes.',
  doesNotProve: ['that the container\'s services work afterwards'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Requested from a container on Patching → Proxmox.',
  integration: false,
  maxWindowHours: 4,
  acknowledge: 'I understand that this container restarts and that everything in it stops for a moment.',
  rollback: { kind: 'none', how: 'A restart cannot be undone.' },
  platform: 'linux',
  repeat: { safe: false, why: 'A second run restarts the container again.' },
};

/** 0.276 (§282): Rem0te's snapshot names, rem0te-g<generation>-<n> (internal/pve snapNameRE; CHECK in migration 0223). */
export const PVE_SNAPSHOT_NAME_RE = /^rem0te-g[1-9][0-9]{0,5}-[1-9][0-9]{0,5}$/;

export const LINUX_PVE_SNAPSHOT: CatalogAction = {
  id: 'linux.pve.snapshot',
  version: 1,
  title: 'Snapshot a guest before patching (on its node)',
  description: 'Takes one named snapshot of one VM or container with `qm snapshot <vmid> <name>` or `pct snapshot <ctid> <name>` on the node that hosts it, only when the guest is on that node, is not a template and is not locked, and never over an existing snapshot. The name is always rem0te-g<generation>-<n>. It adds a recovery point and nothing else: Rem0te never rolls a guest back, never deletes a snapshot and never restores a backup.',
  params: z.object({ node: PveNode, kind: z.enum(['qemu', 'lxc']), vmid: PveCtid, name: z.string().regex(PVE_SNAPSHOT_NAME_RE) }).strict(),
  warnings: [
    'A snapshot uses space on the guest\'s own storage and grows while it is kept. A thin pool that fills stops every guest on it: check the space before, and remove old snapshots yourself on the node; Rem0te never deletes one.',
    'A snapshot of a running VM is of its disks only (no memory state): it is what a power cut would leave.',
    'A snapshot lives on the same storage as the guest: it is not a backup and is lost with that storage.',
    PVE_WORKER_NEEDED, LINUX_PVE_UNPROVEN,
  ],
  verification: 'The node reads the guest\'s snapshot list afterwards: success only when it names the snapshot.',
  doesNotProve: ['that the guest can be rolled back to it', 'that the guest\'s data was consistent when it was taken', 'that any backup can be restored'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Requested from a guest on Patching → Proxmox.',
  integration: false,
  maxWindowHours: 4,
  acknowledge: 'I understand that this takes a snapshot on the guest\'s own storage, that it uses space there, and that Rem0te never rolls back to it or deletes it.',
  rollback: { kind: 'none', how: 'A snapshot is removed on the node by a person (Rem0te never deletes a recovery point).' },
  platform: 'linux',
  repeat: { safe: false, why: 'Each snapshot has its own name: another is asked for, never this one re-run.' },
};

// ── RustDesk password rotation on Linux (0.309, §313) ───────────────────────
// Changed in 0.309 at the owner's decision of 2026-12-28. Keep in step with
// internal/action/linuxrustdesk.go. Requested from the device's diagnostics
// (Rotate credential) on a Linux computer whose worker reports it.

/** Said wherever it is offered or described. */
export const LINUX_RUSTDESK_UNPROVEN = 'The Linux RustDesk rotation has been tested against the code of the worker with a stand-in RustDesk only; it has not set a password on a real Linux computer.';

export const LINUX_RUSTDESK_ROTATE: CatalogAction = {
  id: 'linux.rustdesk.rotate',
  version: 1,
  title: 'Rotate the RustDesk password (Linux)',
  description: 'Sets a new RustDesk permanent password on one Linux computer through its management worker. The worker draws the password itself, encrypts it to this server\'s escrow key before it changes anything, and applies it with `rustdesk --password` (no shell). Only the ciphertext comes back; this server opens it, stores the password sealed as the computer\'s credential, and the previous one stays stored until the new one is confirmed.',
  params: RustdeskRotateParams as unknown as z.ZodType<Record<string, unknown>>,
  warnings: [
    'Anyone connected with the old password keeps their session, but the old password stops working for new connections at once.',
    LINUX_RUSTDESK_UNPROVEN,
  ],
  verification: 'The worker reports "succeeded" only when rustdesk --password exited 0, with a signed SHA-256 commitment to the password beside the ciphertext; this server stores it only when the ciphertext opens and matches that commitment.',
  doesNotProve: ['that RustDesk accepts the password for a connection (only connecting does)', 'that nobody else knows another way into the computer'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 30,
  direct: false,
  indirectVia: 'Requested with Rotate credential on the device\'s Diagnostics tab.',
  integration: false,
  acknowledge: 'I understand that this replaces this computer\'s RustDesk password, and that the old one stops working for new connections.',
  rollback: { kind: 'none', how: 'A rotation cannot be undone: rotate again, or set a password on the computer.' },
  platform: 'linux',
  repeat: { safe: true, why: 'A second run draws another password and escrows it the same way; nothing else changes.' },
};

// ── Script runs on Linux (0.309.1, §258 exception, §313a) ───────────────────
// Changed in 0.309.1 at the owner's decision of 2026-12-28. Keep in step with
// internal/action/linuxscript.go and internal/linuxhost/shell.go.

/** Said wherever a Linux run is offered or described. */
export const LINUX_SCRIPT_UNPROVEN = 'Linux script runs have been tested with the code of the worker and /bin/sh on a test host only; none has run on a real managed Linux server.';

export const LINUX_SCRIPT_RUN: CatalogAction = {
  id: 'linux.script.run',
  version: 1,
  title: 'Run an approved script (Linux)',
  description: `Runs one approved POSIX sh script-library version, whose exact SHA-256 the approval signer has on its own allowlist, as root on one Linux computer through its management worker: the bytes go to \`/bin/sh -s\` on its standard input, with no argument, in a fresh temporary folder. Stopped at the timeout (${TIMEOUT_MINUTES.join(', ')} minutes); the first ${MAX_SCRIPT_OUTPUT_BYTES / 1024} KB of each output stream are kept, redacted.`,
  params: ScriptRunParams.refine((p) => Object.keys(p.parameters).length === 0, 'a Linux script takes no arguments'),
  warnings: [
    'The script runs as root: it can do anything on the computer. The timeout, the output limits and the temporary folder limit accidents; they do not stop a script that means harm. Read the script before you approve.',
    'The worker runs exactly the bytes whose SHA-256 is shown here and refuses any others. Nothing typed in the console reaches the shell.',
    'A script stopped at its timeout may have done part of its work. Everything it started is stopped with it.',
    LINUX_SCRIPT_UNPROVEN,
  ],
  verification: 'The worker reports the exit code, whether it was stopped at the timeout, how long it ran, and its output and errors (bounded and redacted, on the computer and again on receipt).',
  doesNotProve: ['that the script did what its description says', 'that a zero exit code means success, unless the script makes it so', 'that nothing else changed'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 90,
  direct: false,
  indirectVia: 'Scripts are run from an approved version in the script library.',
  integration: false,
  acknowledge: 'I understand that this runs the script as root on this computer, and that a stopped script may have done part of its work.',
  rollback: { kind: 'none', how: 'What a script changes is its own; undoing it is another approved script.' },
  platform: 'linux',
  repeat: { safe: false, why: 'The catalog cannot know whether a script does the same thing twice, so a run is never treated as safe to repeat.' },
};

// ── Installing a new package, or removing one, on Linux (0.315) ─────────────
// pm.linux-new-package-install. Changed in 0.315.0 at the owner's decision of
// 2026-12-28. Keep in step with internal/action/linuxsoftware.go and
// internal/linuxpkg/pkgchange.go. Requested from the device's Patches tab
// (Linux updates card: Install or remove a package).

/** Said wherever either is offered or described. */
export const LINUX_SOFTWARE_UNPROVEN = 'Installing and removing a chosen Linux package has been tested with transcribed package-manager fixtures and a simulated worker only; it has not run on a real managed Linux server.';
/**
 * Never installed or removed by linux.software.*: the init system, the C
 * library and the tools a system cannot work without, the package manager,
 * the kernel and bootloaders, a Proxmox VE node's platform, RustDesk and
 * Rem0te's own. The same list as the worker's (linuxsoftware.go
 * softwareNeverNames and softwareNeverPrefixes); the worker's package library
 * adds the package manager's own essential, required and protected packages.
 */
export const LINUX_SOFTWARE_NEVER_NAMES = [
  'systemd', 'systemd-sysv', 'init', 'sysvinit-core', 'openrc',
  'libc6', 'libc-bin', 'glibc', 'glibc-common', 'musl',
  'coreutils', 'util-linux', 'busybox',
  'base-files', 'base-passwd', 'filesystem', 'setup', 'login', 'passwd', 'shadow-utils',
  'openssh-server', 'openssh', 'ca-certificates', 'gnupg', 'debian-archive-keyring',
  'rustdesk',
  'apt', 'dpkg', 'rpm', 'dnf', 'dnf5', 'libdnf', 'libdnf5', 'yum', 'zypper', 'libzypp', 'apk-tools',
  'kernel', 'kernel-core', 'kernel-default', 'proxmox-ve',
] as const;
export const LINUX_SOFTWARE_NEVER_PREFIXES = ['rem0te', 'rustdesk', 'linux-image', 'linux-modules', 'linux-signed', 'linux-headers', 'linux-libc', 'kernel-', 'pve-', 'proxmox-', 'grub', 'shim', 'systemd-', 'libsystemd', 'efibootmgr'] as const;
export const linuxSoftwareNever = (name: string) => (LINUX_SOFTWARE_NEVER_NAMES as readonly string[]).includes(name) || LINUX_SOFTWARE_NEVER_PREFIXES.some((p) => name.startsWith(p));
/** Exactly a package name and its edition (version), the token rules, never a protected name. */
export const LinuxSoftwareParams = z.object({
  name: z.string().regex(LINUX_PKG_NAME_RE).refine((n) => !linuxSoftwareNever(n), 'a kernel, infrastructure, remote-support or Rem0te package is never installed or removed this way'),
  edition: z.string().regex(LINUX_PKG_VERSION_RE),
}).strict();

const LINUX_SOFTWARE_WARNINGS = [
  LINUX_WORKER_NEEDED,
  'The plan names one package and its exact edition (version). Before anything runs the worker checks the package manager\'s lock, free space, the package database\'s health and any hold, then simulates the change: anything but exactly this package (and, for an install, new dependencies) is refused and nothing runs.',
  'The kernel, the package manager, bootloaders, the init system and C library, a Proxmox VE node\'s platform, RustDesk and Rem0te\'s own packages are never installed or removed this way; nor is a package the package manager calls essential, required or protected.',
  LINUX_SOFTWARE_UNPROVEN,
];

export const LINUX_SOFTWARE_INSTALL: CatalogAction = {
  id: 'linux.software.install',
  version: 1,
  title: 'Install a package (Linux)',
  description: 'Installs one package that is not installed, at exactly the edition named, with the package manager\'s own argument list (no shell). The simulation may add new dependencies and nothing else: an install that would upgrade, downgrade, reinstall or remove anything already there is refused. Success is reported only when the package database shows the package at that edition. Nothing is restarted.',
  params: LinuxSoftwareParams,
  warnings: [...LINUX_SOFTWARE_WARNINGS, 'A package installed this way is configured by its own maintainer scripts, which run as root.'],
  verification: 'The worker reads the package database afterwards and reports success only when the package is installed at the approved edition; it lists every package the simulation added, then sends a fresh signed scan.',
  doesNotProve: ['that the program works or is configured', 'that its maintainer scripts did nothing else', 'that the package is safe to run'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 120,
  direct: false,
  indirectVia: 'Requested from the device\'s Patches tab (Linux updates card: Install or remove a package).',
  integration: false,
  acknowledge: 'I understand that this installs exactly this package and edition, with any new dependencies, as root.',
  neverDirect: true,
  rollback: { kind: 'inverse', via: 'linux.software.uninstall', how: 'Remove the package again with linux.software.uninstall. New dependencies it brought stay installed.' },
  platform: 'linux',
  repeat: { safe: true, why: 'A second install of a package that is now installed is refused before anything runs.' },
};

export const LINUX_SOFTWARE_UNINSTALL: CatalogAction = {
  id: 'linux.software.uninstall',
  version: 1,
  title: 'Remove a package (Linux)',
  description: 'Removes one installed package, installed now at exactly the edition named, and nothing else, with the package manager\'s own argument list (no shell). Configuration files are kept (remove, not purge). A package another package depends on, one the package manager calls essential, required or protected, or one held, is refused. Success is reported only when the package database no longer lists it.',
  params: LinuxSoftwareParams,
  warnings: [...LINUX_SOFTWARE_WARNINGS, 'Whatever the package provided stops working. Its configuration files stay on the computer.'],
  verification: 'The worker reads the package database afterwards and reports success only when the package is no longer installed, then sends a fresh signed scan.',
  doesNotProve: ['that nothing on the computer still needed what it provided', 'that its files outside the package database are gone'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 120,
  direct: false,
  indirectVia: 'Requested from the device\'s Patches tab (Linux updates card: Install or remove a package).',
  integration: false,
  acknowledge: 'I understand that this removes exactly this package, and that whatever it provided stops working.',
  neverDirect: true,
  rollback: { kind: 'inverse', via: 'linux.software.install', how: 'Install the package again with linux.software.install, if its repository still offers that edition.' },
  platform: 'linux',
  repeat: { safe: true, why: 'A second removal of a package that is gone is refused before anything runs.' },
};

// ── Reinstalling RustDesk on Linux (0.315.1, §325) ──────────────────────────
// ra.linux-reinstall. Changed in 0.315.1 at the owner's decision of
// 2026-12-28. Keep in step with internal/action/linuxrustdeskreinstall.go.
// Requested with Reinstall RustDesk on the device's Diagnostics tab.

/** Said wherever it is offered or described. */
export const LINUX_RUSTDESK_REINSTALL_UNPROVEN = 'Reinstalling RustDesk on Linux has been tested against the code of the worker with a stand-in package and package manager only; it has not reinstalled RustDesk on a real Linux computer.';

export const LINUX_RUSTDESK_REINSTALL: CatalogAction = {
  id: 'linux.rustdesk.reinstall',
  version: 1,
  title: 'Reinstall RustDesk (Linux)',
  description: 'Reinstalls RustDesk on one Linux computer through its management worker, from the package the signed release names: the version and the package SHA-256 in posix/rustdesk.txt, which the worker reads again through the signed update chain and must match the plan. The package is kept only with that digest and installed with the package manager\'s own argument list (no shell). Then the worker draws a new permanent password, escrows it to this server\'s key and sets it; the previous password stays stored until the new one is confirmed.',
  params: RustdeskReinstallParams as unknown as z.ZodType<Record<string, unknown>>,
  warnings: [
    'RustDesk restarts while it is reinstalled: open sessions end, and the computer cannot be reached through RustDesk until it is back.',
    'The new password replaces the old one for new connections once it is set. If the reinstall or the password fails, the stored password stays and the result says so.',
    LINUX_RUSTDESK_REINSTALL_UNPROVEN,
  ],
  verification: 'The worker reports "succeeded" only when the package database shows RustDesk at the signed version and rustdesk --password exited 0, with a signed commitment to the password beside its ciphertext; this server stores it only when the ciphertext opens and matches that commitment.',
  doesNotProve: ['that RustDesk connects to the relay (only connecting does)', 'that RustDesk\'s own settings survived the reinstall'],
  risk: () => 'high',
  maxTargets: 1,
  resultDeadlineMinutes: 60,
  direct: false,
  indirectVia: 'Requested with Reinstall RustDesk on the device\'s Diagnostics tab.',
  integration: false,
  acknowledge: 'I understand that this reinstalls RustDesk from the signed release, ends open sessions and replaces this computer\'s RustDesk password.',
  neverDirect: true,
  rollback: { kind: 'none', how: 'A reinstall cannot be undone: reinstall again from the release signed then, or install another version on the computer.' },
  platform: 'linux',
  repeat: { safe: true, why: 'A second run installs the same signed package again and draws and escrows another password; nothing else changes.' },
};

/** The seven Proxmox actions, in catalog order (0.276 adds the snapshot). */
export const LINUX_PVE_ACTIONS = [LINUX_PVE_DISCOVER, LINUX_PVE_NODE_MAINTENANCE, LINUX_PVE_NODE_REBOOT, LINUX_PVE_CT_PACKAGES_SCAN, LINUX_PVE_CT_PACKAGES_INSTALL, LINUX_PVE_CT_RESTART, LINUX_PVE_SNAPSHOT] as const;

export const CATALOG: CatalogAction[] = [SERVICE_START, UPDATE_INSTALL, SERVICE_RESTART, REBOOT_SCHEDULE, REBOOT_CANCEL, LOGS_COLLECT, SCRIPT_RUN, SOFTWARE_INSTALL, SOFTWARE_UNINSTALL, SOFTWARE_REMOVE, SERVICE_CONTROL, PROCESS_STOP, AGENT_REMOVE, UPDATE_UNINSTALL, REMOVABLE_STORAGE, LOCAL_ADMIN_ROTATE, APPLOCKER_APPLY, APPLOCKER_ENFORCE, DISK_CLEANUP, LINUX_HEALTH_CHECK, LINUX_PACKAGES_SCAN, LINUX_PACKAGES_REFRESH, LINUX_PACKAGES_DOWNLOAD, LINUX_PACKAGES_INSTALL, LINUX_SERVICES_RESTART, LINUX_REBOOT, LINUX_PVE_DISCOVER, LINUX_PVE_NODE_MAINTENANCE, LINUX_PVE_NODE_REBOOT, LINUX_PVE_CT_PACKAGES_SCAN, LINUX_PVE_CT_PACKAGES_INSTALL, LINUX_PVE_CT_RESTART, LINUX_PVE_SNAPSHOT, LINUX_RUSTDESK_ROTATE, LINUX_SCRIPT_RUN, LINUX_SOFTWARE_INSTALL, LINUX_SOFTWARE_UNINSTALL, LINUX_RUSTDESK_REINSTALL];

/** The log sources windows.logs.collect returns, in order; the agent sends the same. */
export const LOG_SOURCES = ['system_errors', 'application_errors', 'agent_journal', 'agent_log', 'rustdesk_log'] as const;
export const MAX_LOG_SECTION_CHARS = 12 * 1024;
export const MAX_LOGS_CHARS = 40 * 1024;
export const catalogEntry = (id: string, version: number) => CATALOG.find((a) => a.id === id && a.version === version) ?? null;

/**
 * 0.280 (§287, cs.proposal-advertise-direct-only): the one rule for what
 * ClientSt0r may propose. Integration-allowed AND direct: a proposal is a
 * request through ActionsService.request (one computer, its Request path),
 * which refuses every non-direct action with ACTION_NOT_DIRECT, so an action
 * that is not direct can only fail there. windows.update.install@1 was
 * advertised from 0.26 to 0.279 and every proposal for it failed that way; it
 * is installed through a patch deployment (§15), and routing a proposal there
 * is proposal P25, not this. capabilities, the proposal refusal and a fix
 * request all read this; nothing else decides it.
 */
export function peerProposable(a: CatalogAction | null | undefined, gates: readonly PeerGate[] = []): a is CatalogAction {
  return !!a && ((a.integration && a.direct) || (!!a.peerGate && gates.includes(a.peerGate)));
}
/**
 * 0.293 (§300): `gates` are the proposed features active for the asking peer
 * (P25's actions_r8_v1), decided by the integration layer from P19's double
 * opt-in; empty (the default, and always with the switch off) is today's set.
 * A gated action that is not direct (linux.services.restart@1,
 * linux.reboot@1) is routed by the proposal service to its own workflow,
 * never through the one-computer Request path.
 */
export const peerProposableIds = (gates: readonly PeerGate[] = []): string[] => CATALOG.filter((a) => peerProposable(a, gates)).map((a) => `${a.id}@${a.version}`);
/**
 * 0.172 (§162): what a request would be expected to do, for a preview: the
 * catalog's own verification, what it never proves, and §89's rollback and
 * repeat data, served as they are. Served only: nothing decides on it.
 */
export function expectedOf(a: CatalogAction) {
  return { verification: a.verification, doesNotProve: a.doesNotProve, rollback: a.rollback, repeat: a.repeat };
}

/** Approvals required by risk. The agent enforces the same minimums. */
export const APPROVALS_REQUIRED: Record<Risk, number> = { low: 1, high: 2 };
/**
 * Direct mode (0.40). A business the approval signer's operator set to
 * `--approval direct` has its plans signed at admission, with no approvers:
 * the plan says `policy.approval: 'direct'`, asks for 0 approvals and never
 * for customer sign-off. The agent relaxes its approval rules only on that
 * signed field (internal/action isDirect).
 */
export const DIRECT = 'direct' as const;
export const approvalsRequiredFor = (risk: Risk, direct: boolean) => (direct ? 0 : APPROVALS_REQUIRED[risk]);
/** Whether a stored plan was signed in direct mode. */
export function planDirect(plan: unknown): boolean {
  return (plan as { policy?: { approval?: unknown } } | null)?.policy?.approval === DIRECT;
}
/** The most any action allows; each action sets its own (maxTargets). */
export const MAX_TARGETS = MAX_RING_TARGETS;
/** Longest window a requester may ask for. */
export const MAX_WINDOW_HOURS = 24;

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);
const Iso = z.string().datetime();

export const Target = z.object({
  endpointId: Id,
  businessId: Id,
  businessName: z.string().max(120),
  hostname: z.string().max(64),
  deviceClass: z.string().max(32),
  /** 0.256 (§258): empty for a headless Linux computer, which has no RustDesk; it is named by managementId instead. */
  rustdeskId: z.union([z.string().regex(/^[0-9]{6,15}$/), z.literal('')]),
  /** 0.256 (§258): a headless computer's management identity (common/management-id.ts), only on a Linux worker plan. */
  managementId: z.string().regex(/^rm-[0-9a-f]{32}$/).optional(),
  /** sha256(device secret) — the agent recomputes it from its own state. */
  deviceSecretSha256: Hex64,
}).strict().refine((t) => (t.rustdeskId === '') !== (t.managementId === undefined), { message: 'a target is named by its RustDesk ID or its management ID, exactly one' });

export const Approver = z.object({
  userId: Id,
  name: z.string().max(120),
  role: z.enum(['approver', 'customer']),
  credentialSha256: Hex64,
  at: Iso,
}).strict();

/** What the approver sees and signs. Every field is bound by the signature. */
export const Plan = z.object({
  schema: z.literal(PLAN_SCHEMA),
  jobId: z.string().regex(/^[a-f0-9]{32}$/),
  action: z.object({ id: z.string(), version: z.number().int().positive() }).strict(),
  /**
   * The signed agent build that may execute it (TUF target windows/rem0te-agent.exe),
   * or (0.256, §258) for a Linux action the Linux worker build for its architecture.
   */
  artifact: z.object({ target: z.enum(['windows/rem0te-agent.exe', LINUX_WORKER_TARGETS.amd64, LINUX_WORKER_TARGETS.arm64]), sha256: Hex64 }).strict(),
  params: z.record(z.string(), z.unknown()),
  targets: z.array(Target).min(1).max(MAX_TARGETS),
  requestedBy: z.object({ userId: Id, name: z.string().max(120), via: z.enum(['portal', 'clientst0r']) }).strict(),
  /** Where the suggestion came from; an AI suggestion still needs every approval. */
  origin: z.object({ kind: z.enum(['technician', 'ai_suggestion']), ticketRef: z.string().max(200).nullable() }).strict(),
  reason: z.string().min(3).max(500),
  policy: z.object({
    risk: z.enum(['low', 'high']),
    /** 0 only in direct mode (validatePlanAction). */
    approvalsRequired: z.number().int().min(0).max(5),
    customerSignoff: z.boolean(),
    /** 0.40: present only when the signer's operator set the business to direct mode. */
    approval: z.literal(DIRECT).optional(),
  }).strict(),
  window: z.object({ notBefore: Iso, notAfter: Iso }).strict(),
  /**
   * What the approver is shown about the parameters (v0.27): an update's KB
   * and title, as the computers reported them. Signed with everything else,
   * but never consulted by the agent, which decides from Windows Update's own
   * answer — so a misleading title can mislabel an update, never widen what
   * is installed.
   */
  display: z.object({
    updates: z.array(z.object({
      updateId: z.string().regex(UPDATE_ID_RE), revision: z.number().int(), kb: z.string().max(16).nullable(),
      title: z.string().max(300), className: z.string().max(64).nullable(), severity: z.string().max(32).nullable(),
    }).strict()).max(MAX_UPDATES_PER_PLAN),
    deployment: z.object({ id: Id, name: z.string().max(120), ring: z.number().int().min(0).max(9), rings: z.number().int().min(1).max(10) }).strict().nullable(),
    /** 0.32: the patch policy this plan was signed under, if any (the signer checks it is the one it holds). */
    policy: z.object({ id: z.string().regex(/^[a-f0-9]{32}$/), name: z.string().max(120), digest: Hex64 }).strict().optional(),
    /** 0.34: the catalog entry a software plan comes from (name, publisher, where its hash came from). */
    software: SoftwareDisplay.optional(),
  }).strict().optional(),
  /**
   * 0.34, windows.script.run only: the signer's allowlist entry for the
   * version it runs (script-run.ts ScriptBlock). Bound by the signature; the
   * signer refuses a plan whose block is not exactly its entry.
   */
  script: ScriptBlock.optional(),
  createdAt: Iso,
  /** Filled in by the signer when the quorum is met. */
  approvers: z.array(Approver).max(6),
  signedAt: Iso.nullable(),
}).strict();
export type Plan = z.infer<typeof Plan>;

export const Envelope = z.object({
  schema: z.literal(ENVELOPE_SCHEMA),
  kid: z.string().regex(/^[A-Za-z0-9_-]{4,64}$/),
  /** base64 of the exact canonical plan bytes that were signed. */
  plan: z.string().max(65536),
  /** base64 Ed25519 signature over PLAN_SIGNING_PREFIX + plan bytes. */
  sig: z.string().max(200),
}).strict();
export type Envelope = z.infer<typeof Envelope>;

/** Validate the action-specific parts of a plan against the catalog. */
export function validatePlanAction(p: Plan): { ok: true; action: CatalogAction } | { ok: false; reason: string } {
  const a = catalogEntry(p.action.id, p.action.version);
  if (!a) return { ok: false, reason: 'unknown_action' };
  if (!a.params.safeParse(p.params).success) return { ok: false, reason: 'params_not_allowed' };
  const sp = scriptPlanProblem(p);
  if (sp) return { ok: false, reason: sp };
  if (p.targets.length > a.maxTargets) return { ok: false, reason: 'too_many_targets' };
  // 0.256 (§258): a Linux action names the Linux worker build and only a
  // Windows action names the Windows agent; a Windows plan names every
  // computer by its RustDesk ID, as before.
  const linux = a.platform === 'linux';
  if (linux !== p.artifact.target.startsWith('linux/')) return { ok: false, reason: 'artifact_mismatch' };
  if (!linux && p.targets.some((t) => t.rustdeskId === '' || t.managementId !== undefined)) return { ok: false, reason: 'bad_targets' };
  const eps = new Set(p.targets.map((t) => t.endpointId)), rids = new Set(p.targets.map((t) => `${t.rustdeskId}|${t.managementId ?? ''}`));
  if (eps.size !== p.targets.length || rids.size !== p.targets.length) return { ok: false, reason: 'duplicate_target' };
  const risk = a.risk(p.targets);
  if (p.policy.risk !== risk) return { ok: false, reason: 'risk_mismatch' };
  // 0.250 (§251): an action that always needs its approvers is never direct.
  if (p.policy.approval === DIRECT && a.neverDirect) return { ok: false, reason: 'direct_not_allowed' };
  if (p.policy.approval === DIRECT) {
    if (p.policy.customerSignoff) return { ok: false, reason: 'direct_with_customer_signoff' };
    if (p.policy.approvalsRequired !== 0) return { ok: false, reason: 'policy_mismatch' };
  } else if (p.policy.approvalsRequired < APPROVALS_REQUIRED[risk]) return { ok: false, reason: 'too_few_approvals_required' };
  const nb = Date.parse(p.window.notBefore), na = Date.parse(p.window.notAfter);
  if (!(na > nb) || na - nb > (a.maxWindowHours ?? MAX_WINDOW_HOURS) * 3600_000) return { ok: false, reason: 'bad_window' };
  return { ok: true, action: a };
}

/**
 * Suggestions that can never become a plan, whatever the catalog grows into.
 * Used to label ClientSt0r proposals that name something outside the catalog.
 */
export const BLOCKED_CATEGORIES = ['arbitrary_command', 'credential_extraction', 'backup_removal', 'defense_disable', 'admin_grant', 'disk_wipe'] as const;

/** The digest an approver is shown and assents to: the plan before anyone approved it. */
export function planDigest(p: Plan): string {
  return createHash('sha256').update(canonicalJson({ ...p, approvers: [], signedAt: null })).digest('hex');
}

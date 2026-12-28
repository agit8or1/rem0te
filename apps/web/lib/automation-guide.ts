/**
 * Software and automation, guided (0.95, UX P1-9; directive §15).
 *
 * Pure: no import, no clock, no request. Everything here only filters or
 * describes what the catalog, the script library and the schedule APIs
 * already returned. Nothing decides who may deploy, run or approve: the
 * server, the approval signer and the agent still do, and every refusal the
 * server gives is still shown as it is.
 */

// ---------------------------------------------------------------------------
// Software deployment: why a device's result is what it is
// ---------------------------------------------------------------------------

export interface FailureText { title: string; what: string; fix: string }

/**
 * Every `Reason` the agent's software actions report
 * (tools/windows-installer/internal/action/software.go). The unit test reads
 * that file and fails if a reason is missing here or named here but not
 * there.
 */
export const SOFTWARE_FAILURES: Record<string, FailureText> = {
  winget_unavailable: {
    title: 'winget is not available',
    what: 'The device has no winget (App Installer) the SYSTEM account can run, so nothing was attempted.',
    fix: 'Install or repair App Installer from the Microsoft Store or winget’s releases on the device, then request the ring again.',
  },
  winget_too_old: {
    title: 'winget is too old',
    what: 'App Installer on the device is older than 1.7, which the agent needs. Nothing was attempted.',
    fix: 'Update App Installer on the device, then request the ring again.',
  },
  no_software: {
    title: 'This agent cannot deploy software',
    what: 'The device runs an agent build without software deployment.',
    fix: 'Update the device to the signed agent from its Agent card.',
  },
  params_not_allowed: {
    title: 'The plan was outside this agent’s catalog',
    what: 'The agent refused the package id, version, scope or detection rule before doing anything.',
    fix: 'Usually an older agent: update it. If it persists, compare the catalog entry with docs/software-deployment.md.',
  },
  managed_elsewhere: {
    title: 'Software on this device is managed elsewhere',
    what: 'Configuration Manager or Intune manages software on this device, so the agent refused rather than compete with it.',
    fix: 'Deploy this package from that tool, or remove the device from this deployment.',
  },
  detection_failed: {
    title: 'The detection rule could not be read',
    what: 'The agent could not check whether the software is installed, so it did not install or uninstall anything.',
    fix: 'Check the rule on the catalog entry (registry key, display name or file path) against the device.',
  },
  download_failed: {
    title: 'The installer did not download',
    what: 'winget could not fetch the installer from its source. Nothing was installed.',
    fix: 'Check the device’s internet access and proxy, then request the ring again.',
  },
  installer_not_found: {
    title: 'The installer was not found',
    what: 'winget downloaded nothing the agent could hash, or the pinned version is no longer published.',
    fix: 'Check the version on the catalog entry is still in winget-pkgs; pin a newer one if it was withdrawn.',
  },
  hash_mismatch: {
    title: 'The installer’s hash did not match',
    what: 'The installer’s SHA-256 is not the one the plan pins, so it was refused: by the agent when it downloaded it, or by winget when the install fetched it again from the verified manifest. Nothing was installed.',
    fix: 'The publisher may have replaced the file. Confirm the new hash from winget-pkgs and change the catalog entry (a new revision, approved again).',
  },
  manifest_hash_mismatch: {
    title: 'The manifest did not declare the pinned hash',
    what: 'winget’s manifest for this version names a different installer hash. Nothing was installed.',
    fix: 'Check winget-pkgs for this version and update the catalog entry.',
  },
  manifest_changed: {
    title: 'The verified manifest changed before the install',
    what: 'The manifest the agent checked against the pinned hash was different when winget was about to install from it. Nothing was installed.',
    fix: 'Something on the device is changing the agent’s own job folder. Check the device for tampering, then request the ring again.',
  },
  timeout: {
    title: 'winget did not finish in time',
    what: 'The install or uninstall was stopped. The installer may still have changed the device, so the result is uncertain.',
    fix: 'Check Programs and Features on the device, then use Reconcile to record what you found.',
  },
  install_failed: {
    title: 'The install failed',
    what: 'winget ran the installer and it reported an error (the exit code is under “What it reported”).',
    fix: 'Look the exit code up in the publisher’s documentation; a restart or a closed application often clears it.',
  },
  uninstall_failed: {
    title: 'The uninstall failed',
    what: 'winget ran the uninstaller and it reported an error (the exit code is under “What it reported”).',
    fix: 'Look the exit code up in the publisher’s documentation, or remove it from the device’s Software tab.',
  },
  not_effective: {
    title: 'winget said done, but the detection rule disagrees',
    what: 'winget reported success, yet the catalog entry’s detection rule does not see the expected state afterwards.',
    fix: 'The rule may name the wrong key, name or version. Check it against the device, then change the entry.',
  },
  restart_required: {
    title: 'A restart is needed to finish',
    what: 'The change was made, and Windows says it completes after a restart. Rem0te does not restart the device for a software plan.',
    fix: 'Restart the device in a maintenance window (a restart action or a restart window).',
  },
  no_change: {
    title: 'Nothing needed doing',
    what: 'The detection rule already showed the expected state, so the agent did not run winget.',
    fix: 'Nothing to fix.',
  },
  not_executed: {
    title: 'Not run',
    what: 'The agent did not get as far as running winget.',
    fix: 'The detail beside it says why.',
  },
};

/** The explanation for a device's reason, or null for one this list does not name (its own words are shown instead). */
export function softwareFailure(reason: string | null | undefined): FailureText | null {
  if (!reason) return null;
  return Object.prototype.hasOwnProperty.call(SOFTWARE_FAILURES, reason) ? SOFTWARE_FAILURES[reason] : null;
}

// ---------------------------------------------------------------------------
// Software catalog: search and the facts of one entry
// ---------------------------------------------------------------------------

export interface CatalogEntryLike {
  name: string; packageId: string; publisher: string | null; version: string; scope: 'global' | 'business';
  hashSource: 'winget_pkgs' | 'admin_pasted'; architecture: string | null; installerSha256: string;
  manifestUrl: string | null; manifestSha256: string | null; archivedAt: string | null;
  detection: { kind: 'display_name' | 'uninstall_key' | 'file_version' } | null;
}

export interface CatalogFilter { q: string; scope: '' | 'global' | 'business'; hash: '' | 'winget_pkgs' | 'admin_pasted'; detection: '' | 'display_name' | 'uninstall_key' | 'file_version' }
export const EMPTY_CATALOG_FILTER: CatalogFilter = { q: '', scope: '', hash: '', detection: '' };

const norm = (s: string | null | undefined) => (s ?? '').toLowerCase();

/** Every word of the search must appear in the name, package id, publisher or version. */
export function matchesWords(q: string, fields: (string | null | undefined)[]): boolean {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const hay = fields.map(norm).join(' ');
  return words.every((w) => hay.includes(w));
}

export function filterCatalog<T extends CatalogEntryLike>(rows: T[], f: CatalogFilter): T[] {
  return rows.filter((e) =>
    matchesWords(f.q, [e.name, e.packageId, e.publisher, e.version])
    && (!f.scope || e.scope === f.scope)
    && (!f.hash || e.hashSource === f.hash)
    && (!f.detection || e.detection?.kind === f.detection));
}

export interface Fact { label: string; value: string; mono?: boolean }

/** What a catalog entry pins, what it needs on the device and how success is told, in words. */
export function catalogFacts(e: CatalogEntryLike, detectionText: string): Fact[] {
  return [
    { label: 'Version', value: `${e.version}, pinned. A device is given exactly this version, never a newer one.` },
    { label: 'Publisher', value: e.publisher || 'Not recorded' },
    { label: 'Installer SHA-256', value: e.installerSha256, mono: true },
    { label: 'Where the hash came from', value: e.hashSource === 'winget_pkgs' ? 'Read from the winget-pkgs manifest when the entry was added.' : 'Pasted by the person who added the entry. Check it against the publisher.' },
    ...(e.manifestSha256 ? [{ label: 'Manifest SHA-256', value: e.manifestSha256, mono: true }] : []),
    { label: 'Compatibility', value: `Windows only, through winget, installed for the whole machine${e.architecture ? `, ${e.architecture} installer` : ''}.` },
    { label: 'Prerequisites', value: 'The signed agent, App Installer (winget) 1.7 or later for the SYSTEM account, internet access to the installer, and software not managed by Configuration Manager or Intune.' },
    { label: 'Detection rule', value: detectionText },
    { label: 'Approval', value: 'Every deployment is a high-risk plan approved on the approval signer (or signed at once in direct mode). Adding to the catalog approves nothing.' },
    { label: 'State', value: e.archivedAt ? 'Archived: it cannot be deployed. Existing deployments keep their history.' : 'Available to deploy.' },
  ];
}

// ---------------------------------------------------------------------------
// Script library: search, where a script stands, and how it runs
// ---------------------------------------------------------------------------

export interface ScriptRowLike {
  name: string; scope: 'global' | 'business'; businessName: string | null;
  latest: { version: number; status: string; risk: string };
  approved: { version: number } | null; inReview: number;
}

export interface ScriptFilter { q: string; state: '' | 'approved' | 'in_review' | 'not_approved'; risk: '' | 'low' | 'medium' | 'high'; scope: '' | 'global' | 'business' }
export const EMPTY_SCRIPT_FILTER: ScriptFilter = { q: '', state: '', risk: '', scope: '' };

export function filterScripts<T extends ScriptRowLike>(rows: T[], f: ScriptFilter): T[] {
  return rows.filter((s) =>
    matchesWords(f.q, [s.name, s.businessName])
    && (!f.state || (f.state === 'approved' ? !!s.approved : f.state === 'in_review' ? s.inReview > 0 : !s.approved))
    && (!f.risk || s.latest.risk.toLowerCase() === f.risk)
    && (!f.scope || s.scope === f.scope));
}

/** The four steps between writing a script and it running, in order. */
export const SCRIPT_STEPS = [
  { id: 'written', label: 'Written', means: 'A version exists as a draft. Editing it again makes a new version.' },
  { id: 'reviewed', label: 'Reviewed', means: 'Someone other than its author approved that exact content (its SHA-256). Approving runs nothing.' },
  { id: 'allowlisted', label: 'On the signer’s allowlist', means: 'Two approvers made the approved content an ACTIVE entry on the approval signer’s own allowlist (in direct mode, at once). Shown in the Run panel.' },
  { id: 'run', label: 'Run', means: 'Each run is its own signed plan for named devices. The agent checks the signature and the hash before it starts.' },
] as const;

export type ScriptStepId = (typeof SCRIPT_STEPS)[number]['id'];

/** How far a version has got, from the library's own state. The allowlist is the Run panel's to say. */
export function scriptStep(status: string): { reached: ScriptStepId; note: string } {
  switch (status) {
    case 'APPROVED': return { reached: 'reviewed', note: 'Approved. Whether it is on the signer’s allowlist is in the Run panel below.' };
    case 'IN_REVIEW': return { reached: 'written', note: 'Waiting for a reviewer who is not its author.' };
    case 'REJECTED': return { reached: 'written', note: 'Rejected in review. Edit it as a new version to try again.' };
    default: return { reached: 'written', note: 'A draft. Submit it for review when it is ready.' };
  }
}

/**
 * What running a version means on the device, from the version's own fields.
 * Author, hash and parameters are already on the version card, so they are
 * not repeated here.
 */
export function scriptRunFacts(v: { language: string; targetOs: string }): Fact[] {
  // 0.311.5: a Linux script (0.309.1, §313a) runs on the Linux management
  // worker as root, its bytes on `/bin/sh -s`'s standard input, with no
  // parameters; the Windows wording (SYSTEM, PowerShell, typed parameters)
  // would describe a run that does not happen.
  if (v.targetOs === 'linux') {
    return [
      { label: 'Supported platform', value: 'Linux, through the Linux management worker' },
      { label: 'Language', value: v.language === 'sh' ? 'POSIX sh' : v.language },
      { label: 'Runs as', value: 'root, on the device. The approved bytes go to /bin/sh -s on standard input. A plan cannot change the command line.' },
      { label: 'Parameters', value: 'None. A Linux script takes no parameters, so nothing from the portal reaches the shell.' },
      { label: 'Timeout', value: 'Chosen per run from the Run panel’s list. When it passes, everything the script started is stopped.' },
      { label: 'Output', value: 'The first 64 KB, redacted on the device and again by the portal, kept for 90 days.' },
      { label: 'Verification', value: 'The exit code and output are what the device reported. They show the script ran, not that it achieved its purpose.' },
    ];
  }
  return [
    { label: 'Supported platform', value: v.targetOs === 'windows' ? 'Windows' : v.targetOs },
    { label: 'Language', value: v.language === 'powershell' ? 'Windows PowerShell 5.1' : v.language },
    { label: 'Runs as', value: 'SYSTEM, on the device, through one fixed wrapper. A plan cannot change the command line.' },
    { label: 'Parameters', value: 'Typed, and checked by the portal, the approval signer and the agent.' },
    { label: 'Timeout', value: 'Chosen per run from the Run panel’s list. When it passes, the whole process tree is stopped.' },
    { label: 'Output', value: 'The first 64 KB, redacted on the device and again by the portal, kept for 90 days.' },
    { label: 'Verification', value: 'The exit code and output are what the device reported. They show the script ran, not that it achieved its purpose.' },
  ];
}

// ---------------------------------------------------------------------------
// Schedules: search, and the summary read before proposing one
// ---------------------------------------------------------------------------

export interface ScheduleRowLike { name: string; status: string; paused: boolean; taskKind: 'script' | 'software'; task: string; targets: string; businessName: string }
export interface ScheduleFilter { q: string; state: '' | 'active' | 'paused' | 'awaiting' | 'stopped'; kind: '' | 'script' | 'software' }
export const EMPTY_SCHEDULE_FILTER: ScheduleFilter = { q: '', state: '', kind: '' };

export function scheduleState(r: { status: string; paused: boolean }): ScheduleFilter['state'] {
  if (r.status === 'ACTIVE') return r.paused ? 'paused' : 'active';
  if (r.status === 'AWAITING_APPROVAL') return 'awaiting';
  return 'stopped';
}

export function filterSchedules<T extends ScheduleRowLike>(rows: T[], f: ScheduleFilter): T[] {
  return rows.filter((r) =>
    matchesWords(f.q, [r.name, r.task, r.targets, r.businessName])
    && (!f.state || scheduleState(r) === f.state)
    && (!f.kind || r.taskKind === f.kind));
}

export interface ScheduleDraft {
  task: string | null;
  targets: { kind: 'computers'; count: number } | { kind: 'group'; name: string | null; maxTargets: number };
  timezone: string;
  offline: { mode: 'run_when_online' } | { mode: 'skip_if_offline' } | { mode: 'expire_after'; hours: number };
  maxRuns: number;
  direct: boolean;
  isScript: boolean;
}

/** The lines shown above the propose button: what, where, when, offline, approval and how to stop it. */
export function scheduleReview(d: ScheduleDraft): Fact[] {
  const where = d.targets.kind === 'computers'
    ? `${d.targets.count} named device${d.targets.count === 1 ? '' : 's'}`
    : `${d.targets.name ? `The group “${d.targets.name}”` : 'A device group (not chosen yet)'}, its members worked out at every run, at most ${d.targets.maxTargets} a run`;
  const offline = d.offline.mode === 'run_when_online' ? 'Runs when it comes online, while the window is open.'
    : d.offline.mode === 'skip_if_offline' ? 'Skipped: only devices online at the start are named.'
    : `Runs when it comes online, for up to ${d.offline.hours} hour${d.offline.hours === 1 ? '' : 's'} from the start of the window.`;
  return [
    { label: 'What', value: d.task ?? 'Not chosen yet' },
    { label: 'Where', value: where },
    { label: 'When', value: `As previewed above, in ${d.timezone || 'no time zone (choose one)'}. At most ${d.maxRuns} plan${d.maxRuns === 1 ? '' : 's'} a window, never overlapping.` },
    { label: 'Offline devices', value: offline },
    { label: 'Approval', value: d.direct
      ? 'Direct mode: active as soon as you create it. Every run is still signed by the approval signer.'
      : `Nothing runs until two approvers who are not you${d.isScript ? ' and did not write the script' : ''} approve it on the approval signer. Every run is then signed there under it.` },
    { label: 'Stopping it', value: 'Pause stops it at once. Revoke stops it for good. A containment pause on actions stops every run.' },
  ];
}

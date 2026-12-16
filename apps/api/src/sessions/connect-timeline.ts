/**
 * What a Legacy Connect shows, stage by stage (0.171, §161,
 * docs/connecting.md "What a Connect shows"). It mirrors the managed
 * session's timeline (msa/session-timeline.ts) for the Legacy path.
 *
 *   Requested → Authorized → Launcher handed out → Launcher opened →
 *   Client opened → (transport reports) → Connected → Ended / Failed / Unknown
 *
 * Every step is something the portal, the technician's Connect script or
 * launcher, the device's agent or the technician observed, with its time and
 * who said it. A step nobody observed is absent, never assumed. A refused
 * Connect makes no session: it is an attempt (`refusalView`) with the policy's
 * reason, read from the audit row the refusal wrote.
 *
 * Never "Connected" without evidence: Connected is shown only with a
 * confirmation, and says whose (the device's agent saw a RustDesk connection
 * manager, or the technician said so). Client opened is RustDesk starting on
 * the technician's own computer, which is not a connection.
 *
 * **Every timeline says what Rem0te cannot see** (`LEGACY_CANNOT_SEE`), and
 * that Legacy Connect enforces no consent.
 *
 * Failure and transport reasons are closed lists, parsed strictly
 * (`parseReason`: the exact string or nothing). 0152's CHECK holds the same
 * lists. Pure: no imports, no clock.
 */

/** What a Connect script or the launcher (0.200, §195) reports when it cannot start RustDesk. */
export const LAUNCH_FAILURE_REASONS = ['client_download_failed', 'client_start_failed'] as const;
/** What a technician may say went wrong ("It failed"), from what RustDesk showed them. */
export const TECHNICIAN_FAILURE_REASONS = ['peer_offline', 'wrong_password', 'consent_declined', 'key_mismatch', 'relay_failed', 'other'] as const;
/** What a Connect script or the launcher (0.200, §195) reports about reaching this server from the technician's computer. */
export const TRANSPORT_REASONS = ['rendezvous_unreachable', 'relay_unreachable'] as const;
/**
 * 0.200.0 (§195): what the desktop launcher says about `rustdesk --config`
 * before it starts RustDesk, and what it saw of the RustDesk process it
 * started. Closed lists; the launcher sees nothing more of RustDesk.
 */
export const LAUNCHER_CONFIG_STATES = ['applied', 'failed', 'timed_out', 'not_sent'] as const;
export const LAUNCHER_PROCESS_STATES = ['running', 'exited'] as const;
export type LaunchFailureReason = (typeof LAUNCH_FAILURE_REASONS)[number];
export type TechnicianFailureReason = (typeof TECHNICIAN_FAILURE_REASONS)[number];
export type TransportReason = (typeof TRANSPORT_REASONS)[number];

export const REASON_TEXT: Record<LaunchFailureReason | TechnicianFailureReason | TransportReason, string> = {
  client_download_failed: 'The Connect script could not download RustDesk on the technician\'s computer.',
  client_start_failed: 'RustDesk could not be started on the technician\'s computer.',
  peer_offline: 'RustDesk said the device is offline or does not exist (reported by the technician).',
  wrong_password: 'RustDesk refused the password (reported by the technician).',
  consent_declined: 'The person at the device declined or did not answer RustDesk\'s prompt (reported by the technician).',
  key_mismatch: 'RustDesk reported a key mismatch with this server (reported by the technician).',
  relay_failed: 'RustDesk could not set up the connection through the relay, or it timed out (reported by the technician).',
  other: 'Something else went wrong (reported by the technician).',
  rendezvous_unreachable: 'The technician\'s computer could not reach this server\'s rendezvous (hbbs, TCP 21116).',
  relay_unreachable: 'The technician\'s computer could not reach this server\'s relay (hbbr, TCP 21117).',
};

/** The exact listed string, or null. Never trimmed, lower-cased or repaired. */
export function parseReason<T extends string>(list: readonly T[], raw: unknown): T | null {
  return typeof raw === 'string' && (list as readonly string[]).includes(raw) ? (raw as T) : null;
}

/** Said on every Legacy timeline. */
export const LEGACY_CANNOT_SEE = [
  'Whether RustDesk reached the device through this server: hbbs and hbbr record nothing Rem0te can read about one connection. Transport reports come only from the technician\'s Connect script or launcher, and test that hbbs and hbbr answer, not a connection.',
  'Consent: Legacy Connect enforces none, and whether RustDesk showed the person at the device a prompt, or what they answered, is not reported. Only Managed Secure Access enforces consent.',
  'Who is at the other end, and what happened inside the session.',
  'What RustDesk showed the technician, and when it closed: the launcher watches the process it started for a few seconds only, and a client exiting is not the end of a session.',
] as const;

/** Said with every Legacy timeline: consent there is RustDesk's, never Rem0te's. */
export const LEGACY_CONSENT = { enforced: false as const, text: 'Legacy Connect enforces no consent. Whether the person at the device was asked, or answered, is not reported to Rem0te.' };

export const LEGACY_STEPS = ['requested', 'authorized', 'launcher_issued', 'launcher_opened', 'client_opened', 'transport', 'connected', 'ended', 'failed', 'unknown'] as const;
export type LegacyStep = (typeof LEGACY_STEPS)[number];
export const LEGACY_STEP_LABEL: Record<LegacyStep, string> = {
  requested: 'Requested', authorized: 'Authorized', launcher_issued: 'Launcher handed out', launcher_opened: 'Launcher opened',
  client_opened: 'Client opened', transport: 'Transport reported', connected: 'Connected', ended: 'Ended', failed: 'Failed', unknown: 'Status unknown',
};

const SOURCE_WORDS: Record<string, string> = {
  server: 'Rem0te', launcher: 'the launcher', connect_script: 'the Connect script', endpoint_agent: 'the device\'s agent',
  technician: 'the technician', timeout: 'Rem0te (timed out)',
};

export interface LegacyRow {
  status: string;
  statusSource: string | null;
  createdAt: Date;
  launchRequestedAt: Date | null;
  launcherAckAt: Date | null;
  clientOpenedAt: Date | null;
  connectionConfirmedAt: Date | null;
  endedAt: Date | null;
  completedAt: Date | null;
  endReason: string | null;
  endInferred: boolean | null;
  launcherToken?: { createdAt?: Date | null; expiresAt?: Date | null; usedAt: Date | null } | null;
}
export interface LegacyEvent {
  event: string;
  source: string | null;
  occurredAt: Date | null;
  timestamp: Date;
  applied: boolean;
  metadata: unknown;
}
export interface LegacyEntry { step: LegacyStep; label: string; at: string; by: string | null; note?: string; reason?: string }
export interface LegacyTimeline {
  status: string;
  current: LegacyStep;
  steps: LegacyEntry[];
  failure: null | { reason: string | null; text: string; by: string | null };
  transport: { reason: TransportReason; text: string; at: string; by: string | null }[];
  /**
   * 0.200.0 (§195): what the launcher saw of the RustDesk process it started
   * (and of `rustdesk --config` before it). Never a connection.
   */
  client: null | { process: 'running' | 'exited' | null; exitCode: number | null; config: string | null; text: string; by: string };
  /** What hbbs said about the device when the Connect was made, if recorded. */
  atLaunch: null | { state: 'registered' | 'not_registered' | 'unknown'; text: string };
  consent: { enforced: false; text: string };
  cannotSee: readonly string[];
}

const iso = (d: Date) => d.toISOString();
const meta = (m: unknown): Record<string, unknown> => (m && typeof m === 'object' && !Array.isArray(m) ? (m as Record<string, unknown>) : {});
const AT_LAUNCH = ['registered', 'not_registered', 'unknown'] as const;

export function legacyTimeline(r: LegacyRow, events: LegacyEvent[]): LegacyTimeline {
  const steps: LegacyEntry[] = [];
  const push = (step: LegacyStep, at: Date | null | undefined, by: string | null, note?: string, reason?: string) => {
    if (at) steps.push({ step, label: LEGACY_STEP_LABEL[step], at: iso(at), by, ...(note ? { note } : {}), ...(reason ? { reason } : {}) });
  };
  const by = (src: string | null | undefined) => (src ? SOURCE_WORDS[src] ?? null : null);
  const evAt = (e: LegacyEvent) => e.occurredAt ?? e.timestamp;
  const firstEv = (name: string) => events.find((e) => e.event === name);

  push('requested', r.createdAt, 'Rem0te');
  // Never before the request: the two times are written a moment apart, in either order.
  const authorizedAt = r.launchRequestedAt && r.launchRequestedAt > r.createdAt ? r.launchRequestedAt : r.createdAt;
  push('authorized', authorizedAt, 'Rem0te',
    'The launch policy allowed it. A refused Connect makes no session; it is listed as a refused attempt.');
  if (r.launcherToken?.createdAt) push('launcher_issued', r.launcherToken.createdAt, 'Rem0te', 'A single-use launcher link was handed to the browser.');
  const ack = firstEv('launcher_acknowledged');
  push('launcher_opened', r.launcherAckAt, by(ack?.source) ?? 'the launcher',
    ack?.source === 'connect_script' ? 'The Connect script started on the technician\'s computer.' : 'The launcher redeemed its link.');
  push('client_opened', r.clientOpenedAt, by(firstEv('client_opened')?.source) ?? 'the Connect script',
    'RustDesk started on the technician\'s own computer. This is not a connection.');

  const transport: LegacyTimeline['transport'] = [];
  for (const e of events) {
    if (e.event !== 'transport_reported') continue;
    const reason = parseReason(TRANSPORT_REASONS, meta(e.metadata).reason);
    if (!reason) continue;
    transport.push({ reason, text: REASON_TEXT[reason], at: iso(evAt(e)), by: by(e.source) });
    push('transport', evAt(e), by(e.source), REASON_TEXT[reason], reason);
  }

  const client = launcherClient(events);

  let atLaunch: LegacyTimeline['atLaunch'] = null;
  const al = firstEv('transport_at_launch');
  if (al) {
    const s = meta(al.metadata).state;
    const state = (AT_LAUNCH as readonly unknown[]).includes(s) ? (s as (typeof AT_LAUNCH)[number]) : 'unknown';
    atLaunch = {
      state,
      text: state === 'registered' ? 'When this Connect was made, hbbs had the device\'s RustDesk registered.'
        : state === 'not_registered' ? 'When this Connect was made, hbbs did not have the device\'s RustDesk registered: it was probably off or offline.'
          : 'When this Connect was made, Rem0te could not tell whether hbbs had the device registered.',
    };
  }

  if (r.connectionConfirmedAt) {
    const src = r.statusSource === 'technician' || firstEv('connection_confirmed')?.source === 'technician' ? 'technician' : 'endpoint_agent';
    push('connected', r.connectionConfirmedAt, by(src), src === 'technician'
      ? 'The technician said so. The device\'s agent has not seen it.'
      : 'The device\'s agent saw a RustDesk connection while this was the only recent launch for it. It sees that someone connected, not who.');
  }

  let failure: LegacyTimeline['failure'] = null;
  const failEv = [...events].reverse().find((e) => (e.event === 'client_launch_failed' || e.event === 'technician_failed') && e.applied);
  if (failEv) {
    const list = failEv.event === 'client_launch_failed' ? LAUNCH_FAILURE_REASONS : TECHNICIAN_FAILURE_REASONS;
    const reason = parseReason<string>(list as readonly string[], meta(failEv.metadata).reason);
    failure = {
      reason,
      text: reason ? REASON_TEXT[reason as keyof typeof REASON_TEXT] : failEv.event === 'client_launch_failed'
        ? `${failEv.source === 'launcher' ? 'The launcher' : 'The Connect script'} reported a failure without a listed reason.` : 'The technician reported a failure without a reason.',
      by: by(failEv.source),
    };
  }

  let current: LegacyStep = steps.length ? steps[steps.length - 1].step : 'unknown';
  let status: string;
  switch (r.status) {
    case 'PENDING': case 'LAUNCH_REQUESTED': status = 'Authorized: nothing has opened a client yet'; break;
    case 'LAUNCHER_ACKNOWLEDGED': status = 'Launcher opened: RustDesk has not reported starting'; break;
    case 'CLIENT_OPENED': status = 'Client opened: the device has not confirmed a connection'; break;
    case 'SESSION_STARTED':
      status = r.statusSource === 'technician' ? 'Connected (reported by the technician)' : 'Connected (seen by the device\'s agent)';
      break;
    case 'SESSION_COMPLETED':
      push('ended', r.endedAt ?? r.completedAt, by(r.statusSource), r.endInferred ? 'No signal for a long time: the end is inferred, not observed.'
        : r.endReason === 'technician_completed_unconfirmed' ? 'Closed by the technician. Nothing confirmed a connection.' : undefined);
      current = 'ended';
      status = r.endInferred ? 'Ended (inferred)' : r.endReason === 'technician_completed_unconfirmed' ? 'Closed, never confirmed' : 'Ended';
      break;
    case 'CANCELED':
      push('ended', r.endedAt ?? r.completedAt, 'the technician', 'Canceled.');
      current = 'ended'; status = 'Canceled';
      break;
    case 'FAILED':
      push('failed', r.endedAt ?? r.completedAt, failure?.by ?? by(r.statusSource), failure?.text, failure?.reason ?? undefined);
      current = 'failed'; status = failure?.reason ? `Failed: ${failure.text}` : 'Failed';
      break;
    case 'STATUS_UNKNOWN':
      push('unknown', r.completedAt, 'Rem0te (timed out)', 'No confirming or failing signal arrived. It may have connected; nothing says either way.');
      current = 'unknown'; status = 'Unknown: nothing confirmed or failed it';
      break;
    default:
      current = 'unknown'; status = 'Unknown';
  }
  // By time; a tie keeps the order the stages happen in.
  steps.sort((a, b) => a.at.localeCompare(b.at) || LEGACY_STEPS.indexOf(a.step) - LEGACY_STEPS.indexOf(b.step));

  return {
    status, current, steps, failure, transport, client, atLaunch,
    consent: LEGACY_CONSENT,
    cannotSee: LEGACY_CANNOT_SEE,
  };
}

const CONFIG_TEXT: Record<(typeof LAUNCHER_CONFIG_STATES)[number], string> = {
  applied: 'It pointed RustDesk at this server first (rustdesk --config).',
  failed: 'Pointing RustDesk at this server first (rustdesk --config) failed; it started RustDesk anyway.',
  timed_out: 'Pointing RustDesk at this server first (rustdesk --config) did not finish in 10 s; it started RustDesk anyway.',
  not_sent: 'This server has no relay host set, so RustDesk was started with whatever server it already had.',
};

/**
 * 0.200.0 (§195): the launcher's own observations of RustDesk, in words. Only
 * events whose source is the launcher are read, and only listed values: an
 * exit code is a number the operating system gave, never a meaning.
 */
function launcherClient(events: LegacyEvent[]): LegacyTimeline['client'] {
  const opened = events.find((e) => e.event === 'client_opened' && e.source === 'launcher');
  const watched = events.find((e) => e.event === 'client_process_observed' && e.source === 'launcher');
  if (!opened && !watched) return null;
  const cfgRaw = opened ? meta(opened.metadata).config : undefined;
  const config = parseReason(LAUNCHER_CONFIG_STATES, cfgRaw);
  const w = watched ? meta(watched.metadata) : {};
  const process = parseReason(LAUNCHER_PROCESS_STATES, w.process);
  const exitCode = process === 'exited' && Number.isInteger(w.exitCode) ? (w.exitCode as number) : null;
  const secs = Number.isInteger(w.observedMs) ? Math.round((w.observedMs as number) / 1000) : null;
  const within = secs !== null ? ` within ${secs} s` : '';
  const parts: string[] = [];
  if (config) parts.push(CONFIG_TEXT[config]);
  if (process === 'running') {
    parts.push(`RustDesk was still running${secs !== null ? ` ${secs} s` : ''} after the launcher started it. What it showed the technician is not reported.`);
  } else if (process === 'exited') {
    parts.push(exitCode === 0
      ? `RustDesk exited${within} with code 0. That is usual when it hands the connection to a RustDesk that was already running; the launcher cannot see what that one did.`
      : `RustDesk exited${within}${exitCode !== null ? ` with code ${exitCode}` : ' without an exit code'}. The launcher cannot tell why, or whether a connection was tried.`);
  } else if (opened) {
    parts.push('The launcher started RustDesk. It did not report what became of the process.');
  }
  return { process, exitCode, config, text: parts.join(' '), by: 'the launcher' };
}

/** Words for a refused Connect's policy reason (the `reason` an authorizeConnect refusal audited). */
export const REFUSAL_TEXT: Record<string, string> = {
  endpoint_unassigned: 'The device is in the unassigned pool: adopt it first.',
  wrong_business: 'The device is not in the person\'s customer.',
  business_disabled: 'The customer is disabled or archived.',
  endpoint_archived: 'The device is archived.',
  endpoint_not_found: 'The device was not found.',
  msa_managed: 'The device is a verified Managed Secure Access device: Legacy Connect is refused.',
  msa_not_managed: 'The device is not a verified Managed Secure Access device.',
  missing_connect_permission: 'The person\'s role does not include Remote connect.',
  outside_technician_assignment: 'The device is outside the technician\'s assignment.',
  no_access: 'The person has no grant on this device.',
  action_not_granted: 'The person\'s tier does not include this on the device.',
  contained: 'Remote connections are paused (containment).',
  control_not_granted: 'Control is not granted to the person on this device.',
  view_only_not_granted: 'View-only is not granted to the person on this device.',
  elevation_unavailable: 'Elevation is not available on this path.',
  endpoint_cannot_enforce_consent: 'Consent was required, and Legacy Connect cannot enforce it.',
  endpoint_cannot_enforce_view_only: 'View-only was asked for, and Legacy Connect cannot enforce it.',
  identity_paused: 'The person is paused after an activity limit.',
  threshold_tripped: 'An activity limit was reached.',
  protected_device_class: 'The device is a protected class (domain controller, hypervisor, backup server or RMM host).',
  protected_requires_managed_workstation: 'A protected device needs an approved managed admin workstation.',
  temporary_grant_required: 'Control needs an activated temporary grant.',
  trusted_workstation_required: 'A trusted workstation is required.',
  unattended_off: 'Unattended access is off for this device.',
};

export function refusalText(reason: unknown): string {
  return typeof reason === 'string' && Object.prototype.hasOwnProperty.call(REFUSAL_TEXT, reason)
    ? REFUSAL_TEXT[reason] : 'Refused by the launch policy (a reason this console does not word).';
}

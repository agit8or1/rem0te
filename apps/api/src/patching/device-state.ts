/**
 * One computer's patch state in a deployment, in words (0.169,
 * patch.device-states, §159): offline, deferred, failed, reboot pending,
 * verified, and the few states around them.
 *
 * Pure: no import, no clock but the one passed in. It reads only what the
 * portal already holds: the plan's target (status, the agent's result), each
 * named update's state (posture.ts `updateState`, the rule the ring gate and
 * the signer share), the computer's latest scan and its last check-in.
 *
 * **Verified is never claimed from an install answer.** It is given only when
 * every named update is `effective` or did not apply, and at least one is
 * `effective` — and `updateState` gives `effective` only from a scan taken
 * after the result, which no longer offers the update, records the install in
 * Windows Update's own history, and shows no restart pending. An agent saying
 * "installed" is `installed_unverified` until such a scan arrives.
 *
 * Unknown is never verified, and a computer that has not answered is never
 * "done": it is in progress, offline, or deferred.
 */

export const DEVICE_PATCH_STATES = [
  'verified', 'reboot_pending', 'failed', 'deferred', 'offline', 'managed_elsewhere',
  'awaiting_approval', 'in_progress', 'installed_unverified', 'nothing_applied', 'canceled', 'not_planned', 'unknown',
] as const;
export type DevicePatchState = (typeof DEVICE_PATCH_STATES)[number];

/** posture.ts UpdateState, written out so this file stays import-free. */
type UpdateState =
  | 'not_planned' | 'awaiting_approval' | 'scheduled' | 'delivered' | 'installed' | 'restart_required' | 'effective'
  | 'superseded' | 'not_applicable' | 'excluded' | 'failed' | 'refused' | 'not_executed' | 'unknown' | 'canceled';

/** NOT_EXECUTED and closed-window reasons that mean "not now", not "broken": the plan waits or is asked again. */
export const DEFERRED_REASONS = ['window_closed', 'expired', 'remote_session_open', 'session_state_unknown', 'blackout', 'kb_held'] as const;

export interface DeviceStateInput {
  /** The plan's target for this computer, or null when the ring's plan does not name it. */
  target: { status: string; statusReason: string | null; result: { outcome?: string; reason?: string; restart?: { state: string; reason?: string } } | null; resultAt: Date | null } | null;
  jobStatus: string | null;
  updates: readonly { state: UpdateState | string; detail?: string | null }[];
  scan: { scannedAt: string; rebootPending: boolean; managers: readonly string[] } | null;
  lastSeenAt: Date | null;
  /** HEARTBEAT_STALE_MS: a computer silent longer is offline for patching. */
  staleMs: number;
  /** The plan was held by a blackout or a KB hold before it was handed over (the portal's own hold). */
  heldBy?: string | null;
}

const OK_STATES = new Set(['effective', 'superseded', 'not_applicable', 'excluded']);

/** One computer's state, and a sentence for it. */
export function devicePatchState(i: DeviceStateInput, now: Date): { state: DevicePatchState; words: string } {
  const t = i.target;
  const silent = !i.lastSeenAt || now.getTime() - i.lastSeenAt.getTime() > i.staleMs;
  const seen = i.lastSeenAt ? `last checked in ${i.lastSeenAt.toISOString()}` : 'has never checked in';
  const managed = i.scan?.managers.length ? i.scan.managers.join(', ') : null;
  if ((t?.result?.outcome === 'refused' && t.result.reason === 'managed_elsewhere') || (!t && managed)) {
    return { state: 'managed_elsewhere', words: `Excluded: its updates are managed by ${managed ?? 'another tool'}, so Rem0te makes no plan for it and its agent would refuse one.` };
  }
  if (!t) return { state: 'not_planned', words: 'Not in this ring\'s plan (left out when the ring was requested, or the ring has not been requested).' };
  if (t.status === 'CANCELED') {
    if (t.statusReason === 'window_closed') {
      return silent
        ? { state: 'offline', words: `Offline: it ${seen}, and the plan's window closed before it picked the plan up.` }
        : { state: 'deferred', words: 'Deferred: the plan\'s window closed before the device picked it up. Ask for the ring again.' };
    }
    return { state: 'canceled', words: `Canceled before it ran${t.statusReason ? ` (${t.statusReason.replace(/_/g, ' ')})` : ''}.` };
  }
  if (i.jobStatus === 'AWAITING_APPROVAL') return { state: 'awaiting_approval', words: 'Awaiting approval on the approval signer.' };
  if (t.status === 'PENDING' || t.status === 'DISPATCHED') {
    if (i.heldBy && t.status === 'PENDING') return { state: 'deferred', words: `Deferred: ${i.heldBy}` };
    if (silent) return { state: 'offline', words: `Offline: it ${seen}. The plan is handed over at its next check-in, while the window is open.` };
    return { state: 'in_progress', words: t.status === 'PENDING' ? 'Waiting for the device to pick the plan up.' : 'Handed to the device; waiting for its answer.' };
  }
  if (t.status === 'NOT_EXECUTED') {
    const why = t.statusReason ?? t.result?.reason ?? '';
    if ((DEFERRED_REASONS as readonly string[]).includes(why)) return { state: 'deferred', words: `Deferred: the device did not run it (${why.replace(/_/g, ' ')}). Nothing was installed.` };
    return { state: 'failed', words: `Failed: the device did not run it${why ? ` (${why.replace(/_/g, ' ')})` : ''}.` };
  }
  if (t.status === 'UNKNOWN') return { state: 'unknown', words: 'Unknown: the outcome is uncertain. Check the device and reconcile it on the plan.' };
  if (t.status === 'REFUSED_BY_ENDPOINT' || t.result?.outcome === 'refused') return { state: 'failed', words: `Failed: the device refused the plan${t.result?.reason ? ` (${t.result.reason.replace(/_/g, ' ')})` : ''}.` };

  const states = i.updates.map((u) => u.state);
  if (states.some((s) => s === 'failed' || s === 'refused' || s === 'not_executed')) {
    const f = i.updates.find((u) => u.state === 'failed' || u.state === 'refused' || u.state === 'not_executed');
    return { state: 'failed', words: `Failed: ${states.filter((s) => s === 'failed' || s === 'refused' || s === 'not_executed').length} update(s) did not install${f?.detail ? ` (${f.detail})` : ''}.` };
  }
  if (states.some((s) => s === 'unknown')) return { state: 'unknown', words: 'Unknown: the device did not say what happened to every update.' };
  if (t.result?.restart?.state === 'restart_deferred' && (i.scan?.rebootPending ?? true) && !states.every((s) => OK_STATES.has(s))) {
    return { state: 'deferred', words: `Installed; the restart was deferred${t.result.restart.reason ? ` (${t.result.restart.reason.replace(/_/g, ' ')})` : ''}. A restart is still pending, so nothing is verified yet.` };
  }
  if (states.some((s) => s === 'restart_required') || (states.some((s) => s === 'installed') && i.scan?.rebootPending)) {
    return { state: 'reboot_pending', words: 'Reboot pending: installed, and takes effect after a restart. Verified only by a scan after the restart.' };
  }
  if (states.length && states.every((s) => OK_STATES.has(s))) {
    if (states.some((s) => s === 'effective')) return { state: 'verified', words: `Verified: a scan after the install (${i.scan?.scannedAt ?? 'on record'}) no longer offers the updates, and no restart is pending.` };
    return { state: 'nothing_applied', words: 'Nothing applied: none of these updates was offered to this device.' };
  }
  if (states.some((s) => s === 'installed')) return { state: 'installed_unverified', words: 'Installed, not verified: the device said it installed them; a later scan that no longer offers them will verify it.' };
  return { state: 'unknown', words: 'Unknown: no result the portal can read.' };
}

/** Counts per state, in the list's order, for a summary line. Only states that occur. */
export function tallyDeviceStates(states: readonly DevicePatchState[]): { state: DevicePatchState; count: number }[] {
  return DEVICE_PATCH_STATES.map((s) => ({ state: s, count: states.filter((x) => x === s).length })).filter((x) => x.count > 0);
}

/**
 * A device's KEV exposure history, in words (0.137,
 * sec.kev-exposure-history-view, §129). Pure: no import, no fetch, no clock.
 * The causes, holds and states are the server's
 * (apps/api/src/security-center/kev-exposure.ts KEV_CAUSES and KEV_HOLDS,
 * security-kev-history.service.ts); this file only names them.
 *
 * Absence is never "not exposed": with nothing recorded, the card says what
 * the history is and, when recording is held, why, and that the device may
 * still be exposed.
 */

export type KevCause = 'offered' | 'not_offered' | 'kev_removed';
export type KevRecording = 'feed_off' | 'feed_not_fresh' | 'not_assessed' | 'unknown' | 'unassigned' | null;
export type KevUnknownReason = 'agent_version_unknown' | 'agent_too_old' | 'no_scan' | 'stale_scan';
export interface KevChangeRow { cveId: string; exposed: boolean; cause: KevCause; scannedAt: string; kevDateAdded: string | null; kevDueDate: string | null; ransomware: boolean | null; at: string }
export interface KevHistoryView {
  days: number; max: number; from: string; more: boolean;
  recording: KevRecording; feed: 'off' | 'empty' | 'fresh' | 'stale';
  exposureState: 'exposed' | 'none_reported' | 'unknown' | 'not_applicable'; exposureReason: KevUnknownReason | null;
  open: { count: number; more: boolean; cves: { cveId: string; since: string }[] };
  changes: KevChangeRow[];
}

export const CAUSE_WORD: Readonly<Record<KevCause, string>> = {
  offered: 'Exposed: a pending update names it',
  not_offered: 'Ended: no pending update names it any more',
  kev_removed: 'Ended: removed from the KEV catalogue',
};

/** Why nothing is being recorded right now, said in full. */
export const RECORDING_WORD: Readonly<Record<Exclude<KevRecording, null>, string>> = {
  feed_off: 'The CISA KEV feed is off, so known-exploited exposure is not being recorded.',
  feed_not_fresh: 'The CISA KEV feed has not been fetched in the last three days, so known-exploited exposure is not being recorded.',
  not_assessed: 'Exposure is read from Windows Update, so only Windows devices are assessed.',
  unknown: 'This device\'s exposure is unknown right now, so nothing is being recorded.',
  unassigned: 'This device is not assigned to a customer, so nothing is recorded for it.',
};

export const UNKNOWN_REASON_WORD: Readonly<Record<KevUnknownReason, string>> = {
  agent_version_unknown: 'The agent has not reported its version.',
  agent_too_old: 'The agent is older than 0.118, which reports no CVE ids.',
  no_scan: 'Windows Update has never been scanned on this device.',
  stale_scan: 'The last Windows Update scan is more than 36 hours old.',
};

/** The one line above the list: what is recorded, and what an empty list does not mean. */
export function recordingLine(v: Pick<KevHistoryView, 'recording' | 'exposureReason'>): string {
  if (v.recording === null) return 'Recorded when a Windows Update scan arrives, when the KEV catalogue changes, and at least every six hours.';
  const why = v.recording === 'unknown' && v.exposureReason ? ` ${UNKNOWN_REASON_WORD[v.exposureReason]}` : '';
  return `Held: ${RECORDING_WORD[v.recording]}${why} What is shown is as last recorded, and the device may be exposed now.`;
}

/** The line when the window has no change. Never "not exposed". */
export function emptyLine(v: Pick<KevHistoryView, 'days' | 'recording'>): string {
  return v.recording === null
    ? `No change recorded in the last ${v.days} days. This lists only CVEs on the KEV catalogue that a pending Windows update names; it is not a statement that the device is not exposed.`
    : `No change recorded in the last ${v.days} days. Recording is held, so this does not mean the device is not exposed.`;
}

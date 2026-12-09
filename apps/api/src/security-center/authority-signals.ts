/**
 * Device management signals for security authority (0.142,
 * sec.policy-authority, §134; docs/security-findings.md,
 * docs/security-policies.md).
 *
 * Pure: one type-only import of ./controls; it reads no clock (`now` is
 * passed in) and touches no database. The unit test
 * (scripts/unit-security-policy-lifecycle.mjs) runs exactly what the API
 * runs.
 *
 * 0.128 reads who manages each setting from a closed list of Group Policy and
 * MDM locations (controls.ts detectAuthority). A setting none of those
 * locations holds reads `none`. But an MDM can manage a setting through a
 * configuration service provider whose location is not on the list, and
 * Configuration Manager can manage one through its own client; on such a
 * device `none` claims more than is known.
 *
 * The signals come from what the device already reports, nothing new is
 * read on it: the signed agent's Windows Update scan (the patch posture,
 * patching/posture.ts MANAGERS) names an MDM update policy (`mdm_policy`,
 * values under PolicyManager\current\device\Update: the device is enrolled
 * in an MDM) and the Configuration Manager client (`configmgr`, the CcmExec
 * service). The design names both (docs/security-center-design.md §3.6:
 * "WSUS, ConfigMgr and update policy: already detected (patch.Managers)").
 *
 * The rule, `withSignals`: on a device with a fresh signal, a setting read as
 * `none` reads as `unknown` ("not known"), never as managed by that
 * authority (the signal says the device is managed, not that this setting
 * is). Every other reading is kept: a named authority stays named, unknown
 * stays unknown. No signal, or a scan too old to say (SIGNAL_FRESH_MS), keeps
 * 0.128's reading. Unknown is never none, and a signal never invents an
 * authority.
 *
 * Under a policy's default (audit) and `rem0te` settings an unknown authority
 * changes nothing about compliance; under `external_ignore` a pass or a
 * failure with authority unknown reads as unknown (policies.ts
 * authorityCompliance), because the setting might have been left out.
 */
import type { Authority } from './controls';

/** The signals, in order. */
export const MANAGEMENT_SIGNALS = ['mdm_enrolled', 'configmgr_client'] as const;
export type ManagementSignal = (typeof MANAGEMENT_SIGNALS)[number];

/** Which patch posture manager names which signal (patching/posture.ts MANAGERS; wsus and wufb_policy manage updates only and are not signals). */
export const SIGNAL_OF_MANAGER: Readonly<Record<string, ManagementSignal>> = { mdm_policy: 'mdm_enrolled', configmgr: 'configmgr_client' };

/** A scan older than this says nothing about management: the findings' own freshness (controls.ts DEFAULT_FRESHNESS_MS, four days). */
export const SIGNAL_FRESH_MS = 4 * 86_400_000;

export interface Signals {
  /** Whether a fresh scan was there to read. False: no scan, an unreadable one or a stale one. */
  known: boolean;
  signals: ManagementSignal[];
  /** The scan's time, epoch milliseconds, or null. */
  scannedAt: number | null;
}

/** No scan to read. */
export const NO_SIGNALS: Signals = Object.freeze({ known: false, signals: [], scannedAt: null }) as Signals;

/**
 * The signals in one device's stored scan: its `managers` list and its
 * `scannedAt`, as stored (the posture's JSON). Anything not a list of strings
 * or not a date, a scan in the future (beyond a minute) or older than
 * SIGNAL_FRESH_MS is not known. Unlisted managers are ignored.
 */
export function signalsOf(managers: unknown, scannedAt: unknown, now: number): Signals {
  const at = typeof scannedAt === 'string' ? Date.parse(scannedAt) : NaN;
  if (!Array.isArray(managers) || !managers.every((m) => typeof m === 'string') || !Number.isFinite(at)) return NO_SIGNALS;
  if (at > now + 60_000 || now - at > SIGNAL_FRESH_MS) return { known: false, signals: [], scannedAt: at };
  const got = new Set<ManagementSignal>();
  for (const m of managers as string[]) { const s = SIGNAL_OF_MANAGER[m]; if (s) got.add(s); }
  return { known: true, signals: MANAGEMENT_SIGNALS.filter((s) => got.has(s)), scannedAt: at };
}

/** A setting's authority with the device's signals applied: `none` on a signalled device is `unknown`; everything else unchanged. */
export function withSignals(authority: Authority, s: Signals): Authority {
  return authority === 'none' && s.known && s.signals.length > 0 ? 'unknown' : authority;
}

/** Words for a signal. */
export const SIGNAL_WORDS: Readonly<Record<ManagementSignal, string>> = {
  mdm_enrolled: 'enrolled in an MDM (it has an MDM update policy)',
  configmgr_client: 'running the Configuration Manager client',
};

/** Why a setting with no listed location reads as not known on this device, or null when the signals changed nothing. */
export function signalNote(s: Signals): string | null {
  if (!s.known || !s.signals.length) return null;
  return `This device is ${s.signals.map((x) => SIGNAL_WORDS[x]).join(' and ')}, which can manage a setting through locations Rem0te does not read, so a setting none of the listed locations holds reads as not known rather than unmanaged.`;
}

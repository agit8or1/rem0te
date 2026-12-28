/**
 * Scheduled security checks (0.120, sec.assessment-windows): when the server
 * asks a checking-in Windows computer for its security checks without anyone
 * pressing Run.
 *
 * **This widens §50 at the owner's request** (decision D1 of 2026-12-03,
 * docs/security-center-design.md §5: "the read-only security checks run once
 * a day per device, randomised"). Before 0.120 only the three snapshot keys
 * could run with no requester. Now exactly these six can too —
 * SECURITY_SCAN_KEYS — and nothing else: migration 0113's CHECK, the
 * scheduler walking this list, and §50 / §114 in check-security-invariants
 * all name the same nine keys (AUTOMATIC_KEYS). Every one of them is a
 * read-only palette key under §86's guard.
 *
 * Pure: no Nest, no Prisma, no clock of its own (`now` is passed in). The
 * heartbeat (DiagnosticsCatalogService.scheduleSecurity) calls it; the unit
 * test (scripts/unit-security-findings.mjs) runs it.
 *
 * **Daily, at a time of day that belongs to the computer.** Each computer
 * has a slot — a minute of the day derived from its id (FNV-1a), so the
 * fleet's reads are spread over the day instead of all landing on the first
 * heartbeat after midnight. A key is due once the computer's most recent slot
 * has passed and nothing — automatic or a person's run — completed it since.
 * A computer that has never been checked is due at once; a fleet-wide pacer
 * (SECURITY_PER_MINUTE) spreads that first round after an upgrade.
 *
 * **A failure waits** SECURITY_RETRY_MINUTES before the next attempt, so a
 * computer that cannot answer is asked at most four times a day per key.
 *
 * **Who is asked.** The same computers as for snapshots (snapshot-schedule.ts
 * `ineligible`: ACTIVE, Windows, bound to a device secret, a known agent,
 * checking in), and per key only an agent new enough to have it (catalog.ts
 * `agentTooOld`). The heartbeat only reaches here for an authenticated agent
 * that may act and is not in the unassigned pool (enrollment.service.ts).
 * Containment does not apply: reading is viewing (docs/containment.md), as
 * for snapshots.
 */
import { SNAPSHOT_KEYS, type DiagnosticKey } from './catalog';

/** The security keys asked for on the daily schedule, in order. */
export const SECURITY_SCAN_KEYS = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'] as const;
export type SecurityScanKey = (typeof SECURITY_SCAN_KEYS)[number];
export function isSecurityScanKey(k: unknown): k is SecurityScanKey {
  return typeof k === 'string' && (SECURITY_SCAN_KEYS as readonly string[]).includes(k);
}

/**
 * 0.303 (sec.application-control-scheduled-audit): **this widens §50 again, at
 * the owner's request** (decision of 2026-12-27). app_control_audit is asked
 * for daily with no requester, on the same slot, but only on a computer under
 * an application-control policy (one a windows.applocker.apply or .enforce
 * plan succeeded on). Its result is event-log content and is still shown only
 * under computers:event_logs. Migration 0244's CHECK names these ten keys.
 */
export const APP_CONTROL_SCHEDULED_KEYS = ['app_control_audit'] as const;
export type ScheduledKey = SecurityScanKey | (typeof APP_CONTROL_SCHEDULED_KEYS)[number];
export const SCHEDULED_KEYS: readonly ScheduledKey[] = [...SECURITY_SCAN_KEYS, ...APP_CONTROL_SCHEDULED_KEYS];
export function isScheduledKey(k: unknown): k is ScheduledKey {
  return typeof k === 'string' && (SCHEDULED_KEYS as readonly string[]).includes(k);
}

/** Every key that may run with no requester: §50's snapshots, these and (0.303) app_control_audit. Migration 0244's CHECK names exactly these. */
export const AUTOMATIC_KEYS: readonly DiagnosticKey[] = [...SNAPSHOT_KEYS, ...SECURITY_SCAN_KEYS, ...APP_CONTROL_SCHEDULED_KEYS];
export function isAutomaticKey(k: unknown): k is DiagnosticKey {
  return typeof k === 'string' && (AUTOMATIC_KEYS as readonly string[]).includes(k);
}

export const DAY_MS = 86_400_000;
/** After a failed or expired automatic run, wait this long before asking again. */
export const SECURITY_RETRY_MINUTES = 360;
/** Scheduled security runs this API process starts per minute, at most (5,000 computers × 6 keys a day ≈ 21 a minute). */
export const SECURITY_PER_MINUTE = 60;
/** A computer that had nothing due is not re-checked for this long, at most. */
export const SECURITY_QUIET_CAP_MS = 60 * 60_000;

/** Whether this process schedules security checks. Anything but the exact word "off" leaves it on. */
export const securitySweepEnabled = (env: Record<string, string | undefined>) => env.SECURITY_SWEEP !== 'off';

/** The computer's minute of the day, 0–1439, from its id (FNV-1a 32-bit). Stable across restarts and processes. */
export function slotMinute(endpointId: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < endpointId.length; i++) {
    h ^= endpointId.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h % 1440;
}

/** The most recent slot time at or before `now` (epoch ms, UTC). */
export function lastSlotAt(endpointId: string, now: number): number {
  const off = slotMinute(endpointId) * 60_000;
  return Math.floor((now - off) / DAY_MS) * DAY_MS + off;
}

export interface SecurityKeyHistory {
  /** The newest COMPLETED run of this key, by anyone. */
  lastCompletedAt: Date | null;
  /** The newest automatic run of this key, whatever became of it. */
  lastAutoRequestedAt: Date | null;
  /** Whether that automatic run failed or expired. */
  lastAutoFailed: boolean;
  /** A run of this key (by anyone) is still open. */
  open: boolean;
}

/** Whether one key is due now. */
export function securityKeyDue(endpointId: string, h: SecurityKeyHistory, now: number): boolean {
  if (h.open) return false;
  const slot = lastSlotAt(endpointId, now);
  if (h.lastCompletedAt && h.lastCompletedAt.getTime() >= slot) return false;
  if (h.lastAutoRequestedAt && h.lastAutoRequestedAt.getTime() >= slot) {
    if (!h.lastAutoFailed) return false;
    return now - h.lastAutoRequestedAt.getTime() >= SECURITY_RETRY_MINUTES * 60_000;
  }
  return true;
}

/**
 * The keys to ask this computer for on this heartbeat, in order. `tooOld(k)`
 * says the computer's agent predates key k (catalog.ts agentTooOld). The
 * caller has checked `ineligible` and the off switch. app_control_audit only
 * when `underAppControl` (0.303).
 */
export function dueSecurityKeys(endpointId: string, now: number, history: Partial<Record<ScheduledKey, SecurityKeyHistory>>, tooOld: (k: ScheduledKey) => boolean, underAppControl = false): ScheduledKey[] {
  const keys: readonly ScheduledKey[] = underAppControl ? SCHEDULED_KEYS : SECURITY_SCAN_KEYS;
  return keys.filter((k) => !tooOld(k) && !!history[k] && securityKeyDue(endpointId, history[k]!, now));
}

/**
 * Until when this computer need not be looked at again, or null: the next
 * slot (or a failure's retry), capped at `capMs`; null while a run is open.
 */
export function securityQuietUntil(endpointId: string, history: Partial<Record<ScheduledKey, SecurityKeyHistory>>, now: number, capMs: number): number | null {
  let at = Math.min(lastSlotAt(endpointId, now) + DAY_MS, now + capMs);
  for (const k of SCHEDULED_KEYS) {
    const h = history[k];
    if (!h && !isSecurityScanKey(k)) continue;
    if (!h || h.open) return null;
    if (h.lastAutoFailed && h.lastAutoRequestedAt) at = Math.min(at, h.lastAutoRequestedAt.getTime() + SECURITY_RETRY_MINUTES * 60_000);
  }
  return at > now ? at : null;
}

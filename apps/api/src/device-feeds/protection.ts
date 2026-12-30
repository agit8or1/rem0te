/**
 * 0.286 (§293, dm.device-protection-summary): one device's backup verdict and
 * protection summary as one readable object — the read model proposal P33
 * (INTEGRATION_COORDINATION.md §12O, feature `summary_assets_v1`) names for
 * ClientSt0r. Built and shown locally only: nothing here is sent to a peer
 * until P33 is agreed and both switches name it (R15b).
 *
 * The P33 groups keep P33's field names (`backup {verdict, last_success_at,
 * provider_kind, observed_at}`, `protection {av, encryption, firewall,
 * observed_at}`) and P17's closed values (pass | fail | unknown |
 * not_applicable). What rem0te adds for its own device page sits beside them
 * in the same object and is named as such.
 *
 * The rules:
 *   - **Unknown is never pass.** A group with no finding, a stale finding
 *     (the Center's effectiveStatus already makes it unknown) or a mix of
 *     pass and unknown is unknown. Any failing control makes its group fail.
 *   - **A backup success is never a restore.** `restore` is read only from
 *     the asset state's drill result (backups/state.ts: a passed, real,
 *     validating drill), never from a job. No linked asset is `unknown`, not
 *     "not backed up": another product may back it up.
 *   - **Freshness is stated.** `observed_at` is the oldest evidence a group
 *     decided on, so a consumer can treat an old reading as unknown.
 *
 * Pure: no database, no clock (now is passed in). Unit-tested by
 * scripts/unit-local-feeds.mjs.
 */
import type { AssetState, BackupHealth, DrillHealth } from '../backups/state';

export const P17_STATUSES = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
export type P17Status = (typeof P17_STATUSES)[number];
export const BACKUP_VERDICTS = ['never', 'ok', 'stale', 'failing', 'running', 'unknown'] as const;
export type BackupVerdict = (typeof BACKUP_VERDICTS)[number];

/** Which catalog controls decide each group, on every platform the catalog assesses (security-center/controls.ts). */
export const PROTECTION_GROUPS = {
  av: ['win.defender.realtime', 'mac.xprotect.current', 'linux.antivirus.clamav'],
  signatures: ['win.defender.signatures', 'mac.xprotect.current', 'linux.antivirus.clamav'],
  firewall: ['win.firewall.profile.domain', 'win.firewall.profile.private', 'win.firewall.profile.public', 'mac.firewall.enabled', 'linux.firewall.active'],
  encryption: ['win.bitlocker.os_volume', 'mac.filevault.enabled', 'linux.disk.root_encrypted'],
  secure_boot: ['win.secureboot.enabled'],
  tpm: ['win.tpm.ready'],
} as const;
export type ProtectionGroup = keyof typeof PROTECTION_GROUPS;

export interface FindingInput { controlId: string; status: string; checkedAt: Date | string | null; provider?: string | null }

/** Several controls' current statuses as one: any fail is fail; all decided passes are pass; all not applicable is not applicable; anything else is unknown. */
export function rollupStatus(statuses: readonly string[]): P17Status {
  if (!statuses.length) return 'unknown';
  if (statuses.includes('fail')) return 'fail';
  if (statuses.every((s) => s === 'not_applicable')) return 'not_applicable';
  const decided = statuses.filter((s) => s !== 'not_applicable');
  return decided.length && decided.every((s) => s === 'pass') ? 'pass' : 'unknown';
}

const ms = (d: Date | string | null | undefined) => (d ? new Date(d).getTime() : NaN);

export interface ProtectionInput {
  /** The device's findings as the Center reads them now (effective status: stale is unknown). */
  findings: readonly FindingInput[];
  /** Products Windows Security Center names as protecting in Defender's place. */
  thirdPartyAv: readonly string[];
  /** Security or critical updates a fresh signed scan offers; null when there is no fresh scan (unknown). */
  missingSecurityUpdates: number | null;
  patchScanAt: Date | null;
  /** Containment pauses in force for the device's business (kinds), from containment/pause.ts. */
  containment: { kinds: string[]; scope: string | null } | null;
}

export function protectionSummary(i: ProtectionInput) {
  const byId = new Map(i.findings.map((f) => [f.controlId, f]));
  const group = (g: ProtectionGroup) => {
    const rows = PROTECTION_GROUPS[g].map((id) => byId.get(id)).filter((f): f is FindingInput => !!f);
    const decided = rows.filter((r) => r.status === 'pass' || r.status === 'fail').map((r) => ms(r.checkedAt)).filter(Number.isFinite);
    return { status: rollupStatus(rows.map((r) => r.status)), oldest: decided.length ? Math.min(...decided) : null };
  };
  const g = Object.fromEntries((Object.keys(PROTECTION_GROUPS) as ProtectionGroup[]).map((k) => [k, group(k)])) as Record<ProtectionGroup, { status: P17Status; oldest: number | null }>;
  const p33 = [g.av, g.encryption, g.firewall].map((x) => x.oldest).filter((x): x is number => x !== null);
  const avRow = PROTECTION_GROUPS.av.map((id) => byId.get(id)).find((f) => !!f);
  return {
    // P33's group, P17's closed values.
    av: g.av.status, encryption: g.encryption.status, firewall: g.firewall.status,
    observed_at: p33.length ? new Date(Math.min(...p33)).toISOString() : null,
    // rem0te's own additions, shown on the device page.
    av_product: i.thirdPartyAv[0] ?? avRow?.provider ?? null,
    signatures: g.signatures.status,
    secure_boot: g.secure_boot.status,
    tpm: g.tpm.status,
    missing_security_updates: i.missingSecurityUpdates,
    patch_scan_at: i.patchScanAt ? i.patchScanAt.toISOString() : null,
    containment: i.containment ? { paused: i.containment.kinds.length > 0, kinds: [...i.containment.kinds].sort(), scope: i.containment.scope } : { paused: false, kinds: [], scope: null },
  };
}

const VERDICT_RANK: Record<BackupHealth, number> = { failing: 0, stale: 1, never: 2, running: 3, ok: 4 };
const DRILL_RANK: Record<DrillHealth, number> = { failed: 0, never_tested: 1, simulated_only: 2, verified: 3 };

export interface BackupAssetInput { state: AssetState; providerKind: string; providerLastSyncAt: Date | null }

/**
 * Every backup asset linked to the device, as one verdict: the worst of them
 * (a device is as protected as its worst-protected copy). No asset: unknown,
 * with `linked` 0, never "not backed up".
 */
export function backupSummary(assets: readonly BackupAssetInput[]) {
  if (!assets.length) {
    return { verdict: 'unknown' as BackupVerdict, last_success_at: null, provider_kind: null, observed_at: null, linked: 0, restore: 'unknown' as const, restore_verified_at: null };
  }
  const worst = [...assets].sort((a, b) => VERDICT_RANK[a.state.backup] - VERDICT_RANK[b.state.backup])[0];
  const successes = assets.map((a) => a.state.lastSuccessAt?.getTime()).filter((x): x is number => typeof x === 'number');
  const syncs = assets.map((a) => a.providerLastSyncAt?.getTime() ?? null);
  const kinds = [...new Set(assets.map((a) => a.providerKind))].sort();
  const restore = [...assets].sort((a, b) => DRILL_RANK[a.state.drill] - DRILL_RANK[b.state.drill])[0].state;
  return {
    verdict: worst.state.backup as BackupVerdict,
    // The newest success across the device's assets; never a restore.
    last_success_at: successes.length ? new Date(Math.max(...successes)).toISOString() : null,
    provider_kind: kinds.length === 1 ? kinds[0] : kinds.join(','),
    // The oldest provider report: a provider that has not reported makes the whole reading unknown in age.
    observed_at: syncs.some((s) => s === null) ? null : new Date(Math.min(...(syncs as number[]))).toISOString(),
    linked: assets.length,
    // Restore verification is only ever a verified drill (backups/state.ts lastVerifiedRestore), and the weakest asset decides.
    restore: restore.drill === 'verified' ? (restore.verified ? 'verified' as const : 'never_tested' as const) : restore.drill,
    restore_verified_at: restore.drill === 'verified' && restore.verified ? restore.verified.at.toISOString() : null,
  };
}

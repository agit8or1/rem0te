// 0.245 (§242, pm.feature-upgrade-policy): whether a computer may be named by a
// feature upgrade policy, judged only from facts it has already reported.
//
// Pure: no clock but the one passed in, no I/O. Every check is "pass", "fail"
// or "unknown", and a computer is eligible only when every check passes:
// unknown never counts as eligible. A fact nobody collected, a fact too old to
// trust, or a requirement this release cannot judge from what Windows reports
// is unknown, and the computer is refused with that reason.
//
// Microsoft's Windows 11 requirements are TPM 2.0, UEFI with Secure Boot
// capability, a 64-bit processor of at least two cores and 1 GHz on its
// supported-processor list, 4 GB of memory and 64 GB of storage. The
// supported-processor list is not something the inventory can judge from a
// model string, so that check passes only on Windows Update's own word: its
// compatibility appraisal offers the feature update only to a computer it
// judges able to run it, and the agent's signed scan reports what is offered.
import { CLASS_UPGRADES, FEATURE_RELEASES, type FeatureRelease } from '../actions/patch-policy';
import { osChannel, osSupport } from '../diagnostics-catalog/interpret';

export type CheckState = 'pass' | 'fail' | 'unknown';
export interface UpgradeCheck { id: string; label: string; state: CheckState; detail: string }

/** A fact older than this is not trusted to say how the computer is now. */
export const FACT_MAX_AGE_DAYS = 30;
/** Windows 11's 4 GB, as Windows reports it: firmware and integrated graphics reserve some, so a 4 GB computer reports a little under 4096 MB. */
export const MIN_MEMORY_MB = 3_800;
/** Windows 11's 64 GB of storage, in the MB the agent reports (64 × 10⁹ bytes). */
export const MIN_SYSTEM_DISK_TOTAL_MB = 61_035;
/** Free space on the Windows drive the upgrade needs to download and stage (Setup asks for about 20 GB on 64-bit Windows). */
export const MIN_SYSTEM_DISK_FREE_MB = 20_480;
/** The oldest Windows 10 Windows Update moves to Windows 11 (version 2004, build 19041). */
export const MIN_WINDOWS10_BUILD = 19_041;

export interface UpgradeFacts {
  /** From the inventory pass. */
  osCaption: string | null;
  osBuild: string | null;
  osArch: string | null;
  cpuCores: number | null;
  cpuMhz: number | null;
  inventoryAt: Date | null;
  /** From the heartbeat's live sample. */
  memoryTotalMb: number | null;
  systemDiskTotalMb: number | null;
  systemDiskFreeMb: number | null;
  liveSampledAt: Date | null;
  /** The latest completed secure_boot_tpm check (its sanitised result), and when it completed. */
  bootTpm: { secureBoot?: unknown; tpm?: { read?: unknown; present?: unknown; ready?: unknown; specVersion?: unknown } | null } | null;
  bootTpmAt: Date | null;
  /** The agent's latest Windows Update scan: what it offers, and who else manages updates. Null when there is none. */
  posture: { scannedAt: string; updates: { classification: string; title: string }[]; managers: string[] } | null;
}

export interface UpgradeEligibility {
  eligible: boolean;
  /** The release it would upgrade to. */
  target: { release: FeatureRelease; name: string; build: number };
  checks: UpgradeCheck[];
  /** Every check that did not pass, in words: why it is refused. Empty exactly when eligible. */
  reasons: string[];
  /** Its Windows no longer receives security updates (os-servicing.ts, §233): the computers a feature upgrade is for. */
  outOfServicing: { endsOn: string; detail: string } | null;
}

const DAY = 86_400_000;
const stale = (at: Date | null, now: number) => !at || now - at.getTime() > FACT_MAX_AGE_DAYS * DAY;
const age = (at: Date | null) => (at ? `reported ${at.toISOString().slice(0, 10)}` : 'never reported');
const intOrNull = (v: number | null) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

/** The Windows 11 release a Windows Update "Feature update" title names, e.g. "Feature update to Windows 11, version 24H2". */
export function offeredRelease(title: string): string | null {
  // Anchored: a cumulative update "for Windows 11 Version 24H2" names the release it patches, not one it upgrades to.
  const m = /^(?:Feature update to )?Windows 11,? version ([0-9]{2}H[12])\b/i.exec(title.trim());
  return m ? m[1].toUpperCase() : null;
}

export function featureUpgradeEligibility(f: UpgradeFacts, release: FeatureRelease, now: number): UpgradeEligibility {
  const target = { release, ...FEATURE_RELEASES[release] };
  const checks: UpgradeCheck[] = [];
  const add = (id: string, label: string, state: CheckState, detail: string) => checks.push({ id, label, state, detail });

  // 1. The Windows it runs now: a client Windows 10 (2004 or later) or a Windows 11 older than the target.
  const build = typeof f.osBuild === 'string' && /^\d{4,5}$/.test(f.osBuild.trim()) ? Number(f.osBuild.trim()) : null;
  const caption = typeof f.osCaption === 'string' ? f.osCaption.trim() : '';
  if (build === null || !caption) add('windows', 'Windows release', 'unknown', 'The inventory has no Windows build yet. Refresh inventory collects it.');
  else if (stale(f.inventoryAt, now)) add('windows', 'Windows release', 'unknown', `The inventory is too old to trust (${age(f.inventoryAt)}; at most ${FACT_MAX_AGE_DAYS} days). Refresh inventory.`);
  else if (osChannel(caption) === 'server') add('windows', 'Windows release', 'fail', `${caption} is Windows Server, which a Windows 11 feature update does not apply to.`);
  else if (osChannel(caption) === 'ltsc') add('windows', 'Windows release', 'fail', `${caption} is a Long-Term Servicing Channel edition, which Windows Update does not move to a new release.`);
  else if (build >= target.build) add('windows', 'Windows release', 'fail', `It already runs build ${build}, ${target.name} or later: there is nothing to upgrade.`);
  else if (build >= 22_000) add('windows', 'Windows release', 'pass', `Windows 11, build ${build}: a release upgrade to ${target.name}.`);
  else if (build >= MIN_WINDOWS10_BUILD) add('windows', 'Windows release', 'pass', `Windows 10, build ${build}: an upgrade to ${target.name}.`);
  else add('windows', 'Windows release', 'fail', `Build ${build} is older than Windows 10 version 2004 (build ${MIN_WINDOWS10_BUILD}), which Windows Update does not move to Windows 11.`);

  // 2. 64-bit x64. ARM64 upgrades exist but are not covered by this release; 32-bit Windows has no Windows 11.
  const arch = typeof f.osArch === 'string' ? f.osArch.trim() : '';
  if (!arch || stale(f.inventoryAt, now)) add('architecture', 'Architecture', 'unknown', arch ? `The inventory is too old to trust (${age(f.inventoryAt)}).` : 'The inventory has no architecture yet.');
  else if (/arm/i.test(arch)) add('architecture', 'Architecture', 'fail', `${arch}: ARM64 computers are not covered by feature upgrade policies in this release.`);
  else if (/64/.test(arch)) add('architecture', 'Architecture', 'pass', `${arch}.`);
  else add('architecture', 'Architecture', 'fail', `${arch}: Windows 11 runs on 64-bit processors only.`);

  // 3 and 4. TPM 2.0 and Secure Boot capability, from the Secure Boot and TPM check.
  const bt = f.bootTpm;
  if (!bt || stale(f.bootTpmAt, now)) {
    const why = bt ? `The Secure Boot and TPM check is too old to trust (${age(f.bootTpmAt)}).` : 'The Secure Boot and TPM check has not completed on it. Run it from Diagnostics (it also runs daily with the security checks).';
    add('tpm', 'TPM 2.0', 'unknown', why);
    add('secure_boot', 'Secure Boot', 'unknown', why);
  } else {
    const t = bt.tpm && typeof bt.tpm === 'object' ? bt.tpm : {};
    const spec = typeof t.specVersion === 'string' ? t.specVersion.split(',')[0].trim() : '';
    if (t.read !== true) add('tpm', 'TPM 2.0', 'unknown', 'The TPM could not be read.');
    else if (t.present === false) add('tpm', 'TPM 2.0', 'fail', 'No TPM found. Windows 11 needs TPM 2.0 (it may be off in the firmware settings).');
    else if (t.present !== true) add('tpm', 'TPM 2.0', 'unknown', 'Whether a TPM is present was not reported.');
    else if (!spec) add('tpm', 'TPM 2.0', 'unknown', 'A TPM is present, but its specification version was not reported.');
    else if (!spec.startsWith('2.')) add('tpm', 'TPM 2.0', 'fail', `The TPM is version ${spec}. Windows 11 needs 2.0.`);
    else if (t.ready !== true) add('tpm', 'TPM 2.0', 'fail', `A TPM ${spec} is present but not ready (enable and activate it in the firmware settings).`);
    else add('tpm', 'TPM 2.0', 'pass', `TPM ${spec}, present and ready.`);
    const sb = bt.secureBoot;
    if (sb === 'on') add('secure_boot', 'Secure Boot', 'pass', 'On.');
    else if (sb === 'off') add('secure_boot', 'Secure Boot', 'pass', 'Capable (UEFI), though not turned on. Windows 11 needs the capability; turning it on is still recommended.');
    else if (sb === 'unsupported') add('secure_boot', 'Secure Boot', 'fail', 'It boots in legacy BIOS mode, which has no Secure Boot. Windows 11 needs UEFI.');
    else add('secure_boot', 'Secure Boot', 'unknown', 'Whether Secure Boot is supported could not be read.');
  }

  // 5. Memory.
  const mem = intOrNull(f.memoryTotalMb);
  if (mem === null || stale(f.liveSampledAt ?? f.inventoryAt, now)) add('memory', 'Memory', 'unknown', mem === null ? 'Memory has not been reported.' : 'The memory figure is too old to trust.');
  else if (mem >= MIN_MEMORY_MB) add('memory', 'Memory', 'pass', `${(mem / 1024).toFixed(1)} GB.`);
  else add('memory', 'Memory', 'fail', `${(mem / 1024).toFixed(1)} GB. Windows 11 needs 4 GB.`);

  // 6. Storage: the Windows drive's size, and room to stage the upgrade.
  const tot = intOrNull(f.systemDiskTotalMb), free = intOrNull(f.systemDiskFreeMb);
  if (tot === null || free === null || stale(f.liveSampledAt, now)) add('storage', 'Storage', 'unknown', tot === null || free === null ? 'The Windows drive\'s size and free space have not been reported.' : `The disk figures are too old to trust (${age(f.liveSampledAt)}).`);
  else if (tot < MIN_SYSTEM_DISK_TOTAL_MB) add('storage', 'Storage', 'fail', `The Windows drive is ${Math.round(tot / 1024)} GB. Windows 11 needs 64 GB.`);
  else if (free < MIN_SYSTEM_DISK_FREE_MB) add('storage', 'Storage', 'fail', `${Math.round(free / 1024)} GB free on the Windows drive; the upgrade needs about 20 GB.`);
  else add('storage', 'Storage', 'pass', `${Math.round(free / 1024)} GB free of ${Math.round(tot / 1024)} GB.`);

  // 7. Processor basics: two cores, 1 GHz. Whether it is on Microsoft's list is the offer's to say (8).
  const cores = intOrNull(f.cpuCores), mhz = intOrNull(f.cpuMhz);
  if (cores === null || mhz === null || stale(f.inventoryAt, now)) add('processor', 'Processor', 'unknown', cores === null || mhz === null ? 'Processor cores and speed have not been reported.' : 'The inventory is too old to trust.');
  else if (cores < 2 || mhz < 1000) add('processor', 'Processor', 'fail', `${cores} core(s) at ${mhz} MHz. Windows 11 needs at least 2 cores at 1 GHz.`);
  else add('processor', 'Processor', 'pass', `${cores} cores at ${mhz} MHz. Whether the model is on Microsoft's supported list is judged by Windows Update's offer below.`);

  // 8. Windows Update offers this feature update, and nothing else manages its updates.
  const p = f.posture;
  const scanned = p ? new Date(p.scannedAt) : null;
  if (!p || stale(scanned && Number.isFinite(scanned.getTime()) ? scanned : null, now)) {
    add('offered', 'Offered by Windows Update', 'unknown', p ? `The Windows Update scan is too old to trust (${age(scanned)}).` : 'It has not reported a Windows Update scan (the signed agent reports one).');
    add('update_manager', 'Who manages its updates', 'unknown', 'No recent Windows Update scan says.');
  } else {
    const offered = p.updates.filter((u) => u.classification === CLASS_UPGRADES && offeredRelease(u.title) === release);
    if (offered.length) add('offered', 'Offered by Windows Update', 'pass', `Windows Update offers "${offered[0].title}": its own compatibility check (processor list included) found this computer able to run it.`);
    else add('offered', 'Offered by Windows Update', 'unknown', `Windows Update does not offer ${target.name} to it now. That can mean an unsupported processor, a compatibility hold, or that Windows Update has not offered it yet; it cannot be told apart from here.`);
    if (p.managers.length) add('update_manager', 'Who manages its updates', 'fail', `Its updates are managed by ${p.managers.join(', ')}; a feature upgrade belongs there.`);
    else add('update_manager', 'Who manages its updates', 'pass', 'Windows Update, with no other update manager.');
  }

  const sup = f.osCaption && f.osBuild ? osSupport(f.osCaption, f.osBuild, f.inventoryAt ? f.inventoryAt.toISOString() : null, now) : null;
  const reasons = checks.filter((c) => c.state !== 'pass').map((c) => `${c.label}: ${c.state === 'unknown' ? 'unknown, ' : ''}${c.detail}`);
  return {
    // Every check must pass. Unknown is never eligible.
    eligible: checks.length > 0 && checks.every((c) => c.state === 'pass'),
    target, checks, reasons,
    outOfServicing: sup && sup.state === 'critical' && sup.endsOn ? { endsOn: sup.endsOn, detail: sup.detail } : null,
  };
}

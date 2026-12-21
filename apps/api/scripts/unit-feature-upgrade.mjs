#!/usr/bin/env node
// Tests for feature upgrade policies (0.245, §242, pm.feature-upgrade-policy), run against dist:
//
//   node apps/api/scripts/unit-feature-upgrade.mjs
//
// Eligibility judged from reported facts (src/patching/feature-upgrade.ts):
// every check passes or the computer is refused, and unknown is never
// eligible. The signed document's two kinds (src/actions/patch-policy.ts):
// the Upgrades class only in a feature upgrade document and nothing else in
// one; the evaluator the approval signer runs refuses every plan under a
// feature upgrade document, whatever it is (feature_upgrade_unvalidated);
// the signer admits one and its approval page says so. No database, no
// portal, no network, no Windows.

import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const P = require(join(dist, 'actions', 'patch-policy.js'));
const F = require(join(dist, 'patching', 'feature-upgrade.js'));
const core = require(join(dist, 'approval-signer', 'core.js'));
const page = require(join(dist, 'approval-signer', 'page.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const iso = (t) => new Date(t).toISOString();
const sha = (s) => createHash('sha256').update(s).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');

const NOW = Date.parse('2026-12-20T12:00:00Z');
const DAY = 86_400_000;
const UPG = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5', SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';

// ── Eligibility ─────────────────────────────────────────────────────────────
/** A Windows 10 22H2 computer that meets every requirement, every fact fresh. */
const ready = (over = {}) => ({
  osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', osArch: '64-bit', cpuCores: 4, cpuMhz: 2800, inventoryAt: new Date(NOW - DAY),
  memoryTotalMb: 16_000, systemDiskTotalMb: 476_000, systemDiskFreeMb: 120_000, liveSampledAt: new Date(NOW - 3600_000),
  bootTpm: { secureBoot: 'on', tpm: { read: true, present: true, ready: true, specVersion: '2.0, 0, 1.59' } }, bootTpmAt: new Date(NOW - DAY),
  posture: { scannedAt: iso(NOW - 3600_000), updates: [{ classification: UPG, title: 'Feature update to Windows 11, version 24H2' }], managers: [] },
  ...over,
});
const judge = (f, release = '24H2') => F.featureUpgradeEligibility(f, release, NOW);
const st = (e, id) => e.checks.find((c) => c.id === id)?.state;
{
  const e = judge(ready());
  check('a Windows 10 22H2 computer meeting every requirement, offered 24H2, is eligible', e.eligible && e.reasons.length === 0 && e.checks.length === 9, JSON.stringify(e.reasons));
  check('…and it is highlighted as out of servicing (Windows 10 ended 2025-10-14)', e.outOfServicing?.endsOn === '2025-10-14', JSON.stringify(e.outOfServicing));
  check('the target is named with its build', e.target.release === '24H2' && e.target.build === 26100 && /Windows 11, version 24H2/.test(e.target.name));

  // Unknown is never eligible: each fact missing, one at a time.
  const unknowns = [
    ['no Windows build', { osBuild: null }, 'windows'],
    ['no architecture', { osArch: null }, 'architecture'],
    ['no Secure Boot and TPM check', { bootTpm: null, bootTpmAt: null }, 'tpm'],
    ['a TPM that could not be read', { bootTpm: { secureBoot: 'on', tpm: { read: false } } }, 'tpm'],
    ['a TPM with no version reported', { bootTpm: { secureBoot: 'on', tpm: { read: true, present: true, ready: true } } }, 'tpm'],
    ['Secure Boot that could not be read', { bootTpm: { secureBoot: 'unknown', tpm: { read: true, present: true, ready: true, specVersion: '2.0' } } }, 'secure_boot'],
    ['no memory figure', { memoryTotalMb: null }, 'memory'],
    ['no disk figures', { systemDiskFreeMb: null }, 'storage'],
    ['no processor figures', { cpuCores: null }, 'processor'],
    ['no Windows Update scan', { posture: null }, 'offered'],
    ['a scan in which Windows Update does not offer the release', { posture: { scannedAt: iso(NOW), updates: [], managers: [] } }, 'offered'],
    ['a scan offering a different release', { posture: { scannedAt: iso(NOW), updates: [{ classification: UPG, title: 'Feature update to Windows 11, version 25H2' }], managers: [] } }, 'offered'],
    ['an inventory older than 30 days', { inventoryAt: new Date(NOW - 31 * DAY) }, 'windows'],
    ['a Secure Boot and TPM check older than 30 days', { bootTpmAt: new Date(NOW - 31 * DAY) }, 'tpm'],
    ['a live sample older than 30 days', { liveSampledAt: new Date(NOW - 31 * DAY), inventoryAt: new Date(NOW - DAY) }, 'storage'],
    ['a Windows Update scan older than 30 days', { posture: { ...ready().posture, scannedAt: iso(NOW - 31 * DAY) } }, 'offered'],
  ];
  for (const [what, over, id] of unknowns) {
    const x = judge(ready(over));
    check(`unknown is not eligible: ${what} → ${id} unknown, refused with the reason`, !x.eligible && st(x, id) === 'unknown' && x.reasons.some((r) => r.includes('unknown')), JSON.stringify({ e: x.eligible, s: st(x, id), r: x.reasons }));
  }
  const all = judge({ osCaption: null, osBuild: null, osArch: null, cpuCores: null, cpuMhz: null, inventoryAt: null, memoryTotalMb: null, systemDiskTotalMb: null, systemDiskFreeMb: null, liveSampledAt: null, bootTpm: null, bootTpmAt: null, posture: null });
  check('a computer that reported nothing is not eligible, every check unknown', !all.eligible && all.checks.every((c) => c.state === 'unknown') && all.reasons.length === all.checks.length, JSON.stringify(all.checks.map((c) => c.state)));

  // Failing requirements.
  const fails = [
    ['TPM 1.2', { bootTpm: { secureBoot: 'on', tpm: { read: true, present: true, ready: true, specVersion: '1.2, 2, 3' } } }, 'tpm'],
    ['no TPM', { bootTpm: { secureBoot: 'on', tpm: { read: true, present: false } } }, 'tpm'],
    ['a TPM not ready', { bootTpm: { secureBoot: 'on', tpm: { read: true, present: true, ready: false, specVersion: '2.0' } } }, 'tpm'],
    ['legacy BIOS', { bootTpm: { secureBoot: 'unsupported', tpm: { read: true, present: true, ready: true, specVersion: '2.0' } } }, 'secure_boot'],
    ['2 GB of memory', { memoryTotalMb: 2048 }, 'memory'],
    ['a 32 GB drive', { systemDiskTotalMb: 30_000 }, 'storage'],
    ['8 GB free', { systemDiskFreeMb: 8_000 }, 'storage'],
    ['one core', { cpuCores: 1 }, 'processor'],
    ['32-bit Windows', { osArch: '32-bit' }, 'architecture'],
    ['ARM64', { osArch: 'ARM 64-bit Processor' }, 'architecture'],
    ['Windows Server', { osCaption: 'Microsoft Windows Server 2019 Standard', osBuild: '17763' }, 'windows'],
    ['an LTSC edition', { osCaption: 'Microsoft Windows 10 Enterprise LTSC', osBuild: '19044' }, 'windows'],
    ['Windows 10 1909', { osBuild: '18363' }, 'windows'],
    ['already on 24H2', { osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100' }, 'windows'],
    ['already past it (25H2)', { osCaption: 'Microsoft Windows 11 Pro', osBuild: '26200' }, 'windows'],
    ['updates managed by WSUS', { posture: { ...ready().posture, managers: ['WSUS'] } }, 'update_manager'],
  ];
  for (const [what, over, id] of fails) {
    const x = judge(ready(over));
    check(`refused: ${what} → ${id} fails, with the reason`, !x.eligible && st(x, id) === 'fail' && x.reasons.length > 0, JSON.stringify({ e: x.eligible, s: st(x, id), r: x.reasons }));
  }
  const off = judge(ready({ bootTpm: { secureBoot: 'off', tpm: { read: true, present: true, ready: true, specVersion: '2.0' } } }));
  check('Secure Boot capable but off passes (Windows 11 needs the capability)', off.eligible && st(off, 'secure_boot') === 'pass', JSON.stringify(off.reasons));
  const w11 = judge(ready({ osCaption: 'Microsoft Windows 11 Pro', osBuild: '22000', posture: { ...ready().posture, updates: [{ classification: UPG, title: 'Feature update to Windows 11, version 25H2' }] } }), '25H2');
  check('a Windows 11 21H2 computer offered 25H2 is eligible for a release upgrade, and out of servicing', w11.eligible && w11.outOfServicing?.endsOn === '2023-10-10', JSON.stringify(w11.reasons));
  const notUpg = judge(ready({ posture: { ...ready().posture, updates: [{ classification: SEC, title: 'Feature update to Windows 11, version 24H2' }] } }));
  check('an offer counts only in the Upgrades classification', !notUpg.eligible && st(notUpg, 'offered') === 'unknown');
  check('offeredRelease reads the release from the title', F.offeredRelease('Feature update to Windows 11, version 24H2') === '24H2' && F.offeredRelease('Windows 11, version 25h2') === '25H2' && F.offeredRelease('2026-11 Cumulative Update for Windows 11 Version 24H2') === null);
  check('eligible means every check passes (no check, no eligibility)', ready() && !F.featureUpgradeEligibility({ ...ready(), osBuild: 'x' }, '24H2', NOW).eligible);
}

// ── The signed document's two kinds ─────────────────────────────────────────
const BIZ = 'biz_acme_0001';
const pc = (n) => ({ endpointId: `ep_${n.toLowerCase()}_0001`, hostname: n, rustdeskId: String(100000000 + Math.floor(Math.random() * 8e8)), deviceSecretSha256: sha(n) });
const A = pc('W10A'), B = pc('W10B');
const AUTHOR = { userId: 'user_author01', name: 'Owen' };
const D = new Date(NOW);
function fdoc(over = {}) {
  return {
    schema: 'rem0te-patch-policy/1', policyId: hex(16), name: 'Acme to Windows 11', businessId: BIZ, businessName: 'Acme',
    rings: [[A, B]], staging: 'none', allow: { classifications: [UPG] }, featureUpgrade: { version: 1, product: 'windows11', release: '24H2' },
    soakHours: 0, failureThreshold: 0, window: { days: ['sat'], start: '22:00', end: '04:00', timezone: 'UTC' }, reboot: 'if_required_in_window',
    createdAt: iso(NOW - 3600_000), expiresAt: iso(NOW + 30 * DAY), createdBy: AUTHOR, reason: 'Windows 10 is out of servicing', ...over,
  };
}
const valid = (d) => { const s = P.PolicyDoc.safeParse(d); if (!s.success) return `schema: ${s.error.issues[0].path.join('.')}`; const v = P.validatePolicyDoc(s.data, D); return v.ok ? 'ok' : v.reason; };
{
  check('a feature upgrade document is valid', valid(fdoc()) === 'ok', valid(fdoc()));
  check('isFeatureUpgradeDoc tells the two kinds apart', P.isFeatureUpgradeDoc(fdoc()) && !P.isFeatureUpgradeDoc(fdoc({ featureUpgrade: undefined, allow: { classifications: [SEC] } })));
  const { featureUpgrade: _fu, ...plain } = fdoc();
  check('an ordinary document naming the Upgrades class is refused → invalid_policy, the code it had before 0.245', valid(plain) === 'invalid_policy', valid(plain));
  check('…and so is one naming Upgrades beside Security Updates (the schema refuses the mix)', valid({ ...plain, allow: { classifications: [SEC, UPG] } }).startsWith('schema'), valid({ ...plain, allow: { classifications: [SEC, UPG] } }));
  check('PolicyAllow (ordinary policies, series settings) still refuses the Upgrades class', !P.PolicyAllow.safeParse({ classifications: [UPG] }).success);
  check('a feature upgrade document naming Security Updates is refused → feature_upgrade_allow', valid(fdoc({ allow: { classifications: [SEC] } })) === 'feature_upgrade_allow');
  check('a feature upgrade document with a severity filter is refused by the schema', valid(fdoc({ allow: { classifications: [UPG], severities: ['Critical'] } })).startsWith('schema'));
  check('a canary feature upgrade document is refused → feature_upgrade_staging', valid(fdoc({ staging: undefined, rings: [[A], [B]] })) === 'feature_upgrade_staging');
  check('a restart window is refused → feature_upgrade_restart', valid(fdoc({ restart: { rule: 'always', window: { days: ['sun'], start: '01:00', end: '03:00', timezone: 'UTC' } } })) === 'feature_upgrade_restart');
  check('the RustDesk-session exception is refused → feature_upgrade_restart', valid(fdoc({ ignoreRemoteSession: true })) === 'feature_upgrade_restart');
  const { expiresAt: _e, ...forever } = fdoc();
  check('"never expires" is refused → feature_upgrade_expiry', valid({ ...forever, expiry: 'never' }) === 'feature_upgrade_expiry', valid({ ...forever, expiry: 'never' }));
  check('an unknown release is refused by the schema', valid(fdoc({ featureUpgrade: { version: 1, product: 'windows11', release: '23H2' } })).startsWith('schema'));
  check('another document version is refused by the schema (a later version must be a new document)', valid(fdoc({ featureUpgrade: { version: 2, product: 'windows11', release: '24H2' } })).startsWith('schema'));
  check('an ordinary document is unchanged: no featureUpgrade key, the same digest it always had',
    valid({ ...plain, allow: { classifications: [SEC] } }) === 'ok' && P.policyDigest({ ...plain, allow: { classifications: [SEC] } }) === P.policyDigest(JSON.parse(JSON.stringify({ ...plain, allow: { classifications: [SEC] } }))));
  check('the signer admits a feature upgrade document', (() => { try { return !!core.admitPolicy(fdoc(), D).digest; } catch (e) { return e.code; } })() === true);
  const refusedAdmit = (d) => { try { core.admitPolicy(d, D); return 'admitted'; } catch (e) { return e.code ?? String(e); } };
  check('the signer refuses an ordinary document naming Upgrades (invalid_policy, as before 0.245)', refusedAdmit(plain) === 'invalid_policy', refusedAdmit(plain));
}

// ── The evaluator refuses every plan under a feature upgrade document ───────
{
  const d = fdoc();
  const approvals = [
    { userId: 'user_olivia01', name: 'Olivia', role: 'approver', credentialSha256: sha('o'), at: iso(NOW - 1800_000) },
    { userId: 'user_quinn001', name: 'Quinn', role: 'approver', credentialSha256: sha('q'), at: iso(NOW - 1700_000) },
  ];
  const s = { doc: d, digest: P.policyDigest(d), status: 'ACTIVE', approvals, signatureValid: true, revokedAt: null, ledger: [] };
  const target = (c) => ({ endpointId: c.endpointId, businessId: BIZ, businessName: 'Acme', hostname: c.hostname, deviceClass: 'WORKSTATION', rustdeskId: c.rustdeskId, deviceSecretSha256: c.deviceSecretSha256 });
  const plan = (action, params) => ({
    schema: 'rem0te-action-plan/1', jobId: hex(16), action, artifact: { target: 'windows/rem0te-agent.exe', sha256: sha('agent') }, params,
    targets: [target(A)], requestedBy: { ...AUTHOR, via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'ring 0',
    policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false }, window: { notBefore: iso(NOW), notAfter: iso(NOW + 3600_000) },
    display: { deployment: { id: 'dep_acme_0001', name: 'x', ring: 0, rings: 1 }, policy: { id: d.policyId, name: d.name, digest: s.digest } }, createdAt: iso(NOW), approvers: [], signedAt: null,
  });
  const ev = (p) => P.evaluatePolicyPlan(s, { plan: p, policyDigest: s.digest, evidence: null }, { now: new Date(NOW), customerSignoff: false });
  const upd = { updateId: '5a1b2c3d-0000-4000-8000-0000000000aa', revision: 1 };
  for (const [what, p] of [
    ['an install of the upgrade itself', plan({ id: 'windows.update.install', version: 1 }, { updates: [upd], reboot: 'if_required_in_window', allow: { classifications: [UPG] } })],
    ['an ordinary install under it', plan({ id: 'windows.update.install', version: 1 }, { updates: [upd], reboot: 'never', allow: { classifications: [SEC] } })],
    ['a restart under it', plan({ id: 'windows.reboot.schedule', version: 1 }, { delayMinutes: 15, onlyIfRequired: true })],
  ]) {
    const r = ev(p);
    check(`the signer refuses ${what} → feature_upgrade_unvalidated`, !r.ok && r.code === 'feature_upgrade_unvalidated' && /not yet been validated on a real computer/.test(r.message), JSON.stringify(r));
  }
  const revoked = P.evaluatePolicyPlan({ ...s, revokedAt: iso(NOW), status: 'REVOKED' }, { plan: plan({ id: 'windows.update.install', version: 1 }, { updates: [upd], reboot: 'never' }), policyDigest: s.digest, evidence: null }, { now: new Date(NOW), customerSignoff: false });
  check('even revoked, the refusal is the same first answer (nothing under it is ever signed)', !revoked.ok && revoked.code === 'feature_upgrade_unvalidated');
  check('the plan filter (UpdateFilter) cannot carry the Upgrades class either', !require(join(dist, 'actions', 'catalog.js')).UpdateFilter.safeParse({ classifications: [UPG] }).success);

  const html = page.renderPolicyApprovalPage({ policyId: d.policyId, doc: d, digest: s.digest, status: 'AWAITING_APPROVAL', decisions: [], revokedAt: null, revokeReason: null, signedPlans: 0 }, 'n0nce');
  check('the approval page says feature upgrade, the target, and that nothing runs under it', /Feature upgrade policy: Acme to Windows 11/.test(html) && html.includes('Windows 11, version 24H2') && html.includes('not yet been validated on a real computer') && html.includes('refuses every plan under this policy') && !/Never installs/.test(html), html.slice(0, 400));
}

if (failures.length) {
  console.error(`✗ ${failures.length} of ${passed + failures.length} feature-upgrade checks failed:`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} feature-upgrade checks passed`);

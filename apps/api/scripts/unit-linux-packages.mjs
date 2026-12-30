#!/usr/bin/env node
// Tests for the Linux package actions, portal side (0.259, §261,
// pm.linux-package-actions), run against dist:
//
//   node apps/api/scripts/unit-linux-packages.mjs
//
// The four catalog entries (closed parameters, risk, rollback, repeat), the
// transaction manifest rem0te-linux-txn/1 (its hash against the vector the
// worker's own code wrote, canonical order, removals refused, bounds), the
// worker's linuxPackages result bounds, which updates may be previewed, and
// the binding of an install to updates approved at exactly the versions the
// preview installs. No database, no portal, no network.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const C = require(join(dist, 'actions', 'catalog.js'));
const P = require(join(dist, 'linux-updates', 'linux-packages.js'));
const R = require(join(dist, 'actions', 'retry.js'));
const { canonicalJson } = require(join(dist, 'integration', 'crypto.js'));
const vector = JSON.parse(readFileSync(join(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'linuxpkg', 'testdata', 'vectors', 'txn-manifest.json'), 'utf8'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const clone = (x) => JSON.parse(JSON.stringify(x));
const rehash = (m) => ({ ...m, manifestSha256: C.linuxManifestHash(m) });

// ── The catalog entries ────────────────────────────────────────────────────
const ids = ['linux.packages.scan', 'linux.packages.refresh', 'linux.packages.download', 'linux.packages.install'];
const [scan, refresh, download, install] = ids.map((id) => C.catalogEntry(id, 1));
check('the four package actions follow the Linux health check (integration: then 0.261\'s service restart and reboot, then 0.275\'s six Proxmox VE actions and 0.276\'s snapshot, last in the catalog)', C.CATALOG.slice(-14).map((a) => a.id).join() === ['linux.health.check', ...ids, 'linux.services.restart', 'linux.reboot', 'linux.pve.discover', 'linux.pve.node.maintenance', 'linux.pve.node.reboot', 'linux.pve.ct.packages.scan', 'linux.pve.ct.packages.install', 'linux.pve.ct.restart', 'linux.pve.snapshot'].join());
check('every one is a Linux worker action, one device, never offered to ClientSt0r, not requested from the Actions tab',
  [scan, refresh, download, install].every((a) => a.platform === 'linux' && a.maxTargets === 1 && a.integration === false && a.direct === false && !!a.indirectVia));
check('scan and refresh are low risk', scan.risk([{ deviceClass: 'SERVER' }]) === 'low' && refresh.risk([{ deviceClass: 'WORKSTATION' }]) === 'low');
check('download and install are always high risk (two approvers), whatever the device', ['WORKSTATION', 'SERVER'].every((c) => download.risk([{ deviceClass: c }]) === 'high' && install.risk([{ deviceClass: c }]) === 'high'));
check('rollback: scan read only, install none with a recovery procedure', scan.rollback.kind === 'read_only' && install.rollback.kind === 'none' && /Recovery/.test(install.rollback.how));
check('the install is never retried from the old plan (repeat unsafe); scan, refresh and download may be',
  install.repeat.safe === false && R.retryRefusal(install) !== null && [scan, refresh, download].every((a) => a.repeat.safe && R.retryRefusal(a) === null));
check('every package action says it is unproven on a real server', [scan, refresh, download, install].every((a) => a.warnings.includes(C.LINUX_PACKAGES_UNPROVEN)));

// ── The manifest and its hash ───────────────────────────────────────────────
const M = vector.manifest;
check('the vector: the TypeScript hash is the worker\'s (linuxpkg.NewManifest)', C.linuxManifestHash(M) === vector.sha256 && M.manifestSha256 === vector.sha256);
check('the vector: the canonical bytes are the worker\'s', canonicalJson(Object.fromEntries(Object.entries(M).filter(([k]) => k !== 'manifestSha256'))) === vector.canonical);
check('a genuine manifest is accepted', C.LinuxTxn.safeParse(M).success);
{
  const m = clone(M); m.ops[0].to = '2.36-9+deb12u8';
  check('a changed version with the old hash is refused', !C.LinuxTxn.safeParse(m).success);
  check('a changed version with its own hash parses (the worker then re-simulates)', C.LinuxTxn.safeParse(rehash(m)).success);
}
{
  const m = clone(M); m.removals = ['libc6'];
  check('a manifest with removals is refused, even rehashed', !C.LinuxTxn.safeParse(rehash(m)).success);
}
{
  const m = clone(M); m.ops = [m.ops[1], m.ops[0], m.ops[2]];
  check('operations out of the worker\'s canonical order are refused', !C.LinuxTxn.safeParse(rehash(m)).success);
}
{
  const m = clone(M); m.extra = 1;
  check('an unknown key is refused (closed)', !C.LinuxTxn.safeParse(rehash(m)).success);
  const n = clone(M); n.ops[0].name = 'libc6;rm -rf /';
  check('a package name outside the token rules is refused', !C.LinuxTxn.safeParse(rehash(n)).success);
  const v = clone(M); v.ops[0].to = '-oDpkg::Options=x';
  check('a version that starts with a dash is refused', !C.LinuxTxn.safeParse(rehash(v)).success);
  const o = clone(M); o.ops[0].op = 'remove';
  check('an operation other than upgrade or install is refused', !C.LinuxTxn.safeParse(rehash(o)).success);
  const big = clone(M); big.ops = Array.from({ length: 201 }, (_, i) => ({ op: 'upgrade', name: `p${String(i).padStart(3, '0')}`, arch: 'amd64', from: '1', to: '2' }));
  check('more than 200 operations is refused', !C.LinuxTxn.safeParse(rehash(big)).success);
  const ok200 = clone(M); ok200.ops = Array.from({ length: 200 }, (_, i) => ({ op: 'upgrade', name: `p${String(i).padStart(3, '0')}`, arch: 'amd64', from: '1', to: '2' }));
  check('200 operations is accepted', C.LinuxTxn.safeParse(rehash(ok200)).success);
}

// ── Parameters, closed ─────────────────────────────────────────────────────
const pkg = { name: 'openssl', arch: 'amd64', version: '3.0.15-1~deb12u1' };
check('scan: the three modes', scan.params.safeParse({ mode: 'scan' }).success && scan.params.safeParse({ mode: 'preview', downloadOnly: false, packages: [pkg] }).success && scan.params.safeParse({ mode: 'verify', packages: [pkg] }).success);
check('scan: no other mode, no extra key, no command', !scan.params.safeParse({ mode: 'install' }).success && !scan.params.safeParse({ mode: 'scan', refresh: true }).success && !scan.params.safeParse({ mode: 'scan', command: 'id' }).success && !scan.params.safeParse({}).success);
check('scan: a preview names 1 to 200 distinct packages', !scan.params.safeParse({ mode: 'preview', downloadOnly: false, packages: [] }).success
  && !scan.params.safeParse({ mode: 'preview', downloadOnly: false, packages: [pkg, pkg] }).success
  && !scan.params.safeParse({ mode: 'preview', downloadOnly: false, packages: Array.from({ length: 201 }, (_, i) => ({ ...pkg, name: `p${i}` })) }).success);
check('scan: a package outside the token rules is refused', !scan.params.safeParse({ mode: 'verify', packages: [{ ...pkg, name: '$(id)' }] }).success && !scan.params.safeParse({ mode: 'verify', packages: [{ ...pkg, arch: 'amd 64' }] }).success);
check('refresh takes no parameters', refresh.params.safeParse({}).success && !refresh.params.safeParse({ repo: 'x' }).success);
const dl = rehash({ ...clone(M), downloadOnly: true });
check('install: an install manifest and a bandwidth limit (or null)', install.params.safeParse({ manifest: M, bandwidthKBps: null }).success && install.params.safeParse({ manifest: M, bandwidthKBps: 500 }).success);
check('install: never a download-only manifest', !install.params.safeParse({ manifest: dl, bandwidthKBps: null }).success);
check('download: only a download-only manifest', download.params.safeParse({ manifest: dl, bandwidthKBps: 100 }).success && !download.params.safeParse({ manifest: M, bandwidthKBps: 100 }).success);
check('install: bandwidth is an integer 0..1000000, required (null allowed)', !install.params.safeParse({ manifest: M }).success && !install.params.safeParse({ manifest: M, bandwidthKBps: -1 }).success && !install.params.safeParse({ manifest: M, bandwidthKBps: 1_000_001 }).success && !install.params.safeParse({ manifest: M, bandwidthKBps: 1.5 }).success);
check('install: no extra key (no argument, command or path)', !install.params.safeParse({ manifest: M, bandwidthKBps: null, args: ['-o', 'x'] }).success);

// ── The worker's result ────────────────────────────────────────────────────
const res = (o = {}) => ({ kind: 'install', scan: null, refresh: null, manifest: null, manifestSha256: M.manifestSha256, downloadBytes: 1000, changes: [], preflight: [],
  before: [{ name: 'libc6', arch: 'amd64', version: '2.36-9+deb12u4' }], after: [{ name: 'libc6', arch: 'amd64', version: '2.36-9+deb12u7' }],
  packages: [{ name: 'libc6', arch: 'amd64', want: '2.36-9+deb12u7', installed: '2.36-9+deb12u7', ok: true }], verified: true, verifiedBy: 'package-db',
  rebootRequired: null, restartServices: null, recovery: null, bandwidth: { requestedKBps: null, applied: false, note: null }, lockWaitedSec: 0, ...o });
check('a full install result parses', P.LinuxPackagesResult.safeParse(res()).success, JSON.stringify(P.LinuxPackagesResult.safeParse(res()).error?.issues?.[0]));
check('every field is required (no silent default)', !P.LinuxPackagesResult.safeParse((({ verified, ...x }) => x)(res())).success);
check('an unknown key is refused', !P.LinuxPackagesResult.safeParse(res({ shell: 'x' })).success);
check('a recovery names a docs anchor only', P.LinuxPackagesResult.safeParse(res({ recovery: { state: 'interrupted', procedure: 'docs/linux-updates.md#recovery-apt' } })).success
  && !P.LinuxPackagesResult.safeParse(res({ recovery: { state: 'interrupted', procedure: 'https://evil.example/' } })).success);
check('verifiedBy is the package database or null', !P.LinuxPackagesResult.safeParse(res({ verifiedBy: 'exit-code' })).success);
check('lists are bounded', !P.LinuxPackagesResult.safeParse(res({ changes: Array.from({ length: 51 }, () => 'x') })).success && !P.LinuxPackagesResult.safeParse(res({ preflight: Array.from({ length: 21 }, () => ({ code: 'pm_locked', message: 'x' })) })).success);
check('a control character in text is refused', !P.LinuxPackagesResult.safeParse(res({ changes: ['a\u0007b'] })).success);
check('kinds and statuses', P.txnKindOf('linux.packages.scan', { mode: 'preview' }) === 'preview' && P.txnKindOf('linux.packages.scan', { mode: 'verify' }) === 'verify' && P.txnKindOf('linux.packages.install', {}) === 'install' && P.txnKindOf('linux.health.check', {}) === null
  && P.statusOfOutcome('succeeded') === 'succeeded' && P.statusOfOutcome('refused') === 'refused' && P.statusOfOutcome('timed_out') === 'failed');
check('progress is the job\'s state in words, never a percentage', P.progressOf('requested', { status: 'AWAITING_APPROVAL', targetStatus: 'PENDING' }) === 'awaiting_approval'
  && P.progressOf('requested', { status: 'DISPATCHED', targetStatus: 'DISPATCHED' }) === 'running' && P.progressOf('succeeded', { status: 'SUCCEEDED', targetStatus: 'SUCCEEDED' }) === 'succeeded'
  && P.terminalWithoutResult('CANCELED') === 'canceled' && P.terminalWithoutResult('EXPIRED') === 'not_executed' && P.terminalWithoutResult('DISPATCHED') === null);

// ── Eligibility and the approval binding ────────────────────────────────────
const row = (o = {}) => ({ name: 'libc6', arch: 'amd64', installed: '2.36-9+deb12u4', candidate: '2.36-9+deb12u7', source: 'worker_signed', held: false, kernel: false, protected: false, security: true, state: 'approved', ...o });
check('an approved, unheld, signed update is eligible', P.eligibilityRefusal(row()) === null && P.eligibilityRefusal(row({ state: 'auto_approved' })) === null);
check('held, excluded, needing approval, requested, the read-only agent\'s: not eligible',
  !!P.eligibilityRefusal(row({ held: true })) && !!P.eligibilityRefusal(row({ state: 'excluded' })) && !!P.eligibilityRefusal(row({ state: 'needs_approval' }))
  && !!P.eligibilityRefusal(row({ state: 'requested' })) && !!P.eligibilityRefusal(row({ source: 'readonly_agent' })) && !!P.eligibilityRefusal(row({ state: 'held_on_device' })));
const rows = [row(), row({ name: 'libc-bin' }), row({ name: 'nginx', candidate: '1.22.1-9+deb12u1', installed: '1.22.1-9', state: 'needs_approval' }), row({ name: 'tzdata', held: true })];
check('all eligible: only the approved, unheld updates', (() => { const r = P.previewPackages(rows, 'all_eligible'); return r.ok && r.packages.map((p) => p.name).join() === 'libc6,libc-bin'; })());
check('a selection: each must be eligible at exactly the version named', P.previewPackages(rows, { packages: [{ name: 'libc6', arch: 'amd64', version: '2.36-9+deb12u7' }] }).ok
  && P.previewPackages(rows, { packages: [{ name: 'libc6', arch: 'amd64', version: '2.36-9+deb12u6' }] }).code === 'VERSION_CHANGED'
  && P.previewPackages(rows, { packages: [{ name: 'nginx', arch: 'amd64', version: '1.22.1-9+deb12u1' }] }).code === 'NOT_ELIGIBLE'
  && P.previewPackages(rows, { packages: [{ name: 'tzdata', arch: 'amd64', version: '2.36-9+deb12u7' }] }).code === 'NOT_ELIGIBLE'
  && P.previewPackages(rows, { packages: [{ name: 'zsh', arch: 'amd64', version: '5.9' }] }).code === 'NOT_AVAILABLE');
check('nothing eligible is said in words', P.previewPackages([row({ state: 'needs_approval' })], 'all_eligible').code === 'NOTHING_ELIGIBLE');
check('the vector manifest: its two upgrades are approved, its new kernel dependency is an install (allowed)', P.unapprovedOps(M, rows).length === 0);
check('an upgrade not approved at exactly its version is refused', P.unapprovedOps(M, [row(), row({ name: 'libc-bin', candidate: '2.36-9+deb12u8' })]).join() === 'libc-bin 2.36-9+deb12u7');
check('an upgrade of a package needing approval, held or missing from the inventory is refused',
  P.unapprovedOps(M, [row(), row({ name: 'libc-bin', state: 'needs_approval' })]).length === 1 && P.unapprovedOps(M, [row(), row({ name: 'libc-bin', held: true })]).length === 1 && P.unapprovedOps(M, [row()]).length === 1);
check('APK (no architecture in the op) is matched by name', P.unapprovedOps({ ops: [{ op: 'upgrade', name: 'libc6', arch: '', from: '1', to: '2.36-9+deb12u7' }] }, [row()]).length === 0);
const exp = { endpointId: M.endpointId, identity: M.identity, downloadOnly: false };
check('the manifest is checked for its device, identity and purpose', P.manifestProblem(M, exp) === null && !!P.manifestProblem(M, { ...exp, endpointId: 'cmotherendpoint001' })
  && !!P.manifestProblem(M, { ...exp, identity: 'f'.repeat(64) }) && !!P.manifestProblem(M, { ...exp, downloadOnly: true }) && !!P.manifestProblem({ ...M, manifestSha256: '0'.repeat(64) }, exp));
{
  const s = P.previewSummary(M, rows, 12345);
  check('the preview summary: ops with approval, dependencies pulled in, repositories, size, kernel', s.ops.length === 3 && s.ops.every((o) => o.approved) && s.dependencies === 1 && s.repos.length === 1 && s.downloadBytes === 12345 && s.kernel === true && s.unapproved.length === 0);
}
check('request inputs are closed', P.PreviewInput.safeParse({ reason: 'monthly', downloadOnly: false, select: 'all_eligible' }).success && !P.PreviewInput.safeParse({ reason: 'monthly', downloadOnly: false, select: 'everything' }).success
  && P.TxnRequestInput.safeParse({ reason: 'monthly' }).data?.bandwidthKBps === null && !P.TxnRequestInput.safeParse({ reason: 'monthly', manifest: M }).success
  && !P.PreviewManyInput.safeParse({ businessId: 'cmbusiness0000001', endpointIds: Array.from({ length: 51 }, (_, i) => `cmendpoint${String(i).padStart(8, '0')}`), reason: 'x'.repeat(5), downloadOnly: false }).success);

if (failures.length) {
  for (const f of failures) console.error(`  ✗ ${f}`);
  console.error(`unit-linux-packages: ${passed} passed, ${failures.length} failed`);
  process.exit(1);
}
console.log(`unit-linux-packages: ${passed} passed, 0 failed`);

#!/usr/bin/env node
/**
 * Uninstalling an installed Windows update (0.252, §253, pm.update-rollback):
 * windows.update.uninstall@1, the portal half.
 *
 *   - the closed parameter (one KB number) takes exactly what the agent's Go
 *     parser takes, and refuses the same hostile values;
 *   - the catalog entry: high impact, one device, not direct, not offered to
 *     ClientSt0r, safe to repeat, no rollback, the warnings that matter;
 *   - an update install is now undone by it (the inverse, both sides);
 *   - the request DTO carries a KB, a reason and a window, never a package
 *     name, path or command;
 *   - what the Patches tab offers comes from the device's own Windows Update
 *     history: a KB whose latest entry is a successful install, and not a
 *     Defender definition, the Malicious Software Removal Tool or Office;
 *   - the refusal reasons the console explains are the agent's own.
 *
 * No database, no signer, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const uu = require(path.join(dist, 'update-uninstall/update-uninstall.service.js'));
const confirm = require(path.join(dist, 'security-controls/confirm-catalog.js'));
const goSrc = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/updateuninstall.go'), 'utf8');
const goCat = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/catalog.go'), 'utf8');
const svcSrc = readFileSync(path.join(ROOT, 'apps/api/src/update-uninstall/update-uninstall.service.ts'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const P = cat.UpdateUninstallParams;
const ok = (schema, v) => schema.safeParse(v).success;

// ── The catalog entry ──────────────────────────────────────────────────────
const a = cat.UPDATE_UNINSTALL;
check('it is the fourteenth action (0.256: the Linux health check follows it, 0.259: then the four Linux package actions, 0.261: then the Linux service restart and reboot, 0.275: then the six Proxmox VE actions, 0.276: then the snapshot; 0.267: removable storage and 0.268: the local administrator rotation and 0.269: the two application-control actions between them)', cat.CATALOG.length === 33 && cat.CATALOG[13] === a && a.id === 'windows.update.uninstall' && a.version === 1);
check('high impact anywhere, one device, not from the Actions tab, not offered to ClientSt0r',
  a.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && a.maxTargets === 1 && a.direct === false && a.integration === false && /Patches tab/.test(a.indirectVia));
check('no rollback; safe to repeat (a second run finds nothing and runs nothing)', a.rollback.kind === 'none' && a.repeat.safe === true);
check('neither neverDirect nor destructive (§251 keeps those to windows.agent.remove); direct mode is refused by the portal and the agent instead',
  a.neverDirect === undefined && a.destructive === undefined && /approval === 'direct'\) return no\(/.test(svcSrc) && /if p\.Policy\.Approval != "" \{\s*return refuse\("direct_not_allowed"/.test(goSrc));
check('the warnings say the fixes go, it comes back, a restart may be needed, what Windows refuses, unknown is never uninstalled, and it is unproven',
  [/security fixes included/, /offers the update again/, /restart pending/, /servicing stack update/, /never as uninstalled/, /not yet removed an update on a real Windows computer/].every((re) => a.warnings.some((w) => re.test(w))), j(a.warnings));
check('an update install is undone by it, on both sides',
  cat.UPDATE_INSTALL.rollback.kind === 'inverse' && cat.UPDATE_INSTALL.rollback.via === a.id && /ID: "windows\.update\.install"[\s\S]{0,1500}?Rollback:\s+Rollback\{Kind: RollbackInverse, Via: "windows\.update\.uninstall"\}/.test(goCat));

// ── The closed parameter, the same as the agent's ─────────────────────────
const goKB = (goSrc.match(/UninstallKBRE = regexp\.MustCompile\(`([^`]+)`\)/) ?? [])[1];
check('the KB pattern is the agent\'s, character for character', goKB === cat.UNINSTALL_KB_RE.source, `${goKB} / ${cat.UNINSTALL_KB_RE.source}`);
for (const kb of ['KB5050009', 'KB890830', 'KB12345678']) check(`accepts ${kb}`, ok(P, { kb }));
for (const kb of ['5050009', 'kb5050009', 'KB505', 'KB0050009', 'KB123456789', 'KB5050009 ', ' KB5050009', 'KB5050009 /quiet', 'KB5050009;calc', 'KB5050009\n', '..\\KB5050009', 'KB５０５０００９',
  'Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2894.1.10', '', 5050009, null]) {
  check(`refuses ${j(kb)}`, !ok(P, { kb }));
}
check('refuses an extra key or none', !ok(P, { kb: 'KB5050009', package: 'x' }) && !ok(P, {}) && !ok(P, { kb: 'KB5050009', path: 'C:\\Windows' }));
const plan = (params) => ({
  schema: cat.PLAN_SCHEMA, jobId: 'a'.repeat(32), action: { id: a.id, version: 1 }, artifact: { target: 'windows/rem0te-agent.exe', sha256: 'b'.repeat(64) },
  params, targets: [{ endpointId: 'endpoint-1', businessId: 'business-1', businessName: 'B', hostname: 'h', deviceClass: 'WORKSTATION', rustdeskId: '123456789', deviceSecretSha256: 'c'.repeat(64) }],
  requestedBy: { userId: 'user-req1', name: 'R', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'scanner driver broke',
  policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false }, window: { notBefore: '2026-12-21T10:00:00.000Z', notAfter: '2026-12-21T12:00:00.000Z' },
  createdAt: '2026-12-21T10:00:00.000Z', approvers: [], signedAt: null,
});
check('the signer\'s and portal\'s validatePlanAction accept the KB plan', cat.validatePlanAction(cat.Plan.parse(plan({ kb: 'KB5050009' }))).ok === true);
check('and refuse a hostile one', cat.validatePlanAction(cat.Plan.parse(plan({ kb: 'KB5050009 /quiet' }))).reason === 'params_not_allowed');
check('and one claiming low risk', cat.validatePlanAction(cat.Plan.parse({ ...plan({ kb: 'KB5050009' }), policy: { risk: 'low', approvalsRequired: 1, customerSignoff: false } })).reason === 'risk_mismatch');

// ── The DTO ────────────────────────────────────────────────────────────────
check('the request takes a KB, a reason and a window, nothing else',
  /const Dto = z\.object\(\{\s*kb: z\.string\(\)\.regex\(UNINSTALL_KB_RE\),\s*reason: z\.string\(\)\.trim\(\)\.min\(3\)\.max\(500\),\s*windowHours: z\.number\(\)\.int\(\)\.min\(1\)\.max\(8\)\.default\(2\),\s*\}\)\.strict\(\);/.test(svcSrc)
    && /action: UPDATE_UNINSTALL, endpointIds: \[endpointId\], params: \{ kb: p\.data\.kb \}/.test(svcSrc));

// ── What the Patches tab offers ────────────────────────────────────────────
const G = (n) => `0000000${n}-1111-4222-8333-444455556666`.slice(-36);
const h = (n, kb, title, result, operation, date) => ({ updateId: G(n), revision: 1, kb, title, result, operation, date });
const listed = uu.installedFromHistory([
  h(1, 'KB5050009', '2026-01 Cumulative Update for Windows 11 (KB5050009)', 'succeeded', 'install', '2026-01-14T10:00:00Z'),
  h(2, 'KB2267602', 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602', 'succeeded', 'install', '2026-01-13T08:00:00Z'),
  h(3, 'KB890830', 'Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)', 'succeeded', 'install', '2026-01-13T07:00:00Z'),
  h(4, 'KB5049999', 'Removed again', 'succeeded', 'uninstall', '2026-01-12T08:00:00Z'),
  h(4, 'KB5049999', 'Removed again', 'succeeded', 'install', '2026-01-10T08:00:00Z'),
  h(5, 'KB5049998', 'Failed', 'failed', 'install', '2026-01-09T08:00:00Z'),
  h(6, 'KB5049997', 'Reinstalled after an uninstall', 'succeeded', 'uninstall', '2026-01-01T08:00:00Z'),
  h(6, 'KB5049997', 'Reinstalled after an uninstall', 'succeeded_with_errors', 'install', '2026-01-05T08:00:00Z'),
  h(7, undefined, 'A driver with no KB', 'succeeded', 'install', '2026-01-08T08:00:00Z'),
  h(8, 'KB0001', 'Out of the KB pattern', 'succeeded', 'install', '2026-01-08T08:00:00Z'),
]);
check('installed: the latest history entry per KB is a successful install, newest first', j(listed.map((u) => u.kb)) === j(['KB5050009', 'KB2267602', 'KB890830', 'KB5049997']), j(listed.map((u) => u.kb)));
check('Defender definitions and the MSRT are listed with why, never offered',
  listed.filter((u) => !u.removable).map((u) => u.kb).join() === 'KB2267602,KB890830' && listed.every((u) => u.removable === (u.why === null)));

// ── Refusal words are the agent's reasons ──────────────────────────────────
const goReasons = new Set([...goSrc.matchAll(/Reason: "([a-z_]+)"/g)].map((m) => m[1]).concat([...goSrc.matchAll(/refuse\("([a-z_]+)"/g)].map((m) => m[1])));
check('every reason the console explains is one the agent gives', Object.keys(cat.UPDATE_UNINSTALL_REFUSALS).every((k) => goReasons.has(k)), `${Object.keys(cat.UPDATE_UNINSTALL_REFUSALS).filter((k) => !goReasons.has(k))}`);
check('and the agent\'s refusals all have words', ['permanent', 'not_found', 'not_installed', 'ambiguous', 'manifest_unreadable', 'not_an_update'].every((k) => typeof cat.UPDATE_UNINSTALL_REFUSALS[k] === 'string'));
check('the agent never uses wusa and never restarts', !/wusa/i.test(goSrc.replace(/\/\/.*$/gm, '')) && /"\/Quiet", "\/NoRestart"/.test(goSrc));

// ── The step-up key ────────────────────────────────────────────────────────
const key = confirm.CONFIRM_CATALOG.find((f) => f.key === 'update.uninstall');
check('the step-up key update.uninstall exists, under Patching & updates, off by default (the owner\'s rule)', key?.group === 'Patching & updates' && key.default === 'off', j(key));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} update-uninstall checks passed`);

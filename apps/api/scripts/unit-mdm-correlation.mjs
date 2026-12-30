#!/usr/bin/env node
// Tests for computer ↔ MDM device correlation (0.282, mdm.endpoint-correlation, §289):
//
//   - mdm-correlation/correlation.ts decideMatch: an exact match by the Entra
//     device id, by the MDM device id and by the cleaned serial; a
//     placeholder serial is no serial; the host name is never an input; a
//     device of another customer is never a candidate, even when handed in;
//     two devices, or another live computer with the same serial (a reimage
//     whose old record is still live), are ambiguous and go to review, never
//     a wrong association; once the old computer is archived the new one
//     matches.
//   - transition: an unchanged decision keeps its row; a person's answer
//     stands while the same devices and computers are in question.
//   - staleness, identityColumns (unknown is never "not joined" or "not
//     enrolled"), catalog.ts sanitizeIdentity (closed), the P29 group and
//     its P19 gate (off: no identity, the peer not asked).
//   - Retirement keeps history: 0229's trigger and the service never delete.
//   - The agent's Get-Rem0tePalIdentity: the palette guard allows exactly the
//     two fixed process lines; with pwsh (on PATH, or PWSH=…), the signed
//     installer parses, and the function runs against a stubbed dsregcmd and
//     registry: four fields kept, no tenant, user or URL.
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-mdm-correlation.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, mkdtempSync, existsSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(import.meta.url);
const C = require(join(API, 'dist', 'mdm-correlation', 'correlation.js'));
const cat = require(join(API, 'dist', 'diagnostics-catalog', 'catalog.js'));
const w = require(join(API, 'dist', 'public', 'windows-script.js'));
const pf = require(join(API, 'dist', 'integration', 'proposed-features.js'));
const di = require(join(API, 'dist', 'integration', 'device-identity.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = JSON.stringify;

const ENTRA = '0b1c2d3e-4f50-4617-8899-aabbccddeeff';
const DMID = '11111111-2222-4333-8444-555555555555';
const ep = (o = {}) => ({ id: 'ep1', customerId: 'cA', status: 'ACTIVE', serial: 'PF3ABC12', entraDeviceId: null, mdmDeviceId: null, ...o });
const dev = (o = {}) => ({ id: 'md1', customerId: 'cA', serial: 'PF3ABC12', providerDeviceId: 'prov-1', enrollmentState: 'enrolled', label: 'Laptop (windows)', ...o });

section('Exact match: identifier first, then the cleaned serial, one customer');
{
  const a = C.decideMatch(ep({ entraDeviceId: ENTRA.toUpperCase(), serial: null }), [dev({ providerDeviceId: ENTRA, serial: null })], []);
  check(a.match === 'exact' && a.matchedBy === 'entra_device_id' && a.mobileDeviceId === 'md1' && a.reason === 'identifier', 'the Entra device id matches a device\'s provider id, case-insensitively', J(a));
  const b = C.decideMatch(ep({ mdmDeviceId: DMID, serial: null }), [dev({ providerDeviceId: DMID.toUpperCase(), serial: null })], []);
  check(b.match === 'exact' && b.matchedBy === 'mdm_device_id', 'the MDM device id (EntDMID) matches too', J(b));
  const c = C.decideMatch(ep({ serial: '  pf3abc12 ' }), [dev()], []);
  check(c.match === 'exact' && c.matchedBy === 'serial' && c.serial === 'PF3ABC12', 'the serial matches after cleanSerial (trimmed, upper-cased)', J(c));
  const d = C.decideMatch(ep({ entraDeviceId: ENTRA }), [dev({ id: 'byId', providerDeviceId: ENTRA, serial: 'OTHER999' }), dev({ id: 'bySerial' })], []);
  check(d.match === 'exact' && d.mobileDeviceId === 'byId' && d.matchedBy === 'entra_device_id', 'an identifier wins over the serial', J(d));
  const e = C.decideMatch(ep({ entraDeviceId: ENTRA }), [dev()], []);
  check(e.match === 'exact' && e.matchedBy === 'serial', 'an identifier with no device falls back to the serial', J(e));
}

section('Never the host name, never a placeholder, never another customer');
{
  check(!/hostname|\.name\b/i.test(readFileSync(join(API, 'src', 'mdm-correlation', 'correlation.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/deviceLabel[\s\S]*$/, '')),
    'correlation.ts decides from no host name or name (only deviceLabel, for display, reads a device name)');
  const f = C.decideMatch({ ...ep({ serial: null }), hostname: 'LAPTOP-1', name: 'LAPTOP-1' }, [{ ...dev({ serial: null }), name: 'LAPTOP-1' }], []);
  check(f.match === 'none' && f.reason === 'no_identifier', 'the same host name and device name, with no identifier or serial, is no match', J(f));
  for (const ph of ['To be filled by O.E.M.', 'Default string', '0000000', 'System Serial Number', 'N/A', '123456789']) {
    const g = C.decideMatch(ep({ serial: ph }), [dev({ serial: ph })], []);
    check(g.match === 'none' && g.serial === null, `a placeholder serial "${ph}" never matches`, J(g));
  }
  const h = C.decideMatch(ep(), [dev({ customerId: 'cB' })], []);
  check(h.match === 'none' && h.reason === 'no_device', 'a device of another customer with the same serial is never a candidate', J(h));
  const i = C.decideMatch(ep({ entraDeviceId: ENTRA }), [dev({ customerId: 'cB', providerDeviceId: ENTRA })], []);
  check(i.match === 'none', 'nor with the same Entra id', J(i));
  const j = C.decideMatch(ep({ customerId: null }), [dev()], []);
  check(j.match === 'none' && j.reason === 'no_customer', 'a computer with no customer is never matched', J(j));
  const k = C.decideMatch(ep(), [dev({ enrollmentState: 'unenrolled' })], []);
  check(k.match === 'none', 'an unenrolled device is not a candidate');
  const l = C.decideMatch(ep(), [dev()], [ep({ id: 'other', customerId: 'cB' })]);
  check(l.match === 'exact', 'a computer of another customer with the same serial does not compete', J(l));
}

section('Ambiguous goes to review; a reimage moves the match without a wrong association');
{
  const a = C.decideMatch(ep(), [dev({ id: 'md1' }), dev({ id: 'md2' })], []);
  check(a.match === 'ambiguous' && a.reason === 'several_devices' && a.candidates.length === 2 && a.mobileDeviceId === null, 'two devices with the serial: ambiguous, both candidates, no device chosen', J(a));
  // Reimage: ep2 is the new record, ep1 the old one, both still live.
  const oldRec = ep({ id: 'ep1' }), newRec = ep({ id: 'ep2' });
  const b1 = C.decideMatch(newRec, [dev()], [oldRec]);
  const b2 = C.decideMatch(oldRec, [dev()], [newRec]);
  check(b1.match === 'ambiguous' && b1.reason === 'several_computers' && b1.competingEndpoints === 1 && b1.mobileDeviceId === null
    && b2.match === 'ambiguous' && b2.mobileDeviceId === null, 'while both records are live, neither is linked: both are ambiguous (several_computers)', J([b1, b2]));
  const c = C.decideMatch(newRec, [dev()], [{ ...oldRec, status: 'ARCHIVED' }]);
  check(c.match === 'exact' && c.mobileDeviceId === 'md1', 'once the old record is archived, the new one matches the device', J(c));
  const d = C.decideMatch(ep({ entraDeviceId: ENTRA }), [dev({ providerDeviceId: ENTRA })], [ep({ id: 'clone', entraDeviceId: ENTRA, serial: 'XYZ98765' })]);
  check(d.match === 'ambiguous' && d.reason === 'several_computers', 'two live computers reporting the same Entra id: ambiguous', J(d));
  const many = Array.from({ length: 14 }, (_, n) => dev({ id: `m${String(n).padStart(2, '0')}` }));
  const e = C.decideMatch(ep(), many, []);
  check(e.candidates.length === C.MAX_CANDIDATES && C.MAX_CANDIDATES === 10, 'at most ten candidates are kept (0229 CHECK)');
  check(C.decideMatch(ep(), [dev({ id: 'b' }), dev({ id: 'a' })], []).candidateKey === C.decideMatch(ep(), [dev({ id: 'a' }), dev({ id: 'b' })], []).candidateKey, 'the candidate key does not depend on order');
}

section('Transition: unchanged keeps its row; a person\'s answer stands until the question changes');
{
  const d = C.decideMatch(ep(), [dev({ id: 'md1' }), dev({ id: 'md2' })], []);
  check(C.transition(null, d) === 'replace', 'no row: a row is written');
  check(C.transition({ match: 'ambiguous', mobileDeviceId: null, candidateKey: d.candidateKey, reason: d.reason, review: 'pending' }, d) === 'keep', 'the same ambiguous decision keeps its row');
  check(C.transition({ match: 'exact', mobileDeviceId: 'md1', candidateKey: d.candidateKey, reason: 'confirmed', review: 'confirmed' }, d) === 'keep', 'a confirmed answer stands while the candidates are the same');
  check(C.transition({ match: 'none', mobileDeviceId: null, candidateKey: d.candidateKey, reason: 'dismissed', review: 'dismissed' }, d) === 'keep', 'a dismissed answer stands too');
  const d3 = C.decideMatch(ep(), [dev({ id: 'md1' }), dev({ id: 'md2' }), dev({ id: 'md3' })], []);
  check(C.transition({ match: 'exact', mobileDeviceId: 'md1', candidateKey: d.candidateKey, reason: 'confirmed', review: 'confirmed' }, d3) === 'replace', 'a new candidate reopens it');
  const x = C.decideMatch(ep(), [dev()], []);
  check(C.transition({ match: 'exact', mobileDeviceId: 'md1', candidateKey: d.candidateKey, reason: 'confirmed', review: 'confirmed' }, x) === 'replace', 'an exact automatic decision replaces an answer to a question that no longer exists');
  check(C.transition({ match: 'exact', mobileDeviceId: 'md9', candidateKey: 'md9|', reason: 'serial', review: null }, x) === 'replace', 'a different device replaces the row (the old one is kept as history)');
}

section('Stale shown: the age and the label');
{
  const now = new Date('2026-12-24T12:00:00Z');
  const s1 = C.staleness(new Date('2026-12-23T12:00:00Z'), now, C.IDENTITY_STALE_DAYS);
  const s2 = C.staleness(new Date('2026-12-10T12:00:00Z'), now, C.IDENTITY_STALE_DAYS);
  const s3 = C.staleness(null, now, C.MDM_STALE_DAYS);
  check(s1.ageSeconds === 86400 && s1.stale === false, 'a day-old identity read is current, with its age');
  check(s2.stale === true && s2.ageSeconds === 14 * 86400, 'a fourteen-day-old one is stale');
  check(s3.stale === true && s3.ageSeconds === null, 'never read is stale, with no age');
  check(C.IDENTITY_STALE_DAYS === 3 && C.MDM_STALE_DAYS === 7, 'the thresholds: three days for the daily identity read, seven for an MDM check-in');
  const card = readFileSync(join(ROOT, 'apps', 'web', 'components', 'endpoints', 'workspace', 'mdm-correlation-card.tsx'), 'utf8');
  check(/stale: older than \$\{d\.staleAfterDays\.identity\} days/.test(card) && /data-stale=\{id\.stale \? 'yes' : 'no'\}/.test(card) && /stale \(not current\)/.test(readFileSync(join(ROOT, 'apps', 'web', 'components', 'mobile', 'correlation-ui.tsx'), 'utf8')),
    'the device page says "stale" in words for an old identity read and an old MDM check-in');
}

section('The device\'s reading: unknown is never "not joined" or "not enrolled"');
{
  const r = (dsreg, mdm) => ({ read: true, dsreg: { ran: true, exitCode: 0, azureAdJoined: null, domainJoined: null, workplaceJoined: null, deviceId: null, ...dsreg }, mdm: { state: 'nokey', enrollmentId: null, provider: null, deviceId: null, count: 0, ...mdm } });
  check(C.identityColumns(null) === null && C.identityColumns({ read: false }) === null, 'no identity section (an agent before 0.282): nothing is overwritten');
  check(C.identityColumns(r({ azureAdJoined: true, domainJoined: true, deviceId: ENTRA.toUpperCase() }, {})).entraJoinType === 'hybrid'
    && C.identityColumns(r({ azureAdJoined: true, domainJoined: true, deviceId: ENTRA }, {})).entraDeviceId === ENTRA, 'Entra and domain joined: hybrid, with its device id lower-cased');
  check(C.identityColumns(r({ azureAdJoined: true, domainJoined: false, deviceId: ENTRA }, {})).entraJoinType === 'azure_ad', 'Entra only: azure_ad');
  check(C.identityColumns(r({ azureAdJoined: false, workplaceJoined: true, deviceId: ENTRA }, {})).entraJoinType === 'workplace', 'registered: workplace');
  const n = C.identityColumns(r({ azureAdJoined: false, domainJoined: true, deviceId: ENTRA }, {}));
  check(n.entraJoinType === 'none' && n.entraDeviceId === null, 'not joined: none, and no device id kept even if a line had one');
  check(C.identityColumns(r({ exitCode: 1, azureAdJoined: true }, {})).entraJoinType === 'unknown' && C.identityColumns(r({ ran: false }, {})).entraJoinType === 'unknown'
    && C.identityColumns(r({}, {})).entraJoinType === 'unknown', 'dsregcmd failing, missing, or saying nothing: unknown');
  const e = C.identityColumns(r({}, { state: 'set', enrollmentId: DMID.toUpperCase(), provider: 'MS DM Server', deviceId: DMID }));
  check(e.mdmEnrollmentState === 'enrolled' && e.mdmEnrollmentId === DMID && e.mdmDeviceId === DMID && e.mdmProvider === 'MS DM Server', 'an MDM enrolment: enrolled, its enrolment id, the MDM\'s device id and the provider', J(e));
  check(C.identityColumns(r({}, { state: 'absent', enrollmentId: DMID })).mdmEnrollmentState === 'not_enrolled' && C.identityColumns(r({}, { state: 'absent', enrollmentId: DMID })).mdmEnrollmentId === null
    && C.identityColumns(r({}, { state: 'unreadable' })).mdmEnrollmentState === 'unknown', 'absent or nokey is not enrolled (no ids kept); unreadable is unknown');
  // 0.313 (mdm.endpoint-identity-macos-linux): a Mac's enrolment, from the macOS agent's mdmEnrolled fact.
  check(C.macosIdentityColumns({ mdmEnrolled: 'yes' }).mdmEnrollmentState === 'enrolled' && C.macosIdentityColumns({ mdmEnrolled: 'no' }).mdmEnrollmentState === 'not_enrolled',
    'macOS: "MDM enrollment: Yes" is enrolled, "No" is not enrolled');
  check(C.macosIdentityColumns(null) === null && C.macosIdentityColumns({}) === null && C.macosIdentityColumns({ mdmEnrolled: 'maybe' }) === null && C.macosIdentityColumns({ profilesInstalled: 'yes' }) === null,
    'macOS: no fact (profiles refused or an unknown answer) overwrites nothing; never "not enrolled" from silence');
  const mac = C.macosIdentityColumns({ mdmEnrolled: 'yes' });
  check(mac.mdmEnrollmentId === null && mac.mdmDeviceId === null && mac.mdmProvider === null && !('entraDeviceId' in mac) && !('entraJoinType' in mac),
    'macOS: no identifier is invented (profiles status prints none), and Entra is not touched', J(mac));
  const svcSrc = readFileSync(join(API, 'src', 'mdm-correlation', 'mdm-correlation.service.ts'), 'utf8');
  check(/if \(assessedPlatform\(ep\?\.platform\) !== 'macos'\) return;/.test(svcSrc) && /macosIdentityColumns\(parsePosixFacts\('macos', security\)\)/.test(svcSrc)
    && /await this\.mdmCorrelation\?\.recordMacosEnrolment\(endpointId, security, completedAt\);/.test(readFileSync(join(API, 'src', 'endpoint-inventory', 'endpoint-inventory.service.ts'), 'utf8')),
    'macOS: recorded only for a Mac, from the closed fact parser, after the inventory is judged');
  // The sanitiser, closed.
  const s = cat.sanitizeIdentity({ read: true, dsreg: { ran: true, exitCode: 0, azureAdJoined: true, domainJoined: 'YES', workplaceJoined: false, deviceId: 'not-a-guid', tenantId: 'aaaa', userEmail: 'a@b.c' },
    mdm: { state: 'set', enrollmentId: DMID, provider: 'MS DM Server; drop', deviceId: DMID, upn: 'a@b.c', discoveryUrl: 'https://x' }, extra: 1 });
  check(s.dsreg.deviceId === null && s.dsreg.domainJoined === null && s.mdm.provider === null && !/tenant|Email|upn|discovery|extra|a@b\.c/i.test(J(s)),
    'the sanitiser keeps only its fields, in their shapes: no tenant, user, UPN or URL survives', J(s));
  const base = cat.sanitizeResult('security_baseline', {});
  check(base && base.identity && base.identity.read === false, 'a baseline with no identity section says read: false');
}

section('P29 (proposed, NOT AGREED): only behind P19\'s double opt-in');
{
  check(pf.PROPOSED_FEATURES.includes('device_identity_v1'), 'device_identity_v1 is a proposed feature (off unless switched on)');
  check(pf.proposedFeatureActive('device_identity_v1', { features: ['device_identity_v1'] }, {}) === false
    && pf.proposedFeatureActive('device_identity_v1', { features: [] }, { CLIENTST0R_PROPOSED_FEATURES: 'device_identity_v1' }) === false
    && pf.proposedFeatureActive('device_identity_v1', { features: ['device_identity_v1'] }, { CLIENTST0R_PROPOSED_FEATURES: 'device_identity_v1' }) === true,
    'active only with the switch AND the peer\'s list');
  delete process.env.CLIENTST0R_PROPOSED_FEATURES;
  const t0 = Date.now();
  const off = await di.deviceIdentityOffered({ id: 'p', capabilitiesUrl: 'https://192.0.2.1/capabilities' });
  check(off === false && Date.now() - t0 < 500, 'with the switch off, the summary carries no identity and the peer is not asked');
  const g = di.deviceIdentityFor({ serial: 'To be filled by O.E.M.', manufacturer: 'Dell Inc.', model: 'Latitude 5440', entraDeviceId: ENTRA, entraJoinType: 'hybrid', mdmEnrollmentState: 'enrolled', mdmEnrollmentId: DMID, identityReadAt: new Date('2026-12-24T00:00:00Z') });
  check(g.serial === null && g.serial_quality === 'placeholder' && g.entra_join === 'hybrid' && g.mdm_enrolment === 'enrolled' && g.hardware_hash === null && g.observed_at === '2026-12-24T00:00:00.000Z'
    && J(Object.keys(g).sort()) === J(['entra_device_id', 'entra_join', 'hardware_hash', 'manufacturer', 'mdm_enrolment', 'mdm_enrolment_id', 'model', 'observed_at', 'serial', 'serial_quality']),
    'the group is exactly P29\'s fields; a placeholder serial is sent as null with serial_quality placeholder', J(g));
  check(di.deviceIdentityFor({ serial: null, manufacturer: null, model: null, entraDeviceId: null, entraJoinType: null, mdmEnrollmentState: null, mdmEnrollmentId: null, identityReadAt: null }).entra_join === 'unknown', 'never read: unknown, not none');
  const ct = readFileSync(join(API, 'src', 'integration', 'contract.ts'), 'utf8');
  check(/export const CONTRACT_REVISION = 3;|CONTRACT_REVISION = 3\b/.test(ct) || !/CONTRACT_REVISION = [0-24-9]/.test(ct), 'the contract revision does not move');
  check(!/device_identity_v1/.test((ct.match(/PEER_CAPABILITIES = \[[^\]]*\]/) ?? [''])[0]), 'rem0te does not advertise it');
}

section('Retirement keeps history');
{
  const sql = readFileSync(join(API, 'prisma', 'migrations', '0229_mdm_endpoint_correlation', 'migration.sql'), 'utf8');
  const code = sql.replace(/^--.*$/gm, '');
  check(/CREATE TRIGGER "EndpointMdmLink_history" BEFORE UPDATE OR DELETE ON "EndpointMdmLink"/.test(sql) && /IF pg_trigger_depth\(\) <= 1 THEN/.test(sql)
    && /IF OLD\."current" AND \(to_jsonb\(NEW\) - 'current' - 'endedAt' - 'endedReason' - 'evaluatedAt'\) = \(to_jsonb\(OLD\) - 'current' - 'endedAt' - 'endedReason' - 'evaluatedAt'\) THEN/.test(sql),
    'the database refuses any change but ending the current row (or moving its evaluatedAt), and any delete but a cascade');
  check(!/REFERENCES "Endpoint"|REFERENCES "MobileDevice"/.test(code) && /REFERENCES "Customer"\("id"\) ON DELETE CASCADE/.test(code), 'no foreign key to the computer or the device, so deleting either erases nothing; only the customer\'s removal does');
  check(/CREATE UNIQUE INDEX "EndpointMdmLink_one_current" ON "EndpointMdmLink"\("endpointId"\) WHERE "current";/.test(sql), 'one current row per computer');
  check(!/\bDELETE FROM\b|\bUPDATE "(?!EndpointMdmLink")/.test(code), '0229 deletes and rewrites no existing row');
  const svc = readFileSync(join(API, 'src', 'mdm-correlation', 'mdm-correlation.service.ts'), 'utf8');
  check(!/endpointMdmLink\.(delete|deleteMany)\(/.test(svc) && /await this\.end\(now, 'endpoint_retired'\);/.test(svc), 'the service never deletes a row; archiving ends the current one as endpoint_retired');
  const eps = readFileSync(join(API, 'src', 'endpoints', 'endpoints.service.ts'), 'utf8');
  check(/await this\.mdmCorrelation\?\.reconcile\(id\);\n {4}return (?:stripEndpointCredentials\(endpoint\)|endpoint);/.test(eps), 'archiving and restoring a computer reconcile its match');
}

section('The agent: one more fixed process line, read only');
{
  const signed = w.buildSignedWindowsScript('0.282.0');
  check(w.PALETTE_EXEC_LINES.length === 2 && w.PALETTE_EXEC_LINES[1] === "$dsLines = @(& $dsreg '/status' | Select-Object -First 200)", 'the call operator is allowed on two fixed lines: w32tm and dsregcmd /status');
  const refuses = (label, from, to) => {
    const i = signed.indexOf(from);
    if (i < 0) { check(false, `fixture for "${label}" not found`, from); return; }
    let threw = null;
    try { w.assertPaletteBlockSafe(signed.slice(0, i) + to + signed.slice(i + from.length)); } catch (e) { threw = String(e.message); }
    check(!!threw, `the palette guard refuses ${label}`, 'it accepted the mutated script');
  };
  refuses('dsregcmd from a relative path', "$dsreg = Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe'", "$dsreg = 'dsregcmd.exe'");
  refuses('dsregcmd with another argument (/leave)', "& $dsreg '/status'", "& $dsreg '/leave'");
  refuses('dsregcmd run twice', "$dsLines = @(& $dsreg '/status' | Select-Object -First 200)", "$dsLines = @(& $dsreg '/status' | Select-Object -First 200); $x = @(& $dsreg '/status' | Select-Object -First 200)");
  refuses('a third process', '$ds = @{ ran = $false;', "$q = & 'sc.exe' 'stop' 'x'; $ds = @{ ran = $false;");
  const fn = /function Get-Rem0tePalIdentity \{([\s\S]*?)\n\}/.exec(signed)?.[1] ?? '';
  check(fn.length > 500 && !/\bcatch\s*\{\s*\}/i.test(fn), 'the identity reader handles every failed probe explicitly');
  check(fn.length > 500 && !/UPN|DiscoveryServiceFullURL|TenantId|UserEmail|Get-Rem0tePalPresent|Set-|Remove-|New-Item|Write-|Out-/.test(fn)
    && (fn.match(/Get-ItemProperty/g) ?? []).length === 2 && /-Name 'ProviderID'/.test(fn) && /-Name 'EntDMID'/.test(fn),
    'the function reads two named values (ProviderID, EntDMID) and nothing else; never the UPN, the discovery address or the tenant');
  check((signed.match(/Get-Rem0tePalEnrolment\b/g) ?? []).length === 2, '§139\'s presence-only enrolment read is unchanged and called once');

  const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
  if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) {
    console.log('  (pwsh not found: the PowerShell is NOT parsed or executed here — NOT RUN)');
  } else {
    const dir = mkdtempSync(join(tmpdir(), 'mdmcorr-'));
    try {
      writeFileSync(join(dir, 'signed.ps1'), signed);
      writeFileSync(join(dir, 'parse.ps1'), `$t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($args[0], [ref]$t, [ref]$e) | Out-Null; if ($e.Count) { Write-Output ($e[0].Message + ' @ line ' + $e[0].Extent.StartLineNumber); exit 1 }; exit 0`);
      const pr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'parse.ps1'), join(dir, 'signed.ps1')], { encoding: 'utf8' });
      check(pr.status === 0, 'pwsh: the signed installer (with the identity read) parses with no errors', pr.stdout + pr.stderr);
      const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
      const grab = (name) => (new RegExp(`\\nfunction ${name}(?:\\([^)]*\\))? \\{[\\s\\S]*?\\n\\}`).exec(hb) ?? [''])[0];
      const fns = ['Get-Rem0tePalText', 'Get-Rem0tePalMatch', 'Get-Rem0tePalPresent', 'Get-Rem0tePalIdentity'].map(grab).join('\n');
      const world = (dsOut, exit, reg) => `
$ErrorActionPreference = 'Continue'
$calls = [System.Collections.ArrayList]::new()
function dsregcmd.exe { [void]$calls.Add('dsregcmd ' + ($args -join ' ')); $global:LASTEXITCODE = ${exit}; ${dsOut} }
function Join-Path { param($Path, $ChildPath) return $ChildPath }
$reg = ${reg}
function Test-Path { param($LiteralPath, $PathType) if ($LiteralPath -eq 'dsregcmd.exe') { return ${dsOut === 'MISSING' ? '$false' : '$true'} } return $reg.ContainsKey($LiteralPath) }
function Get-ChildItem { param($LiteralPath, $ErrorAction) @($reg.Keys | Where-Object { $_ -like ($LiteralPath + '\\*') -and ($_.Substring($LiteralPath.Length + 1) -notmatch '\\\\') } | ForEach-Object { [pscustomobject]@{ PSChildName = $_.Substring($LiteralPath.Length + 1) } }) }
function Get-ItemProperty { param($LiteralPath, $Name, $ErrorAction) [void]$calls.Add('read ' + $LiteralPath + ' ' + $Name); if (-not $reg.ContainsKey($LiteralPath)) { throw 'nokey' }; $h = $reg[$LiteralPath]; if ($Name) { if (-not $h.ContainsKey($Name)) { throw 'absent' }; return [pscustomobject]@{ $Name = $h[$Name] } }; return [pscustomobject]$h }
${fns}
$r = Get-Rem0tePalIdentity
@{ r = $r; calls = @($calls) } | ConvertTo-Json -Depth 6 -Compress
`;
      const run = (name, script) => {
        writeFileSync(join(dir, `${name}.ps1`), script);
        const rr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, `${name}.ps1`)], { encoding: 'utf8', timeout: 120_000 });
        try { return JSON.parse(rr.stdout.trim().split('\n').pop()); } catch { console.log(rr.stdout, rr.stderr); return null; }
      };
      const E = 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments';
      const G1 = 'AAAAAAAA-1111-4222-8333-444444444444', G0 = 'BBBBBBBB-1111-4222-8333-444444444444';
      const dsLines = `@('+----------------------------------------------------------------------+', '| Device State |', '             AzureAdJoined : YES', '          EnterpriseJoined : NO', '              DomainJoined : YES', '                DomainName : CORP', '                  DeviceId : ${ENTRA.toUpperCase()}', '                Thumbprint : 0123456789ABCDEF', '                  TenantId : 99999999-aaaa-bbbb-cccc-dddddddddddd', '                TenantName : Contoso Secret', '           WorkplaceJoined : NO', '                 UserEmail : alice@contoso.example', '                  DeviceId : 22222222-2222-2222-2222-222222222222')`;
      const regHybrid = `@{ '${E}' = @{}; '${E}\\${G0}' = @{ UPN = 'alice@contoso.example' }; '${E}\\${G1}' = @{ DiscoveryServiceFullURL = 'https://enrollment.manage.microsoft.example/x'; ProviderID = 'MS DM Server'; UPN = 'alice@contoso.example' }; '${E}\\${G1}\\DMClient\\MS DM Server' = @{ EntDMID = '${DMID}' }; '${E}\\Context' = @{} }`;
      const a = run('hybrid', world(dsLines, 0, regHybrid));
      check(a && a.r.read === true && a.r.dsreg.azureAdJoined === true && a.r.dsreg.domainJoined === true && a.r.dsreg.workplaceJoined === false && a.r.dsreg.deviceId === ENTRA.toUpperCase(),
        'pwsh: dsregcmd parsed: Entra and domain joined, the first DeviceId', J(a?.r?.dsreg));
      check(a && a.r.mdm.state === 'set' && a.r.mdm.enrollmentId === G1 && a.r.mdm.provider === 'MS DM Server' && a.r.mdm.deviceId === DMID && a.r.mdm.count === 1,
        'pwsh: the MDM enrolment: its key, provider and EntDMID; an enrolment with no ProviderID is skipped', J(a?.r?.mdm));
      check(a && !/Contoso|alice|TenantId|99999999|enrollment\.manage|Thumbprint/i.test(J(a.r)), 'pwsh: no tenant, user, UPN, URL or thumbprint in the result');
      check(a && a.calls.filter((c) => c.startsWith('dsregcmd')).every((c) => c === 'dsregcmd /status') && a.calls.filter((c) => c.startsWith('read ')).every((c) => / (ProviderID|EntDMID)$/.test(c)),
        'pwsh: dsregcmd is run as /status only, and only ProviderID and EntDMID are read by name', J(a?.calls));
      const sane = cat.sanitizeIdentity(a.r);
      const cols = C.identityColumns(sane);
      check(cols && cols.entraJoinType === 'hybrid' && cols.entraDeviceId === ENTRA && cols.mdmEnrollmentState === 'enrolled' && cols.mdmDeviceId === DMID && cols.mdmEnrollmentId === G1.toLowerCase(),
        'pwsh → server: sanitised and turned into the inventory columns', J(cols));
      const b = run('nojoin', world(`@('AzureAdJoined : NO', 'DomainJoined : NO', 'WorkplaceJoined : NO')`, 0, `@{}`));
      const bc = b && C.identityColumns(cat.sanitizeIdentity(b.r));
      check(bc && bc.entraJoinType === 'none' && bc.mdmEnrollmentState === 'not_enrolled' && bc.entraDeviceId === null, 'pwsh: a workgroup computer with no enrolments: none and not enrolled', J(b?.r));
      const c = run('fail', world(`@('Error: 0x80070005')`, 5, `@{ '${E}' = @{} }`));
      const cc = c && C.identityColumns(cat.sanitizeIdentity(c.r));
      check(cc && cc.entraJoinType === 'unknown' && cc.mdmEnrollmentState === 'not_enrolled', 'pwsh: dsregcmd failing is unknown, never "not joined"', J(c?.r));
      const interrupted = run('interrupted', world(`'AzureAdJoined : YES'; throw 'interrupted'`, 0, regHybrid));
      check(interrupted && interrupted.r.dsreg.ran === false && interrupted.r.dsreg.exitCode === null
        && interrupted.r.dsreg.azureAdJoined === null && interrupted.r.mdm.deviceId === DMID,
        'pwsh: discard partial join output on error and still read the enrollment', J(interrupted?.r));
      const d = run('missing', world('MISSING', 0, `@{}`));
      check(d && d.r.dsreg.ran === false && !d.calls.some((x) => x.startsWith('dsregcmd')), 'pwsh: no dsregcmd.exe in System32: nothing run, unknown', J(d));
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);

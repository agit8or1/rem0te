#!/usr/bin/env node
/**
 * Local administrator passwords (0.268, §271, sec.local-admin-passwords):
 * windows.localadmin.rotate@1, the portal half.
 *
 *   - the catalog entry: high impact, one device, not from the Actions tab,
 *     not offered to ClientSt0r, never direct (validatePlanAction refuses a
 *     direct plan and one approver), no rollback, safe to repeat, the agent's
 *     same flags;
 *   - the closed parameters take what the agent's Go parser takes and refuse
 *     the same hostile values; the account pattern, lengths and character
 *     sets are the agent's, character for character;
 *   - the escrow: the shared vector sealed by the agent's Go code opens here,
 *     bound to its job, device, account and key; tampering, another key or
 *     other associated data does not open; a commitment that does not match
 *     is refused; a new key's id is its own;
 *   - the device's result: strict, so a result carrying a password field is
 *     refused; the signed statement may name the escrow's hash and
 *     commitment, never the ciphertext;
 *   - the refusal words cover every reason the agent gives;
 *   - localadmin.reveal and localadmin.manage are confirm keys, off by
 *     default; computers:local_admin_reveal exists, is not a Business User
 *     default and no technician preset yields it;
 *   - when a rotation is due, the policy's closed values, and the LAPS
 *     reading from a security check (unknown is never "not configured").
 *
 * No database, no signer, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const esc = require(path.join(dist, 'local-admin/escrow.js'));
const la = require(path.join(dist, 'local-admin/local-admin.js'));
const dr = require(path.join(dist, 'actions/device-result.js'));
const confirm = require(path.join(dist, 'security-controls/confirm-catalog.js'));
const caps = require(path.join(dist, 'rbac/capabilities.js'));
const presets = require(path.join(dist, 'security-controls/presets.js'));
const goSrc = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/localadmin.go'), 'utf8');
const goCat = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/catalog.go'), 'utf8');
const vector = JSON.parse(readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/testdata/laps-escrow-vector.json'), 'utf8'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const heartbeatSource = readFileSync(path.join(ROOT, 'apps/api/src/public/windows-script.ts'), 'utf8');
check(heartbeatSource.includes('function Get-Rem0tePalLapsPolicy {') && heartbeatSource.includes('laps = (Get-Rem0tePalLapsPolicy)'),
  'the shared Windows heartbeat calls the LAPS policy reader');
check(heartbeatSource.includes("AppLocker event XML could not be read.") && /evRead = \\\$false\s+\\\$evErr = 'AppLocker event XML could not be read\.'\s+continue/.test(heartbeatSource),
  'unreadable AppLocker XML leaves the event scan incomplete');
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);

const A = cat.LOCAL_ADMIN_ROTATE;
const key = esc.newEscrowKey();
const good = { account: 'rem0te-admin', create: false, length: 20, charset: 'alnum_symbols', escrowKey: key.publicKey, escrowKid: key.kid };

section('The catalog entry');
{
  check(cat.CATALOG.includes(A) && cat.catalogEntry('windows.localadmin.rotate', 1) === A, 'windows.localadmin.rotate@1 is in the catalog');
  const ids = cat.CATALOG.map((a) => a.id);
  check(ids.indexOf('windows.localadmin.rotate') === ids.indexOf('windows.storage.removable') + 1 && ids.indexOf('windows.storage.removable') === ids.indexOf('windows.update.uninstall') + 1 && ids.indexOf('windows.localadmin.rotate') < ids.indexOf('linux.health.check'), 'after windows.update.uninstall and (0.267) windows.storage.removable, before the Linux actions (the agent\'s order)', ids.join(','));
  check(A.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && A.maxTargets === 1 && A.direct === false && A.integration === false, 'high impact on a workstation, one device, not from the Actions tab, not offered to ClientSt0r');
  check(A.neverDirect === true && !A.destructive, 'never direct, and no destructive banner (that stays windows.agent.remove\'s)');
  check(A.rollback.kind === 'none' && A.repeat.safe === true, 'no rollback (the old password is not kept), safe to repeat');
  check(A.warnings.some((w) => /never fights Windows LAPS/.test(w)) && A.warnings.includes(cat.LOCAL_ADMIN_UNPROVEN) && /has not yet rotated a password on a managed Windows computer/.test(cat.LOCAL_ADMIN_UNPROVEN), 'its warnings say it never fights Windows LAPS and that it has not run on a managed Windows computer');
  check(/ID: "windows\.localadmin\.rotate", Version: 1, MaxTargets: 1,/.test(goCat) && /Precheck:\s+localAdminPrecheck,/.test(goCat) && /Repeatable:\s+true,\n\t},\n\t\{\n\t\t\/\/ The Linux management worker's first action/.test(goCat), 'the agent\'s catalog has it, one target, its precheck, repeatable');
}

section('The closed parameters');
{
  check(A.params.safeParse(good).success, 'the policy\'s parameters are accepted');
  const bad = [
    ['an extra key', { ...good, command: 'net user' }], ['create missing', (() => { const p = { ...good }; delete p.create; return p; })()],
    ['a domain account', { ...good, account: 'DOMAIN\\admin' }], ['a trailing dot', { ...good, account: 'admin.' }], ['Guest', { ...good, account: 'Guest' }],
    ['krbtgt', { ...good, account: 'krbtgt' }], ['21 characters', { ...good, account: 'a-name-much-too-long-x' }], ['a digit first', { ...good, account: '1admin' }],
    ['a space', { ...good, account: 'ad min' }], ['create as a string', { ...good, create: 'true' }], ['length 15', { ...good, length: 15 }], ['length 20.5', { ...good, length: 20.5 }],
    ['length as a string', { ...good, length: '20' }], ['another charset', { ...good, charset: 'any' }], ['a key id that is not the key\'s', { ...good, escrowKid: '0'.repeat(16) }],
    ['a padded key', { ...good, escrowKey: `${good.escrowKey}=` }], ['a short key', { ...good, escrowKey: 'AAAA' }], ['a password', { ...good, password: 'Secret#123456789' }],
  ];
  for (const [what, p] of bad) check(!A.params.safeParse(p).success, `refused: ${what}`);
  const goRe = goSrc.match(/LocalAdminAccountRE = regexp\.MustCompile\(`([^`]+)`\)/)?.[1];
  check(goRe === cat.LOCAL_ADMIN_ACCOUNT_RE.source, 'the account pattern is the agent\'s, character for character', `${goRe} vs ${cat.LOCAL_ADMIN_ACCOUNT_RE.source}`);
  check(/LocalAdminLengths = \[\]int\{16, 20, 24, 32\}/.test(goSrc) && JSON.stringify(cat.LOCAL_ADMIN_LENGTHS) === '[16,20,24,32]', 'the lengths are the agent\'s');
  check(/LocalAdminCharsets = \[\]string\{"alnum", "alnum_symbols"\}/.test(goSrc) && JSON.stringify(cat.LOCAL_ADMIN_CHARSETS) === '["alnum","alnum_symbols"]', 'the character sets are the agent\'s');
  const goReserved = goSrc.match(/reservedAccounts = map\[string\]bool\{([^}]+)\}/)?.[1].match(/"([a-z]+)"/g)?.map((s) => s.slice(1, -1));
  check(JSON.stringify(goReserved) === JSON.stringify(cat.LOCAL_ADMIN_RESERVED), 'the reserved accounts are the agent\'s', JSON.stringify(goReserved));
}

section('validatePlanAction: never direct, two approvers');
{
  const plan = (policy, params = good) => ({
    schema: cat.PLAN_SCHEMA, jobId: 'a'.repeat(32), action: { id: A.id, version: 1 }, artifact: { target: 'windows/rem0te-agent.exe', sha256: 'b'.repeat(64) }, params,
    targets: [{ endpointId: 'ep1', businessId: 'biz1', businessName: 'Acme', hostname: 'PC', deviceClass: 'WORKSTATION', rustdeskId: '123456789', deviceSecretSha256: 'c'.repeat(64) }],
    requestedBy: { userId: 'u1', name: 'Dana', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'rotate',
    policy, window: { notBefore: new Date().toISOString(), notAfter: new Date(Date.now() + 3600_000).toISOString() }, createdAt: new Date().toISOString(), approvers: [], signedAt: null,
  });
  check(cat.validatePlanAction(plan({ risk: 'high', approvalsRequired: 2, customerSignoff: false })).ok === true, 'two approvers, signed: valid');
  const d = cat.validatePlanAction(plan({ risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' }));
  check(d.ok === false && d.reason === 'direct_not_allowed', 'a direct plan → direct_not_allowed', JSON.stringify(d));
  const one = cat.validatePlanAction(plan({ risk: 'high', approvalsRequired: 1, customerSignoff: false }));
  check(one.ok === false && one.reason === 'too_few_approvals_required', 'one approver → too_few_approvals_required', JSON.stringify(one));
  const p = cat.validatePlanAction(plan({ risk: 'high', approvalsRequired: 2, customerSignoff: false }, { ...good, account: 'Guest' }));
  check(p.ok === false && p.reason === 'params_not_allowed', 'a reserved account → params_not_allowed');
  const low = cat.validatePlanAction(plan({ risk: 'low', approvalsRequired: 1, customerSignoff: false }));
  check(low.ok === false && low.reason === 'risk_mismatch', 'stated as low risk → risk_mismatch');
}

section('The escrow: the agent\'s vector opens here, and nothing else does');
{
  const seed = createHash('sha256').update(vector.seedLabel).digest();
  const { publicKey } = (() => {
    // The X25519 public key for the seed, through Node's own key import.
    const priv = require('node:crypto').createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
    return { publicKey: require('node:crypto').createPublicKey(priv).export({ format: 'jwk' }).x };
  })();
  const kp = { publicKey, privateKey: seed.toString('base64url') };
  check(esc.escrowKid(Buffer.from(publicKey, 'base64url')) === vector.kid, 'the vector\'s key id is its key\'s, computed the same way');
  const parsed = esc.EscrowEnvelope.safeParse(vector.escrow);
  check(parsed.success, 'the agent\'s envelope passes the portal\'s strict schema', JSON.stringify(parsed.error?.issues));
  const aad = esc.escrowAad(vector.jobId, vector.endpointId, vector.account, vector.kid);
  const pw = esc.openEscrow(vector.escrow, kp, aad);
  check(pw?.toString('utf8') === vector.expected, 'it opens to the password the agent sealed');
  for (const [what, a] of [['another job', esc.escrowAad(`f${vector.jobId.slice(1)}`, vector.endpointId, vector.account, vector.kid)], ['another device', esc.escrowAad(vector.jobId, 'ep-other', vector.account, vector.kid)], ['another account', esc.escrowAad(vector.jobId, vector.endpointId, 'other', vector.kid)]]) {
    check(esc.openEscrow(vector.escrow, kp, a) === null, `bound: it does not open for ${what}`);
  }
  const other = esc.newEscrowKey();
  check(esc.openEscrow(vector.escrow, other, aad) === null, 'another key does not open it');
  const ct = Buffer.from(vector.escrow.ct, 'base64url'); ct[0] ^= 1;
  check(esc.openEscrow({ ...vector.escrow, ct: ct.toString('base64url') }, kp, aad) === null, 'a tampered ciphertext does not open');
  check(esc.openEscrow({ ...vector.escrow, commitment: '0'.repeat(64) }, kp, aad) === null, 'a commitment that does not match is refused');
  check(esc.ciphertextSha256(vector.escrow) === createHash('sha256').update(Buffer.from(vector.escrow.ct, 'base64url')).digest('hex'), 'the ciphertext hash is SHA-256 of its bytes');
  const k2 = esc.newEscrowKey();
  check(/^[0-9a-f]{16}$/.test(k2.kid) && k2.kid === esc.escrowKid(Buffer.from(k2.publicKey, 'base64url')) && k2.publicKey.length === 43 && k2.privateKey !== k2.publicKey, 'a new key: 32 raw bytes each, its id its own');
  check(goSrc.includes('EscrowInfo   = "rem0te-laps-escrow-v1"') && esc.ESCROW_INFO === 'rem0te-laps-escrow-v1' && goSrc.includes('CommitPrefix = "rem0te-laps-commit-v1\\n"') && esc.COMMIT_PREFIX === 'rem0te-laps-commit-v1\n', 'the domain-separation labels are the agent\'s');
  // Sanity: the generator Node would use is X25519.
  check(generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).crv === 'X25519', 'X25519 keys');
}

section('The device\'s result and signed statement');
{
  const result = { laps: { windowsLaps: 'not_configured', legacyLaps: 'not_configured' }, account: 'rem0te-admin', existed: true, created: false, disabled: false, builtIn: false, set: true, check: 'verified', escrow: vector.escrow };
  check(la.LocalAdminAgentResult.safeParse(result).success, 'a result as the agent writes it is accepted');
  check(!la.LocalAdminAgentResult.safeParse({ ...result, password: 'Secret#123' }).success, 'a result carrying a password field is refused (strict)');
  check(!la.LocalAdminAgentResult.safeParse({ ...result, escrow: { ...vector.escrow, plaintext: 'x' } }).success, 'an escrow with any extra field is refused');
  check(la.LocalAdminAgentResult.safeParse({ ...result, laps: { windowsLaps: 'configured', source: 'gpo', backupDirectory: 'active_directory', legacyLaps: 'not_configured' }, set: false, escrow: undefined }).success, 'a Windows LAPS refusal (no escrow) is accepted');
  const st = { schema: dr.RESULT_STATEMENT_SCHEMA, jobId: 'a'.repeat(32), planSha256: 'b'.repeat(64), rustdeskId: '123456789', deviceSecretSha256: 'c'.repeat(64), outcome: 'succeeded', completedAt: new Date().toISOString(),
    localAdmin: { account: 'rem0te-admin', kid: vector.kid, ciphertextSha256: esc.ciphertextSha256(vector.escrow), commitment: vector.escrow.commitment } };
  check(dr.ResultStatement.safeParse(st).success, 'the signed statement may name the escrow\'s hash and commitment');
  check(!dr.ResultStatement.safeParse({ ...st, localAdmin: { ...st.localAdmin, ct: vector.escrow.ct } }).success, 'never the ciphertext');
}

section('Refusal words cover every reason the agent gives');
{
  const reasons = new Set([...goSrc.matchAll(/refuse\("([a-z_]+)"/g)].map((m) => m[1]).concat([...goSrc.matchAll(/Reason(?:, r\.Detail)? = "[a-z]+", "([a-z_]+)"/g)].map((m) => m[1])).concat([...goSrc.matchAll(/return "([a-z_]+)", "/g)].map((m) => m[1])));
  reasons.delete('params_not_allowed');
  const missing = [...reasons].filter((r) => !cat.LOCAL_ADMIN_REFUSALS[r]);
  check(reasons.size >= 15 && missing.length === 0, `every reason in localadmin.go has words (${reasons.size})`, missing.join(', '));
}

section('Confirm keys, the capability and presets');
{
  const keys = Object.fromEntries(confirm.CONFIRM_CATALOG.map((c) => [c.key, c]));
  check(keys['localadmin.reveal']?.default === 'off' && keys['localadmin.manage']?.default === 'off', 'localadmin.reveal and localadmin.manage are confirm keys, off by default (the owner decides otherwise)');
  check(caps.CAP.COMPUTERS_LOCAL_ADMIN_REVEAL === 'computers:local_admin_reveal' && caps.ALL_BUSINESS_CAPABILITIES.includes('computers:local_admin_reveal'), 'computers:local_admin_reveal is a business capability');
  check(!caps.DEFAULT_BUSINESS_USER_CAPABILITIES.includes('computers:local_admin_reveal'), 'not a Business User default');
  const tiers = Object.values(presets.BUILT_IN_PRESETS ?? {});
  check(tiers.length >= 3 && tiers.every((t) => !presets.presetCapabilities(t.policy ?? t).includes('computers:local_admin_reveal')), 'no technician preset yields it', `${tiers.length} presets`);
  check(caps.CAPABILITY_GROUPS.some((g) => g.items.some((i) => i.key === 'computers:local_admin_reveal' && /Not a default/.test(i.description))), 'a Business Owner sees it as a checkbox, said to be no default');
}

section('Policy values, when a rotation is due, and the LAPS reading');
{
  check(la.LocalAdminPolicyDto.safeParse(la.DEFAULT_POLICY).success && la.DEFAULT_POLICY.enabled === false, 'the default policy is valid and off');
  for (const [what, over] of [['21 days', { rotationDays: 21 }], ['length 18', { passwordLength: 18 }], ['2 hours', { revealRotationHours: 2 }], ['a domain account', { accountName: 'CORP\\admin' }], ['an extra key', { password: 'x' }]]) {
    check(!la.LocalAdminPolicyDto.safeParse({ ...la.DEFAULT_POLICY, ...over }).success, `policy refuses ${what}`);
  }
  const now = new Date('2026-12-22T12:00:00Z');
  const p = { enabled: true, rotationDays: 30 };
  check(la.rotationDue({ ...p, enabled: false }, { confirmedAt: new Date('2026-01-01'), revealRotationDueAt: new Date('2026-01-01') }, now) === null, 'off: never due');
  check(la.rotationDue(p, { confirmedAt: new Date(now.getTime() - 31 * 86400_000), revealRotationDueAt: null }, now) === 'interval', 'older than the interval: due');
  check(la.rotationDue(p, { confirmedAt: new Date(now.getTime() - 29 * 86400_000), revealRotationDueAt: null }, now) === null, 'younger: not due');
  check(la.rotationDue(p, { confirmedAt: null, revealRotationDueAt: null }, now) === null, 'nothing escrowed: not scheduled (the first rotation is a person\'s request)');
  check(la.rotationDue(p, { confirmedAt: now, revealRotationDueAt: new Date(now.getTime() - 1) }, now) === 'after_reveal', 'a reveal\'s rotation due: due');
  check(la.rotationDue(p, { confirmedAt: now, revealRotationDueAt: new Date(now.getTime() + 60_000) }, now) === null, 'a reveal\'s rotation not yet due');
  const r = (vals) => ({ laps: { reported: true, values: { cspBackupDirectory: { state: 'nokey', value: null }, gpoBackupDirectory: { state: 'nokey', value: null }, localBackupDirectory: { state: 'nokey', value: null }, legacyAdmPwdEnabled: { state: 'nokey', value: null }, ...vals } } });
  check(la.lapsFromBaseline({}) === null && la.lapsFromBaseline({ laps: { reported: false } }) === null, 'an agent before 0.268 sent nothing: null, never "not configured"');
  check(la.lapsFromBaseline(r({}))?.windowsLaps === 'not_configured', 'no root: not configured');
  const ad = la.lapsFromBaseline(r({ gpoBackupDirectory: { state: 'set', value: 2 } }));
  check(ad?.windowsLaps === 'configured' && ad.source === 'gpo' && ad.backupDirectory === 'active_directory' && la.lapsWords(ad).state === 'windows_laps', 'Group Policy to Active Directory: Windows LAPS manages it');
  const csp = la.lapsFromBaseline(r({ cspBackupDirectory: { state: 'set', value: 0 }, gpoBackupDirectory: { state: 'set', value: 1 } }));
  check(csp?.windowsLaps === 'disabled' && csp.source === 'csp', 'the CSP root wins over Group Policy (Windows\' order)');
  check(la.lapsFromBaseline(r({ localBackupDirectory: { state: 'unreadable', value: null } }))?.windowsLaps === 'unknown', 'an unreadable root: unknown');
  check(la.lapsFromBaseline(r({ cspBackupDirectory: { state: 'set', value: 7 } }))?.windowsLaps === 'unknown', 'a value outside 0-2: unknown');
  check(la.lapsWords(la.lapsFromBaseline(r({ legacyAdmPwdEnabled: { state: 'set', value: 1 } }))).state === 'legacy_laps', 'AdmPwdEnabled 1: legacy LAPS manages it');
  check(la.lapsWords(null).state === 'unknown' && /unknown/.test(la.lapsWords(null).words), 'not read: unknown, said in words');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

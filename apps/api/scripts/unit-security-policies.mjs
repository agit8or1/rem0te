#!/usr/bin/env node
// Tests for security policies in audit mode (0.127, sec.policy-engine, §120),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-policies.mjs
//
// Pure: policies.ts takes `now` and every time as epoch milliseconds.
// Covered: a revision is checked strictly (only settable catalog controls,
// closed values, no unknown field, no duplicate, nothing repaired) and put in
// catalog order, so the same choices have the same digest; the widened
// precedence (device > group > device type > OS > site > customer > global)
// keeps the 0.35 order exactly; assignments apply only inside their business
// and to the OS and device type they name; an exclusion removes a policy;
// the most specific assignment wins, agreements at one level are named, and
// two different values at the same level are a conflict that is never
// resolved, in every input order; compliance is a current pass only
// (unknown, stale, not applicable, excepted and another platform never
// compliant); the device roll-up; both templates parse; the module's
// purity; and migration 0118's lists agree with the module. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const P = dist('security-center', 'policies.js');
const T = dist('security-center', 'policy-templates.js');
const K = dist('security-center', 'controls.js');
const G = dist('group-policy', 'precedence.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const perms = (a) => (a.length <= 1 ? [a] : a.flatMap((x, i) => perms([...a.slice(0, i), ...a.slice(i + 1)]).map((p) => [x, ...p])));

const DAY = 86_400_000;
const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const FW = 'win.firewall.profile.public', SMB = 'win.smb1.server_disabled', UAC = 'win.uac.enabled', MACFW = 'mac.firewall.enabled';

// ── Revisions ───────────────────────────────────────────────────────────────
{
  const ok = P.parseRevision({ schema: 1, settings: [{ control: UAC, value: 'required' }, { control: FW, value: 'not_required' }] });
  check('a well-formed revision parses', ok.ok, j(ok));
  check('…and is put in catalog order (FW before UAC in the catalog)', ok.ok && j(ok.doc.settings.map((s) => s.control)) === j([FW, UAC]), j(ok.doc?.settings));
  const swapped = P.parseRevision({ settings: [{ value: 'not_required', control: FW }, { control: UAC, value: 'required' }], schema: 1 });
  check('the same choices in another order have the same digest', P.digestOf(ok.doc) === P.digestOf(swapped.doc));
  check('a different value has a different digest', P.digestOf(ok.doc) !== P.digestOf(P.parseRevision({ schema: 1, settings: [{ control: UAC, value: 'required' }, { control: FW, value: 'required' }] }).doc));
  check('the digest is sha256 hex', /^[0-9a-f]{64}$/.test(P.digestOf(ok.doc)));
  const bad = (raw) => { const r = P.parseRevision(raw); return r.ok ? 'ok' : r.problem; };
  check('not an object', bad([]) === 'not_an_object' && bad(null) === 'not_an_object' && bad('x') === 'not_an_object');
  check('an unknown field (mode) is refused, not dropped', bad({ schema: 1, settings: [{ control: UAC, value: 'required' }], mode: 'enforce' }) === 'unknown_field');
  check('schema must be 1', bad({ schema: 2, settings: [{ control: UAC, value: 'required' }] }) === 'bad_schema' && bad({ schema: '1', settings: [{ control: UAC, value: 'required' }] }) === 'bad_schema');
  check('no settings', bad({ schema: 1, settings: [] }) === 'no_settings' && bad({ schema: 1 }) === 'no_settings');
  check('a setting with another field', bad({ schema: 1, settings: [{ control: UAC, value: 'required', enforce: true }] }) === 'bad_setting');
  check('an unknown control', bad({ schema: 1, settings: [{ control: 'win.made.up', value: 'required' }] }) === 'unknown_control');
  check('an observation is not a setting (signatures, scan, TPM, admins, exclusions)',
    ['win.defender.signatures', 'win.defender.scan', 'win.tpm.ready', 'win.admins.count', 'win.defender.exclusions'].every((c) => bad({ schema: 1, settings: [{ control: c, value: 'required' }] }) === 'not_a_setting'));
  check('a value outside the closed list', bad({ schema: 1, settings: [{ control: UAC, value: 'enforced' }] }) === 'bad_value' && bad({ schema: 1, settings: [{ control: UAC, value: true }] }) === 'bad_value');
  check('a control twice', bad({ schema: 1, settings: [{ control: UAC, value: 'required' }, { control: UAC, value: 'not_required' }] }) === 'duplicate_control');
  check('every problem has words (0.128 adds bad_authority, 0.267 conflicting_choice)', Object.keys(P.REVISION_PROBLEM_TEXT).length === 12 && 'bad_authority' in P.REVISION_PROBLEM_TEXT && 'conflicting_choice' in P.REVISION_PROBLEM_TEXT && Object.values(P.REVISION_PROBLEM_TEXT).every((t) => t.length > 10));
  // 0.140 (§132): the three certificate controls are observations too (5 → 8); 0.145 (§137) adds four macOS and Linux observations (8 → 12).
  check('settable controls are those that declare a desired state, and there are some on every platform',
    P.settableControls().every((c) => c.desired === 'state') && ['windows', 'macos', 'linux'].every((pl) => P.settableControls().some((c) => c.platform === pl))
      && K.CONTROLS.filter((c) => !c.desired).length === 12, j(K.CONTROLS.filter((c) => !c.desired).map((c) => c.id)));
  check('a name: 3–80 characters, one line, no control or bidi characters',
    P.cleanName('  Baseline  ') === 'Baseline' && P.cleanName('ab') === null && P.cleanName('x'.repeat(81)) === null && P.cleanName('a\nb c') === null && P.cleanName('abc‮') === null && P.cleanName(5) === null);
  check('a reason: 3–500 characters, no control characters', P.cleanReason('Quarterly review') === 'Quarterly review' && P.cleanReason('  ') === null && P.cleanReason('x'.repeat(501)) === null && P.cleanReason('ok\u0007ok') === null);
}

// ── Templates ───────────────────────────────────────────────────────────────
{
  check('two templates ship: Basic Endpoint Security and Standard Business Workstation', j(T.POLICY_TEMPLATES.map((t) => t.name)) === j(['Basic Endpoint Security', 'Standard Business Workstation']));
  for (const t of T.POLICY_TEMPLATES) {
    const r = P.parseRevision({ schema: 1, settings: t.settings });
    check(`template ${t.id} parses as a revision`, r.ok, j(r));
    check(`template ${t.id} cites public guidance over https only`, t.guidance.length > 0 && t.guidance.every((g) => /^https:\/\/(learn\.microsoft\.com|support\.apple\.com)\//.test(g.url)));
    check(`template ${t.id} claims no compliance and names no benchmark numbering`, !/compliant with|certif|\bCIS\b|\d+\.\d+\.\d+/i.test(t.name + t.summary + j(t.guidance.map((g) => g.title))));
  }
  const basic = new Set(T.POLICY_TEMPLATES[0].settings.map((s) => s.control));
  check('the standard template includes every basic setting', T.POLICY_TEMPLATES[1].settings.filter((s) => basic.has(s.control)).length === basic.size);
}

// ── Precedence, widened ─────────────────────────────────────────────────────
{
  const old = ['global', 'business', 'site', 'group', 'endpoint'];
  check('WIDE_SCOPE_RANK keeps the 0.35 order of the five old scopes exactly',
    old.every((a) => old.every((b) => Math.sign(G.WIDE_SCOPE_RANK[a] - G.WIDE_SCOPE_RANK[b]) === Math.sign(G.SCOPE_RANK[a] - G.SCOPE_RANK[b]))));
  const want = ['endpoint', 'group', 'deviceType', 'os', 'site', 'business', 'global'];
  check('device > group > device type > OS > site > customer > global',
    j(Object.keys(G.WIDE_SCOPE_RANK).sort((a, b) => G.WIDE_SCOPE_RANK[b] - G.WIDE_SCOPE_RANK[a])) === j(want));
  const cands = want.map((scope, i) => ({ id: `p${i}`, scope }));
  check(`resolve ranks the seven scopes in every one of ${perms(cands).length} input orders`, perms(cands).every((o) => j(G.resolve(o).ranked.map((x) => x.scope)) === j(want)));
  const ep = { id: 'e1', customerId: 'A', siteId: 's1', groupIds: ['g1'], os: 'windows', deviceType: 'server' };
  check('appliesWide: OS and device type match exactly, inside the named business only',
    G.appliesWide({ scope: 'os', value: 'windows' }, ep) && !G.appliesWide({ scope: 'os', value: 'linux' }, ep)
      && G.appliesWide({ scope: 'deviceType', value: 'server', customerId: 'A' }, ep) && !G.appliesWide({ scope: 'deviceType', value: 'server', customerId: 'B' }, ep)
      && !G.appliesWide({ scope: 'os', value: 'windows' }, { ...ep, os: null }) && !G.appliesWide({ scope: 'deviceType', value: null }, ep));
  check('appliesWide defers the old scopes to applies', G.appliesWide({ scope: 'group', customerId: 'A', groupId: 'g1' }, ep) && !G.appliesWide({ scope: 'group', customerId: 'B', groupId: 'g1' }, ep) && G.appliesWide({ scope: 'endpoint', endpointId: 'e1' }, ep));
}

// ── Device facts ────────────────────────────────────────────────────────────
check('deviceTypeOf: the device class, lower case; UNKNOWN or anything else is no type',
  P.deviceTypeOf('SERVER') === 'server' && P.deviceTypeOf('DOMAIN_CONTROLLER') === 'domain_controller' && P.deviceTypeOf('UNKNOWN') === null && P.deviceTypeOf(null) === null && P.deviceTypeOf('PHONE') === null);

// ── The effective policy ────────────────────────────────────────────────────
const dev = (o = {}) => ({ id: 'pc1', customerId: 'A', siteId: 's1', groupIds: ['g1', 'g2'], os: 'windows', deviceType: 'workstation', ...o });
const pol = (id, settings, o = {}) => ({ id, name: id.toUpperCase(), customerId: 'A', revision: 1, digest: 'd'.repeat(64), settings, ...o });
const asg = (id, policyId, scopeKind, o = {}) => ({ id, policyId, scopeKind, customerId: scopeKind === 'global' ? null : 'A', siteId: null, groupId: null, endpointId: null, value: null, exclude: false, ...o });
const S = (control, value = 'required') => ({ control, value });
{
  const policies = [pol('base', [S(FW), S(SMB), S(MACFW)]), pol('site', [S(SMB, 'not_required')]), pol('dev', [S(FW, 'not_required')])];
  const assignments = [asg('a1', 'base', 'customer'), asg('a2', 'site', 'site', { siteId: 's1' }), asg('a3', 'dev', 'endpoint', { endpointId: 'pc1' })];
  const e = P.effectivePolicy(dev(), policies, assignments);
  const by = (id) => e.settings.find((s) => s.controlId === id);
  check('the device setting beats the customer\'s (FW not required)', by(FW).state === 'set' && by(FW).value === 'not_required' && by(FW).candidates[0].policyId === 'dev' && by(FW).candidates[1].outcome === 'more_specific');
  check('the site setting beats the customer\'s (SMB not required)', by(SMB).value === 'not_required' && by(SMB).candidates[0].policyId === 'site');
  check('a macOS control is not counted on a Windows device', !by(MACFW) && e.otherPlatform === 1);
  check('the reason says who and what it was ahead of', /^DEV \(assigned to this device\) does not require it; it is more specific than BASE \(assigned to the customer\)\.$/.test(by(FW).reason), by(FW).reason);
  check('settings come in catalog order', j(e.settings.map((s) => s.controlId)) === j(K.CONTROLS.map((c) => c.id).filter((id) => [FW, SMB].includes(id))));
  check('policies with a say are listed by name', j(e.policies.map((p) => p.id)) === j(['base', 'dev', 'site']));
  const unknownOs = P.effectivePolicy(dev({ os: null }), policies, assignments);
  check('a device whose OS is not known keeps every setting (and is judged unknown later)', unknownOs.settings.length === 3 && unknownOs.otherPlatform === 0);
}
{
  // Conflict: two group assignments with different values; every input order.
  const policies = [pol('g1p', [S(FW)]), pol('g2p', [S(FW, 'not_required')]), pol('base', [S(FW, 'not_required')])];
  const assignments = [asg('a1', 'g1p', 'group', { groupId: 'g1' }), asg('a2', 'g2p', 'group', { groupId: 'g2' }), asg('a3', 'base', 'customer')];
  const all = perms(assignments).map((o) => P.effectivePolicy(dev(), policies, o).settings[0]);
  check(`two groups disagreeing are a conflict, never resolved, in all ${all.length} orders`,
    all.every((s) => s.state === 'conflict' && s.value === null && s.candidates.filter((c) => c.outcome === 'conflict').length === 2 && s.candidates.find((c) => c.policyId === 'base').outcome === 'more_specific'));
  check('the conflict reason names both and the level', /^Conflict: at the same level \(a device group the device is in\), G1P requires it but G2P does not require it|^Conflict: at the same level \(a device group the device is in\), G2P does not require it but G1P requires it/.test(all[0].reason), all[0].reason);
  const endpointWins = P.effectivePolicy(dev(), [...policies, pol('mine', [S(FW)])], [...assignments, asg('a4', 'mine', 'endpoint', { endpointId: 'pc1' })]).settings[0];
  check('a device assignment above a conflicting level decides', endpointWins.state === 'set' && endpointWins.value === 'required' && endpointWins.candidates.filter((c) => c.outcome === 'more_specific').length === 3);
  const agree = P.effectivePolicy(dev(), [pol('g1p', [S(FW)]), pol('g2p', [S(FW)])], [asg('a1', 'g1p', 'group', { groupId: 'g1' }), asg('a2', 'g2p', 'group', { groupId: 'g2' })]).settings[0];
  check('two groups agreeing are not a conflict, and the second is named as agreeing', agree.state === 'set' && agree.candidates[1].outcome === 'agrees' && /says the same at the same level/.test(agree.reason), agree.reason);
  const osVsType = P.effectivePolicy(dev(), [pol('os', [S(FW)]), pol('type', [S(FW, 'not_required')])], [asg('o', 'os', 'os', { value: 'windows' }), asg('t', 'type', 'deviceType', { value: 'workstation' })]).settings[0];
  check('device type beats OS', osVsType.state === 'set' && osVsType.value === 'not_required' && osVsType.candidates[0].policyId === 'type');
  const twoOs = P.effectivePolicy(dev(), [pol('x', [S(FW)]), pol('y', [S(FW, 'not_required')], { customerId: null })], [asg('o1', 'x', 'os', { value: 'windows' }), asg('o2', 'y', 'os', { value: 'windows', customerId: null })]).settings[0];
  check('a business\'s and a global policy for the same OS disagreeing are a conflict too', twoOs.state === 'conflict');
}
{
  // Assignments only inside their business; exclusions.
  const policies = [pol('base', [S(FW)]), pol('glob', [S(SMB)], { customerId: null })];
  const other = P.effectivePolicy(dev({ customerId: 'B' }), policies, [asg('a1', 'base', 'customer'), asg('a2', 'base', 'os', { value: 'windows' })]);
  check('another business\'s assignments never reach this device, whatever their kind', other.settings.length === 0);
  const g = P.effectivePolicy(dev({ customerId: 'B' }), policies, [asg('g1', 'glob', 'global')]);
  check('a global assignment reaches every business', g.settings.length === 1 && g.settings[0].controlId === SMB);
  const ex = P.effectivePolicy(dev(), policies, [asg('a1', 'base', 'customer'), asg('a2', 'base', 'group', { groupId: 'g2', exclude: true }), asg('a3', 'glob', 'global')]);
  check('an exclusion removes the policy from a device it covers, and says which', ex.settings.length === 1 && ex.settings[0].controlId === SMB && j(ex.excluded.map((x) => [x.policyId, x.assignmentId])) === j([['base', 'a2']]));
  const notMember = P.effectivePolicy(dev({ groupIds: [] }), policies, [asg('a1', 'base', 'customer'), asg('a2', 'base', 'group', { groupId: 'g2', exclude: true })]);
  check('…and only there: outside the excluded group it applies', notMember.settings.length === 1 && notMember.excluded.length === 0);
  check('an assignment of an unknown scope covers nothing', !P.assignmentApplies(asg('x', 'base', 'tenant'), dev()));
  check('an assignment of a policy not given is ignored', P.effectivePolicy(dev(), [], [asg('a1', 'base', 'customer')]).settings.length === 0);
}

// ── Compliance ──────────────────────────────────────────────────────────────
{
  const set = (controlId, value = 'required', state = 'set') => ({ controlId, state, value: state === 'conflict' ? null : value });
  const f = (status, ageMs = 3_600_000, excepted = false) => ({ status, checkedAt: NOW - ageMs, excepted });
  const c = (s, fin, os = 'windows') => P.controlCompliance(s, fin, os, NOW);
  check('a current pass is compliant', c(set(FW), f('pass')) === 'compliant');
  check('a current failure is not compliant', c(set(FW), f('fail')) === 'not_compliant');
  check('an excepted failure is excepted, never compliant', c(set(FW), f('fail', 3_600_000, true)) === 'excepted');
  check('a stale pass is unknown', c(set(FW), f('pass', 5 * DAY)) === 'unknown');
  check('a stale failure is unknown (and an exception on it does not matter)', c(set(FW), f('fail', 5 * DAY, true)) === 'unknown');
  check('unknown is unknown', c(set(FW), f('unknown')) === 'unknown');
  check('no finding is unknown', c(set(FW), null) === 'unknown');
  check('not applicable is not applicable, never compliant', c(set(FW), f('not_applicable')) === 'not_applicable');
  check('an unknown stored status is unknown', c(set(FW), f('weird')) === 'unknown');
  check('another platform, or an unknown OS, is unknown', c(set(FW), f('pass'), 'macos') === 'unknown' && c(set(FW), f('pass'), null) === 'unknown');
  check('not required is not judged', c(set(FW, 'not_required'), f('fail')) === 'not_required');
  check('a conflict is a conflict, whatever the evidence', c(set(FW, null, 'conflict'), f('pass')) === 'conflict');
  const d = P.deviceCompliance;
  check('device: conflict first', d(['compliant', 'not_compliant', 'conflict']) === 'conflict');
  check('device: then not compliant', d(['compliant', 'unknown', 'not_compliant']) === 'not_compliant');
  check('device: then unknown', d(['compliant', 'excepted', 'unknown']) === 'unknown');
  check('device: then excepted', d(['compliant', 'excepted']) === 'excepted');
  check('device: compliant only with a judged requirement', d(['compliant', 'not_required', 'not_applicable']) === 'compliant');
  check('device: nothing required is no requirement, never compliant', d(['not_required', 'not_applicable']) === 'no_requirement' && d([]) === 'no_requirement');
  check('tally counts every state, zero when none', j(P.tally(['compliant', 'compliant', 'conflict'])) === j({ conflict: 1, not_compliant: 0, unknown: 0, excepted: 0, compliant: 2, no_requirement: 0 }));
  const e = P.effectivePolicy(dev(), [pol('a', [S(FW)]), pol('b', [S(FW, 'not_required'), S(SMB)])], [asg('a1', 'a', 'endpoint', { endpointId: 'pc1' }), asg('a2', 'b', 'customer')]);
  check('settingsOfPolicy: what a policy has a say in here (not what a more specific one overrode)', j(P.settingsOfPolicy(e, 'a').map((s) => s.controlId)) === j([FW]) && j(P.settingsOfPolicy(e, 'b').map((s) => s.controlId)) === j([SMB]));
}

// ── Purity and the database ─────────────────────────────────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'security-center', 'policies.ts'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const imports = [...src.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0]);
  check('policies.ts imports only node:crypto, ./controls and the precedence rule',
    imports.length === 3 && imports.some((i) => /from 'node:crypto'/.test(i)) && imports.some((i) => /from '\.\/controls'/.test(i)) && imports.some((i) => /from '\.\.\/group-policy\/precedence'/.test(i)), imports.join(' | '));
  check('policies.ts reads no clock or environment', !/Date\.now\(|new Date\b|Date\.parse\(|performance\.now|process\.|require\(|import\(/.test(code));
  const tpl = readFileSync(join(here, '..', 'src', 'security-center', 'policy-templates.ts'), 'utf8');
  check('policy-templates.ts has one type import', [...tpl.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0]).every((i) => /^import type /.test(i)));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0118_security_policies', 'migration.sql'), 'utf8');
  const list = (re) => { const m = sql.match(re); return m ? [...m[1].matchAll(/'([A-Za-z_]+)'/g)].map((x) => x[1]) : null; };
  check('0118: the mode CHECK names audit only, as POLICY_MODES does', j(list(/"SecurityPolicy_mode_check" CHECK \("mode" IN \(([^)]*)\)\)/)) === j(['audit']) && j(P.POLICY_MODES) === j(['audit']));
  check('0118: the scope kinds are ASSIGNMENT_SCOPES, in order', j(list(/"SecurityPolicyAssignment_scope_kind_check" CHECK \("scopeKind" IN \(([^)]*)\)\)/)) === j(P.ASSIGNMENT_SCOPES));
  check('0118: the OS values are OS_VALUES', j(list(/"scopeKind" = 'os' AND "value" IN \(([^)]*)\)/)) === j(P.OS_VALUES));
  check('0118: the device types are DEVICE_TYPES', j(list(/"scopeKind" = 'deviceType' AND "value" IN \(([^)]*)\)/)) === j(P.DEVICE_TYPES));
  const schema = readFileSync(join(here, '..', 'prisma', 'schema.prisma'), 'utf8');
  const cls = (schema.match(/enum DeviceClass \{([^}]*)\}/) ?? [])[1] ?? '';
  check('DEVICE_TYPES is the DeviceClass enum without UNKNOWN', j(cls.trim().split(/\s+/).filter((x) => x !== 'UNKNOWN').map((x) => x.toLowerCase())) === j(P.DEVICE_TYPES), cls);
  check('0118: name 3–80 and reason 3–500, as the module', /char_length\(btrim\("name"\)\) BETWEEN 3 AND 80/.test(sql) && /char_length\(btrim\("reason"\)\) BETWEEN 3 AND 500/.test(sql)
    && P.NAME_MIN === 3 && P.NAME_MAX === 80 && P.REASON_MIN === 3 && P.REASON_MAX === 500);
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-policies: ${passed} passed`);

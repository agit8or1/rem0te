#!/usr/bin/env node
// Tests for installation health (0.319, sec.installation-health, §331), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-installation-health.mjs
//
// Pure: installation-health.ts takes the facts and decides. Covered: an
// unreadable source is unknown, never pass; unmeasured (unknown) and
// inapplicable (not_applicable) stay apart; an exception keeps the real
// status and is never counted as pass; the never-exceptable checks refuse an
// exception; masking of e-mail addresses, addresses, host names and long
// secrets; the database place from DATABASE_URL without the URL; the closed
// list in migration 0380 equals the exceptable checks; every check carries
// why, steps, verification, rollback and recheck; the module is pure. No
// database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const H = require(join(here, '..', 'dist', 'security-center', 'installation-health.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const AT = '2026-12-29T10:00:00.000Z';
const ok = (v) => ({ ok: true, v, at: AT });
const bad = (why) => ({ ok: false, why, at: AT });

const accounts = {
  active: 4, withMfa: 3, withoutMfaSample: ['b***@e***.com'],
  privileged: [{ kind: 'platform_admin', email: 'a***@e***.com', mfa: true }, { kind: 'owner', email: 'b***@e***.com', mfa: false }],
  delegatedAdmins: 1,
};
const env = { secretProblems: 0, nodeEnv: 'production', offSwitches: [], msaGrants: false, recordingKey: false, recordingDir: false, recordingPreviousKeys: 0, database: 'loopback', sslmode: null };
const install = (over = {}) => ({
  scope: 'installation', accounts: ok(accounts), grants: ok({ approved: 3, standing: 1, standingWholeBusiness: 1, pending: 1 }),
  keys: ok({ active: 2, neverExpire: 1, unused: 0 }), env: ok(env), version: ok({ version: '0.319.0', codename: 'Plumb', node: 'v22.0.0', migration: '0380_installation_health' }), ...over,
});
const byId = (rs) => Object.fromEntries(rs.map((r) => [r.id, r]));

// ── Catalog ──────────────────────────────────────────────────────────────────
const ids = H.IH_CHECKS.map((c) => c.id);
check('check ids are unique', new Set(ids).size === ids.length, j(ids));
check('every check names why, steps, verification, rollback and recheck',
  H.IH_CHECKS.every((c) => ['why', 'steps', 'verification', 'rollback', 'recheck', 'title'].every((k) => typeof c[k] === 'string' && c[k].length > 10)));
check('every check is at the installation, and the business checks are the account and access ones',
  H.IH_CHECKS.every((c) => c.scopes.includes('installation'))
    && j(H.checksFor('business').map((c) => c.id)) === j(['identity.mfa_coverage', 'identity.privileged_mfa', 'access.privileged_accounts', 'access.standing_technician_grants', 'access.delegated_admin', 'apikeys.hygiene']));
check('the never-exceptable checks: privileged MFA, the encryption key and secrets, the unsafe switches',
  j(H.IH_CHECKS.filter((c) => c.neverExcept).map((c) => c.id)) === j(['identity.privileged_mfa', 'keys.encryption_at_rest', 'config.unsafe_switches']));
const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0380_installation_health', 'migration.sql'), 'utf8');
const list = (name) => [...((sql.match(new RegExp(`"${name}" CHECK \\(([\\s\\S]*?)\\)\\),`)) ?? [])[1] ?? '').matchAll(/'([a-z_.]+)'/g)].map((m) => m[1]);
check('0380\'s closed list is exactly the exceptable checks', j(list('InstallationHealthException_checkId_check')) === j(H.IH_CHECKS.filter((c) => !c.neverExcept).map((c) => c.id)), j(list('InstallationHealthException_checkId_check')));
check('0380\'s business list is exactly the exceptable business checks', j(list('InstallationHealthException_scope_check')) === j(H.checksFor('business').filter((c) => !c.neverExcept).map((c) => c.id)), j(list('InstallationHealthException_scope_check')));
check('0380 caps the expiry at 365 days, needs one, and refuses an edit', /"expiresAt" <= "createdAt" \+ INTERVAL '365 days'/.test(sql) && /"expiresAt" TIMESTAMP\(3\) NOT NULL/.test(sql) && /never edited/.test(sql));

// ── Decisions ────────────────────────────────────────────────────────────────
let r = byId(H.evaluate(install(), new Map()));
check('MFA coverage: 3 of 4 fails, with the count', r['identity.mfa_coverage'].status === 'fail' && r['identity.mfa_coverage'].affected === 1 && /3 of 4/.test(r['identity.mfa_coverage'].observed), j(r['identity.mfa_coverage']));
check('privileged MFA: an owner without a factor fails, named masked', r['identity.privileged_mfa'].status === 'fail' && /b\*\*\*@e\*\*\*\.com \(Business Owner\)/.test(r['identity.privileged_mfa'].observed), r['identity.privileged_mfa'].observed);
check('privileged accounts is information, with counts by kind', r['access.privileged_accounts'].status === 'info' && /1 Platform Admin, 0 break-glass accounts, 0 holders of a platform permission, 1 Business Owner/.test(r['access.privileged_accounts'].observed), r['access.privileged_accounts'].observed);
check('standing technician access fails', r['access.standing_technician_grants'].status === 'fail' && r['access.standing_technician_grants'].affected === 1);
check('a never-expiring API key fails', r['apikeys.hygiene'].status === 'fail');
check('secrets meet the rules: pass, and no value appears', r['keys.encryption_at_rest'].status === 'pass' && /never shown/.test(r['keys.encryption_at_rest'].observed));
check('when secrets were changed is unknown (unmeasured), never pass or not applicable', r['keys.rotation_record'].status === 'unknown');
check('the database backup is unknown (unmeasured)', r['backup.database'].status === 'unknown' && /Not observable/.test(r['backup.database'].observed));
check('recording not configured is not applicable (inapplicable), not unknown', r['keys.session_recording'].status === 'not_applicable');
check('a database on this host is not applicable', r['config.database_tls'].status === 'not_applicable');
check('the installed version is information with version, codename, Node and migration', r['software.installed_version'].status === 'info' && /0\.319\.0 \(Plumb\); Node\.js v22\.0\.0; last database migration 0380_installation_health/.test(r['software.installed_version'].observed), r['software.installed_version'].observed);
check('no unsafe switch passes', r['config.unsafe_switches'].status === 'pass');

r = byId(H.evaluate(install({ env: ok({ ...env, nodeEnv: 'test', offSwitches: ['STALE_SWEEP'], msaGrants: true, database: 'plain', sslmode: 'disable', recordingKey: true, recordingDir: false }) }), new Map()));
check('NODE_ENV=test, STALE_SWEEP=off and MSA_GRANTS=on fail, named', r['config.unsafe_switches'].status === 'fail' && /NODE_ENV=test, STALE_SWEEP=off, MSA_GRANTS=on/.test(r['config.unsafe_switches'].observed), r['config.unsafe_switches'].observed);
check('a remote database without TLS fails, its host withheld', r['config.database_tls'].status === 'fail' && /name withheld\); sslmode=disable/.test(r['config.database_tls'].observed));
check('a recording key without its directory fails', r['keys.session_recording'].status === 'fail');

r = byId(H.evaluate(install({ accounts: bad('connection refused'), keys: bad('timeout'), env: bad('boom') }), new Map()));
check('an unreadable source is unknown, never pass, with the reason',
  ['identity.mfa_coverage', 'identity.privileged_mfa', 'access.privileged_accounts', 'apikeys.hygiene', 'keys.encryption_at_rest', 'config.unsafe_switches'].every((id) => r[id].status === 'unknown' && /Could not be read/.test(r[id].observed)),
  j(Object.values(r).map((x) => [x.id, x.status])));
r = byId(H.evaluate(install({ accounts: ok({ ...accounts, active: 0, withMfa: 0, privileged: [] }), keys: ok({ active: 0, neverExpire: 0, unused: 0 }), grants: ok({ approved: 0, standing: 0, standingWholeBusiness: 0, pending: 0 }) }), new Map()));
check('nothing to measure is not applicable, not pass', ['identity.mfa_coverage', 'identity.privileged_mfa', 'apikeys.hygiene', 'access.standing_technician_grants'].every((id) => r[id].status === 'not_applicable'));

// Business scope: only its checks; the installation-only facts are absent.
const biz = H.evaluate({ scope: 'business', accounts: ok({ ...accounts, privileged: [{ kind: 'owner', email: 'o***@e***.com', mfa: true }] }), grants: ok({ approved: 1, standing: 0, standingWholeBusiness: 0, pending: 0 }), keys: ok({ active: 1, neverExpire: 0, unused: 0 }) }, new Map());
check('a business reads six checks and none of the installation ones', biz.length === 6 && !biz.some((x) => /^(keys|config|software|backup)\./.test(x.id)), j(biz.map((x) => x.id)));
check('a business privileged list names only Business Owners and says Platform Admins are listed only to a Platform Admin', /^1 Business Owner\. Platform Admins/.test(byId(biz)['access.privileged_accounts'].observed));

// ── Exceptions ───────────────────────────────────────────────────────────────
const held = new Map([
  ['identity.mfa_coverage', { id: 'x1', reason: 'kiosk accounts', owner: 'a***@e***.com', expiresAt: AT, grantedAt: AT, grantedBy: 'a***@e***.com' }],
  ['identity.privileged_mfa', { id: 'x2', reason: 'should never apply', owner: 'a', expiresAt: AT, grantedAt: AT, grantedBy: 'a' }],
  ['keys.rotation_record', { id: 'x3', reason: 'tracked in tickets', owner: 'a', expiresAt: AT, grantedAt: AT, grantedBy: 'a' }],
]);
const ex = H.evaluate(install(), held);
const exr = byId(ex);
check('an exception keeps the real status (fail) and is shown', exr['identity.mfa_coverage'].status === 'fail' && exr['identity.mfa_coverage'].exception?.id === 'x1');
check('an exception on an unknown keeps unknown', exr['keys.rotation_record'].status === 'unknown' && exr['keys.rotation_record'].exception?.id === 'x3');
check('an exception row on a never-exceptable check is not applied', exr['identity.privileged_mfa'].exception === null && exr['identity.privileged_mfa'].status === 'fail');
const sm = H.summarize(ex);
const sm0 = H.summarize(H.evaluate(install(), new Map()));
check('the summary counts excepted apart and never as pass', sm.excepted === 2 && sm.pass === sm0.pass && sm.fail === sm0.fail - 1 && sm.unknown === sm0.unknown - 1, j([sm, sm0]));
check('refuseException: never-exceptable, wrong scope, passing, unknown id', !!H.refuseException(H.checkById('identity.privileged_mfa'), 'installation', 'fail')
  && !!H.refuseException(H.checkById('backup.database'), 'business', 'unknown') && !!H.refuseException(H.checkById('apikeys.hygiene'), 'business', 'pass')
  && !!H.refuseException(undefined, 'installation', 'fail') && H.refuseException(H.checkById('apikeys.hygiene'), 'business', 'fail') === null
  && H.refuseException(H.checkById('backup.database'), 'installation', 'unknown') === null);
check('the expiry is 1–365 whole days, with no default and no "never"', H.expiryDays(1) === 1 && H.expiryDays(365) === 365 && [0, 366, 1.5, '30', null, undefined, -1].every((v) => H.expiryDays(v) === null));
check('a reason is 3–300 characters without control characters', H.cleanIhReason('  ok reason ') === 'ok reason' && H.cleanIhReason('no') === null && H.cleanIhReason('a\u0007bc') === null && H.cleanIhReason('x'.repeat(301)) === null);
check('holds: open and before expiry only', H.holds({ endedAt: null, expiresAt: new Date(2000) }, 1000) && !H.holds({ endedAt: null, expiresAt: new Date(1000) }, 1000) && !H.holds({ endedAt: new Date(1), expiresAt: new Date(9000) }, 1000));

// ── Masking ──────────────────────────────────────────────────────────────────
check('maskEmail', H.maskEmail('alice@example.com') === 'a***@e***.com' && H.maskEmail('nobody') === '***');
const m = H.maskText('alice@corp.example.com from 203.0.113.9 and 2001:db8:0:1::5 on rmm.acme.io key 0123456789abcdef0123456789abcdef and tok QWxhZGRpbjpvcGVuIHNlc2FtZQ1234567890ab; keep /etc/reboot-remote/api.env and STALE_SWEEP');
check('maskText hides addresses, host names and secrets, keeps paths and names',
  !/alice|corp|203\.0\.113\.9|2001:db8|rmm\.acme|0123456789abcdef|QWxhZGRpbj/.test(m) && /203\.x\.x\.x/.test(m) && /\/etc\/reboot-remote\/api\.env/.test(m) && /STALE_SWEEP/.test(m), m);
check('a time of day is not taken for an IPv6 address', H.maskText('at 2026-12-29T10:00:00Z') === 'at 2026-12-29T10:00:00Z');
check('evaluate masks the observed value', !/alice/.test(H.evaluate(install({ accounts: ok({ ...accounts, withoutMfaSample: ['alice@example.com'] }) }), new Map()).find((x) => x.id === 'identity.mfa_coverage').observed));

// ── The database's place ─────────────────────────────────────────────────────
const d = (u) => j(H.databaseOf(u));
check('databaseOf: loopback, socket, TLS, plain, unparsable, unset',
  d('postgresql://u:p@localhost:5432/x') === j({ database: 'loopback', sslmode: null })
  && d('postgresql://u:p@127.0.0.1/x?sslmode=disable') === j({ database: 'loopback', sslmode: 'disable' })
  && d('postgresql://u@/x?host=/var/run/postgresql') === j({ database: 'loopback', sslmode: null })
  && d('postgresql://u:p@db.internal/x?sslmode=verify-full') === j({ database: 'tls', sslmode: 'verify-full' })
  && d('postgresql://u:p@10.0.0.5/x') === j({ database: 'plain', sslmode: null })
  && d('::not a url::') === j({ database: 'unknown', sslmode: null }) && d(undefined) === j({ database: 'unknown', sslmode: null }));

// ── Pure ─────────────────────────────────────────────────────────────────────
const src = readFileSync(join(here, '..', 'src', 'security-center', 'installation-health.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
check('installation-health.ts is pure: no import, clock, environment or network', !/^import\b/m.test(src) && !/Date\.now\(|new Date\(|process\.|require\(|fetch\(|https?:\/\//.test(src));
check('the statement says it is not a certification and nothing is sent', /not a certification/.test(H.IH_STATEMENT) && /Nothing here is sent to MSP Zero or to anyone else/.test(H.IH_STATEMENT) && !/compliant with/i.test(H.IH_STATEMENT));

if (failures.length) { console.error(`${passed} passed, ${failures.length} failed`); for (const f of failures) console.error(`  - ${f}`); process.exit(1); }
console.log(`installation health: ${passed} passed`);

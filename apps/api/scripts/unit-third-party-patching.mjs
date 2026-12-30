#!/usr/bin/env node
/**
 * Unit proof of third-party application patching (0.264, §267,
 * pm.third-party-patching), from the compiled API (no database, no network):
 *
 *   - detection: a device's curated application is "update available",
 *     "current" or "unknown", and unknown (no or stale inventory, a keyless
 *     inventory for a key rule, an unreadable version, no or stale index, a
 *     version the agent refuses, a rule this cannot compare) is never current;
 *   - the setting: off unless stored, enabled and valid; per-application
 *     include and exclude; automatic needs a maintenance window;
 *   - automatic requests: due after N days (plus per ring), only inside the
 *     window and with an hour left, held by a deferral;
 *   - verification: success only when a later inventory shows the version;
 *     the agent's success alone is "awaiting inventory";
 *   - requests are closed: a version, never a package id, URL or hash;
 *   - possible CVE matches tie to an application by its rule's name;
 *   - migration 0212's CHECKs and the absence of any default-on row.
 *
 *   cd apps/api && npx nest build && node scripts/unit-third-party-patching.mjs
 */
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const T = require(path.join(dist, 'software/third-party.js'));
const C = require(path.join(dist, 'software/curated.js'));

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const now = new Date('2026-12-22T12:00:00Z');
const day = 86_400_000;
const cat = C.curatedCatalog();
check('the shipped curated catalog loads', cat.ok === true, JSON.stringify(cat.errors ?? ''));
const byId = Object.fromEntries(cat.catalog.entries.map((e) => [e.id, e]));
const ff = byId['mozilla-firefox'], chrome = byId['google-chrome'], npp = byId['notepad-plus-plus'];
check('every shipped entry compares the package version (so detection can decide current)', cat.catalog.entries.every((e) => e.detection.version === 'package'));

const inv = (programs, ageDays = 1) => ({ software: programs, collectedAt: new Date(now.getTime() - ageDays * day) });
const latest = (v, ageDays = 1) => ({ version: v, indexAt: new Date(now.getTime() - ageDays * day) });
const FF = (v, extra = {}) => ({ name: 'Mozilla Firefox (x64 en-US)', version: v, publisher: 'Mozilla', ...extra });
const a = (cur, i, l) => T.assessApp(cur, i, l, now);

// ── Detection ───────────────────────────────────────────────────────────────
{
  let r = a(ff, inv([FF('128.0')]), latest('130.0'));
  check('older installed than the index\'s newest: update available', r.state === 'update_available' && r.installed === '128.0' && r.latest === '130.0' && r.unknown === null, JSON.stringify(r));
  r = a(ff, inv([FF('130.0')]), latest('130.0'));
  check('the same version: current', r.state === 'current', JSON.stringify(r));
  r = a(ff, inv([FF('131.0')]), latest('130.0'));
  check('newer than the index: current, never offered a downgrade', r.state === 'current', JSON.stringify(r));
  r = a(ff, inv([FF('9.0'), FF('130.0')]), latest('130.0'));
  check('two entries: the highest decides, as the agent\'s detection does', r.state === 'current' && r.installed === '130.0', JSON.stringify(r));
  r = a(ff, inv([{ name: 'Notepad++', version: '8.0' }]), latest('130.0'));
  check('not in the inventory: not installed (no row, never a count)', r.state === 'not_installed');
  r = a(ff, null, latest('130.0'));
  check('no inventory: unknown no_inventory', r.state === 'unknown' && r.unknown === 'no_inventory');
  r = a(ff, { software: null, collectedAt: now }, latest('130.0'));
  check('an inventory with no software list: unknown no_inventory', r.state === 'unknown' && r.unknown === 'no_inventory');
  r = a(ff, inv([FF('128.0')], 20), latest('130.0'));
  check('a stale inventory (20 days): unknown, never current or update', r.state === 'unknown' && r.unknown === 'stale_inventory' && r.installed === '128.0');
  r = a(ff, inv([FF('130.0')], 20), latest('130.0'));
  check('a stale inventory even at the newest version: unknown, not current', r.state === 'unknown' && r.unknown === 'stale_inventory');
  r = a(ff, inv([FF(null)]), latest('130.0'));
  check('a hit with no version: unknown version_unreadable', r.state === 'unknown' && r.unknown === 'version_unreadable');
  r = a(ff, inv([FF('130.0 beta; rm')]), latest('130.0'));
  check('a version the agent would refuse: unknown version_unreadable', r.state === 'unknown' && r.unknown === 'version_unreadable');
  r = a(ff, inv([FF('128.0')]), { version: null, indexAt: now });
  check('the index does not name the package: unknown latest_unknown', r.state === 'unknown' && r.unknown === 'latest_unknown');
  r = a(ff, inv([FF('128.0')]), { version: '130.0', indexAt: null });
  check('the index never read: unknown latest_unknown', r.state === 'unknown' && r.unknown === 'latest_unknown');
  r = a(ff, inv([FF('130.0')]), latest('130.0', 9));
  check('an index more than 7 days old: unknown index_stale, not current', r.state === 'unknown' && r.unknown === 'index_stale');
  r = a(ff, inv([FF('128.0')]), latest('130.0;x'));
  check('a newest version the agent refuses: unknown latest_not_installable', r.state === 'unknown' && r.unknown === 'latest_not_installable');
  r = a({ ...ff, detection: { ...ff.detection, version: 'apps_and_features' } }, inv([FF('128.0')]), latest('130.0'));
  check('a rule on the installer\'s DisplayVersion: unknown compare_not_supported', r.state === 'unknown' && r.unknown === 'compare_not_supported');
  // Uninstall-key rules read the key, which an older collector did not report.
  r = a(npp, inv([{ name: 'Notepad++ (64-bit x64)', version: '8.6', key: 'Notepad++', view: '64' }]), latest('8.7'));
  check('a key rule over an inventory with keys: update available', r.state === 'update_available' && r.installed === '8.6', JSON.stringify(r));
  r = a(npp, inv([{ name: 'Notepad++ (64-bit x64)', version: '8.6' }, { name: 'Other', version: '1' }]), latest('8.7'));
  check('a key rule over an inventory with no keys at all: unknown inventory_without_keys, never "not installed"', r.state === 'unknown' && r.unknown === 'inventory_without_keys', JSON.stringify(r));
  r = a(chrome, inv([{ name: 'Google Chrome Beta', version: '1.0' }]), latest('131.0.1'));
  check('an exact rule does not take a longer name (Google Chrome Beta)', r.state === 'not_installed');
  const t = T.tally(['update_available', 'current', 'unknown', 'unknown', 'not_installed']);
  check('the tally keeps unknown apart from current and leaves out not installed', t.update_available === 1 && t.current === 1 && t.unknown === 2 && Object.keys(t).length === 3, JSON.stringify(t));
  check('every unknown reason has its words', Object.keys(T.UNKNOWN_WORDS).length === 8 && Object.values(T.UNKNOWN_WORDS).every((w) => w.length > 20));
}

// ── The setting ─────────────────────────────────────────────────────────────
{
  const W = { days: ['sat'], start: '22:00', end: '04:00', timezone: 'America/New_York' };
  const row = (o) => ({ enabled: true, defaultMode: 'manual', apps: {}, ringDays: 0, window: null, ...o });
  check('no row: off', T.readSettings(null) === null && T.ruleOf(null, 'mozilla-firefox').mode === 'off');
  check('a row switched off: every application off', T.ruleOf(T.readSettings(row({ enabled: false })), 'mozilla-firefox').mode === 'off');
  const s = T.readSettings(row({ apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 3 }, 'google-chrome': { mode: 'excluded' } }, window: W, ringDays: 2 }));
  check('a valid row reads back', s && s.ringDays === 2 && s.window.timezone === 'America/New_York');
  check('per-application rules: auto, excluded, and the default for the rest', T.ruleOf(s, 'mozilla-firefox').mode === 'auto' && T.ruleOf(s, 'mozilla-firefox').afterDays === 3 && T.ruleOf(s, 'google-chrome').mode === 'excluded' && T.ruleOf(s, 'zoom-workplace').mode === 'manual');
  const inc = T.readSettings(row({ defaultMode: 'excluded', apps: { 'zoom-workplace': { mode: 'manual' } } }));
  check('an include list: default excluded, one application manual', T.ruleOf(inc, 'zoom-workplace').mode === 'manual' && T.ruleOf(inc, 'mozilla-firefox').mode === 'excluded');
  check('automatic with no window is refused (a stored one reads as off)', T.readSettings(row({ apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 1 } } })) === null);
  check('a default mode of auto is refused', T.readSettings(row({ defaultMode: 'auto' })) === null);
  check('afterDays above 60 is refused', T.readSettings(row({ apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 61 } }, window: W })) === null);
  check('ringDays above 14 is refused', T.readSettings(row({ ringDays: 15 })) === null);
  check('an application id with a capital or a slash is refused', T.readSettings(row({ apps: { 'Mozilla/Firefox': { mode: 'manual' } } })) === null);
  check('an unknown field on a rule is refused', T.readSettings(row({ apps: { 'mozilla-firefox': { mode: 'manual', version: '1.0' } } })) === null);
  check('a malformed window is refused', T.readSettings(row({ window: { days: ['sat'], start: '22:00', end: '22:00', timezone: 'UTC' } })) === null);
  check('the rule words name the approval signer for automatic', /approval signer/.test(T.RULE_WORDS.auto) && /off/.test(T.RULE_WORDS.off));
}

// ── Automatic requests ──────────────────────────────────────────────────────
{
  const seen = new Date('2026-12-10T00:00:00Z');
  check('due after afterDays', T.autoDueAt(seen, 7, 0, 3).toISOString() === '2026-12-17T00:00:00.000Z');
  check('plus ringDays for each ring', T.autoDueAt(seen, 7, 2, 3).toISOString() === '2026-12-23T00:00:00.000Z');
  check('a negative ring counts as ring 0', T.autoDueAt(seen, 7, -1, 3).toISOString() === '2026-12-17T00:00:00.000Z');
  const W = { days: ['tue'], start: '10:00', end: '16:00', timezone: 'UTC' }; // 2026-12-22 is a Tuesday
  let w = T.autoWindow(W, now);
  check('inside the window: whole hours that end inside it', w.ok && w.hours === 4, JSON.stringify(w));
  w = T.autoWindow(W, new Date('2026-12-22T15:30:00Z'));
  check('less than an hour left: WINDOW_ENDING, nothing requested', !w.ok && w.code === 'WINDOW_ENDING');
  w = T.autoWindow(W, new Date('2026-12-23T12:00:00Z'));
  check('outside the window: OUTSIDE_WINDOW', !w.ok && w.code === 'OUTSIDE_WINDOW');
  check('no window: NO_WINDOW', T.autoWindow(null, now).code === 'NO_WINDOW');
  w = T.autoWindow({ days: ['tue'], start: '00:00', end: '23:59', timezone: 'UTC' }, new Date('2026-12-22T00:05:00Z'));
  check('a long window: at most 8 hours a plan', w.ok && w.hours === 8);
  const d = { endpointId: null, until: new Date(now.getTime() + day), endedAt: null };
  check('a customer deferral holds every device', T.deferralHolds(d, 'any', now));
  check('a device deferral holds that device only', T.deferralHolds({ ...d, endpointId: 'a' }, 'a', now) && !T.deferralHolds({ ...d, endpointId: 'a' }, 'b', now));
  check('an ended or past deferral holds nothing', !T.deferralHolds({ ...d, endedAt: now }, 'a', now) && !T.deferralHolds({ ...d, until: new Date(now.getTime() - 1) }, 'a', now));
}

// ── Verification ────────────────────────────────────────────────────────────
{
  const res = new Date(now.getTime() - 2 * 3_600_000);
  const v = (status, jobStatus, i) => T.verifyUpdate({ status, resultAt: status === 'SUCCEEDED' || status === 'FAILED' ? res : null, jobStatus }, ff, '130.0', i);
  const after = (ver) => ({ software: [FF(ver)], collectedAt: new Date(res.getTime() + 60_000) });
  const before = (ver) => ({ software: [FF(ver)], collectedAt: new Date(res.getTime() - 60_000) });
  check('awaiting approval on the signer', v('PENDING', 'AWAITING_APPROVAL', null) === 'awaiting_approval');
  check('approved, not yet delivered: in progress', v('PENDING', 'APPROVED', null) === 'in_progress' && v('DISPATCHED', 'DISPATCHED', null) === 'in_progress');
  check('rejected or expired: not run', v('PENDING', 'REJECTED', null) === 'not_run' && v('CANCELED', 'CANCELED', null) === 'not_run');
  check('the agent\'s success with no inventory since: awaiting inventory, never verified', v('SUCCEEDED', 'SUCCEEDED', null) === 'awaiting_inventory' && v('SUCCEEDED', 'SUCCEEDED', before('130.0')) === 'awaiting_inventory');
  check('a later inventory with the new version: verified', v('SUCCEEDED', 'SUCCEEDED', after('130.0')) === 'verified' && v('SUCCEEDED', 'SUCCEEDED', after('130.1')) === 'verified');
  check('a later inventory still at the old version: not verified (a zero exit is not success)', v('SUCCEEDED', 'SUCCEEDED', after('128.0')) === 'not_verified');
  check('a later inventory without the application: not verified', v('SUCCEEDED', 'SUCCEEDED', { software: [], collectedAt: new Date(res.getTime() + 60_000) }) === 'not_verified');
  check('failed, refused or not executed: failed', ['FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED'].every((s) => v(s, s, after('130.0')) === 'failed'));
  check('an uncertain outcome: unknown', v('UNKNOWN', 'UNKNOWN', after('130.0')) === 'unknown');
  check('every verification state has its words', Object.keys(T.VERIFICATION_WORDS).length === 8 && /fresh inventory/.test(T.VERIFICATION_WORDS.awaiting_inventory));
}

// ── Closed requests ─────────────────────────────────────────────────────────
{
  const ok = T.UpdateRequestDto.safeParse({ version: '130.0' });
  check('an update request names a version (defaults: now, 8 hours)', ok.success && ok.data.when === 'now' && ok.data.windowHours === 8);
  for (const [why, body] of [['a package id', { version: '130.0', packageId: 'Evil.Pkg' }], ['a URL', { version: '130.0', url: 'https://example.com/x.exe' }], ['a hash', { version: '130.0', installerSha256: 'a'.repeat(64) }], ['a signer', { version: '130.0', signers: ['Evil'] }], ['a bad version', { version: '1.0; rm -rf' }], ['a schedule', { version: '1.0', schedule: { local: '2026-12-24T10:00', timeZone: 'UTC' } }]]) {
    check(`an update request naming ${why} is refused`, !T.UpdateRequestDto.safeParse(body).success);
  }
  check('a bulk update names at most 25 devices', !T.BulkUpdateDto.safeParse({ businessId: 'abcdefgh1', endpointIds: Array.from({ length: 26 }, (_, i) => `device${String(i).padStart(4, '0')}`), version: '1.0' }).success);
  check('a deferral is 1 to 90 days, with a reason', T.DeferDto.safeParse({ businessId: 'abcdefgh1', curatedId: 'mozilla-firefox', days: 90, reason: 'freeze' }).success
    && !T.DeferDto.safeParse({ businessId: 'abcdefgh1', curatedId: 'mozilla-firefox', days: 91, reason: 'freeze' }).success
    && !T.DeferDto.safeParse({ businessId: 'abcdefgh1', curatedId: 'mozilla-firefox', days: 5 }).success);
}

// ── Possible CVEs ───────────────────────────────────────────────────────────
{
  check('a possible match on the rule\'s name ties (prefix rule)', T.cveTies(ff, ['Mozilla Firefox (x64 en-US)']));
  check('an exact rule ties only the exact name', T.cveTies(chrome, ['Google Chrome']) && !T.cveTies(chrome, ['Google Chrome Beta']));
  check('a key rule ties by the catalog\'s name', T.cveTies(npp, ['Notepad++ (64-bit x64)']) && !T.cveTies(npp, ['Notepad3']));
  check('another product does not tie', !T.cveTies(ff, ['Thunderbird']));
}

// ── Migration 0212 ──────────────────────────────────────────────────────────
{
  const sql = readFileSync(path.join(here, '..', 'prisma', 'migrations', '0212_third_party_patching', 'migration.sql'), 'utf8');
  check('0212 makes the four tables', ['ThirdPartyPatchSetting', 'ThirdPartyRelease', 'ThirdPartyDeferral', 'ThirdPartyAutoRequest'].every((t) => sql.includes(`CREATE TABLE "${t}"`)));
  check('0212 writes no row: every customer is off', !/INSERT INTO|UPDATE "|DELETE FROM/.test(sql) && /"enabled" BOOLEAN NOT NULL DEFAULT false/.test(sql));
  check('0212 CHECKs the default mode, ring days, a deferral\'s 90 days and three attempts', /"defaultMode" IN \('manual', 'excluded'\)/.test(sql) && /"ringDays" BETWEEN 0 AND 14/.test(sql) && /INTERVAL '90 days'/.test(sql) && /"attempt" BETWEEN 1 AND 3/.test(sql));
  check('0212 claims an automatic attempt once per device, application, version and attempt', /UNIQUE INDEX "ThirdPartyAutoRequest_endpointId_curatedId_version_attempt_key"/.test(sql));
}

console.log(`${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);

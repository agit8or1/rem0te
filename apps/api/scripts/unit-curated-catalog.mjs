#!/usr/bin/env node
/**
 * Unit proof of the curated application catalog (0.255, §257,
 * sw.third-party-catalog), from the compiled API (no database, no network):
 *
 *   - the shipped curated-apps.json validates, and every entry is untested;
 *   - the schema refuses a malformed file whole (never a partial catalog):
 *     unknown and missing fields, bad ids, signer names, duplicates, a
 *     "validated" entry without its record, a state that is not one of the
 *     two, a source that is not the package's winget-pkgs folder, a file that
 *     is not JSON or cannot be read;
 *   - the detection rule an install signs, and its refusal when the
 *     manifest does not give the version the entry asks for;
 *   - the publisher rule, over the same fixture the agent's Go test runs
 *     (tools/windows-installer/internal/action/testdata/publisher-cases.json);
 *   - the state in words never calls an untested entry supported;
 *   - the install request is closed: a catalog id, never a package id or URL;
 *   - the agent's compiled-in table is the one the generator writes.
 *
 *   cd apps/api && npx nest build && node scripts/unit-curated-catalog.mjs
 */
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..', '..', '..');
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'software/curated.js'));
const cat = require(path.join(dist, 'actions/catalog.js'));

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const clone = (o) => JSON.parse(JSON.stringify(o));

// ── The shipped file ────────────────────────────────────────────────────────
const SRC = path.join(root, 'apps/api/src/software/curated-apps.json');
const shipped = JSON.parse(readFileSync(SRC, 'utf8'));
const load = C.loadCuratedCatalog(SRC);
check('the shipped catalog validates', load.ok, load.ok ? '' : load.errors.join('; '));
const dLoad = C.loadCuratedCatalog(path.join(dist, 'software', 'curated-apps.json'));
check('nest build writes the catalog into dist, unchanged', dLoad.ok && JSON.stringify(dLoad.catalog) === JSON.stringify(load.catalog));
check('curatedCatalog() is the shipped file, validated', C.curatedCatalog().ok && JSON.stringify(C.curatedCatalog().catalog) === JSON.stringify(load.catalog));
const entries = load.ok ? load.catalog.entries : [];
check('a small, real list: 10 to 15 entries', entries.length >= 10 && entries.length <= 15, String(entries.length));
check('every entry is untested: nothing has run on a real device', entries.every((e) => e.validation.state === 'untested'));
check('every entry names at least one Authenticode signer', entries.every((e) => e.authenticode.signers.length >= 1));
check('every entry says whether the vendor supports going back, and why not when not', entries.every((e) => typeof e.vendorRollback.supported === 'boolean' && (e.vendorRollback.supported ? e.vendorRollback.note.length > 20 : e.vendorRollback.reason.length > 20)));
check('Chrome has no vendor rollback (its installer URL is unversioned)', entries.find((e) => e.wingetId === 'Google.Chrome')?.vendorRollback.supported === false);
check('7-Zip is not curated: its installer is not Authenticode signed', !entries.some((e) => e.wingetId.toLowerCase() === '7zip.7zip'));
check('every winget id passes the agent\'s charset', entries.every((e) => cat.PACKAGE_ID_RE.test(e.wingetId)));
check('uninstall is the existing winget action, for every entry', entries.every((e) => e.uninstall.via === 'winget'));

// ── Refused whole when malformed ────────────────────────────────────────────
const bad = (name, mutate, want) => {
  const c = clone(shipped);
  mutate(c);
  const r = C.parseCuratedCatalog(c);
  check(`refused: ${name}`, !r.ok && !('catalog' in r) && (!want || r.errors.some((e) => e.includes(want))), r.ok ? 'accepted' : r.errors.join('; '));
};
bad('an unknown top-level field', (c) => { c.extra = 1; });
bad('another schema version', (c) => { c.schema = 2; });
bad('no entries', (c) => { c.entries = []; });
bad('an unknown entry field', (c) => { c.entries[3].installUrl = 'https://example.com/setup.exe'; });
bad('a missing publisher', (c) => { delete c.entries[0].publisher; });
bad('a missing validation state', (c) => { delete c.entries[0].validation; });
bad('the state "supported"', (c) => { c.entries[0].validation = { state: 'supported', note: 'Works.' }; });
bad('"validated" without the device record', (c) => { c.entries[0].validation = { state: 'validated', note: 'Works.' }; });
bad('"validated" with verification not done', (c) => { c.entries[0].validation = { state: 'validated', at: '2026-12-21', device: 'LAB-1', evidence: 'ran it', detection: true, deployment: true, verification: false }; });
bad('a winget id with a shell character', (c) => { c.entries[0].wingetId = 'Google.Chrome;calc'; }, 'wingetId');
bad('a winget id starting with "-"', (c) => { c.entries[0].wingetId = '-Google.Chrome'; }, 'wingetId');
bad('a duplicate id', (c) => { c.entries[1].id = c.entries[0].id; }, 'duplicate id');
bad('the same winget id twice, differing in case', (c) => { c.entries[1].wingetId = c.entries[0].wingetId.toUpperCase(); c.entries[1].source.manifests = c.entries[0].source.manifests; }, 'duplicate winget id');
bad('no signer', (c) => { c.entries[0].authenticode.signers = []; });
bad('five signers', (c) => { c.entries[0].authenticode.signers = ['A', 'B', 'C', 'D', 'E']; });
bad('a signer with a control character', (c) => { c.entries[0].authenticode.signers = ['Google\u0000LLC']; });
bad('a signer with a leading space', (c) => { c.entries[0].authenticode.signers = [' Google LLC']; });
bad('a signer with angle brackets', (c) => { c.entries[0].authenticode.signers = ['<Google LLC>']; });
bad('a source outside winget-pkgs', (c) => { c.entries[0].source.manifests = 'https://evil.example.com/manifests/g/Google/Chrome'; });
bad('a source that is another package\'s folder', (c) => { c.entries[0].source.manifests = 'https://github.com/microsoft/winget-pkgs/tree/master/manifests/m/Mozilla/Firefox'; }, 'winget-pkgs folder');
bad('a vendor link over http', (c) => { c.entries[0].source.vendor = 'http://chromeenterprise.google/'; });
bad('rollback supported without saying how', (c) => { c.entries[1].vendorRollback = { supported: true, method: 'uninstall_then_install_older' }; });
bad('rollback by an unknown method', (c) => { c.entries[1].vendorRollback = { supported: true, method: 'downgrade_in_place', note: 'just install over it' }; });
bad('no vendor rollback without its reason', (c) => { c.entries[0].vendorRollback = { supported: false }; });
bad('a detection rule that runs something', (c) => { c.entries[0].detection = { kind: 'script', script: 'Get-Item x', version: 'package' }; });
bad('a detection display name the agent refuses', (c) => { c.entries[0].detection.name = 'Google"Chrome'; });
bad('a detection rule with a compare (the version strategy is the entry\'s)', (c) => { c.entries[0].detection.compare = 'eq'; });
bad('an uninstall through anything but winget', (c) => { c.entries[0].uninstall.via = 'msiexec'; });
bad('text with a control character', (c) => { c.entries[0].name = 'Google\nChrome'; });
bad('a bad date', (c) => { c.reviewedAt = '2026-13-01'; });
const many = clone(shipped); many.entries = Array.from({ length: 101 }, (_, i) => ({ ...clone(shipped.entries[0]), id: `app-${i}` }));
check('refused: more than 100 entries', !C.parseCuratedCatalog(many).ok);

const tmp = mkdtempSync(path.join(tmpdir(), 'curated-'));
try {
  writeFileSync(path.join(tmp, 'broken.json'), '{ "schema": 1, ');
  const r1 = C.loadCuratedCatalog(path.join(tmp, 'broken.json'));
  check('refused: a file that is not JSON', !r1.ok && /not JSON/.test(r1.errors[0]));
  const r2 = C.loadCuratedCatalog(path.join(tmp, 'missing.json'));
  check('refused: a file that cannot be read', !r2.ok && /could not be read/.test(r2.errors[0]));
  const one = clone(shipped); one.entries[5].wingetId = 'not a package';
  writeFileSync(path.join(tmp, 'one-bad.json'), JSON.stringify(one));
  const r3 = C.loadCuratedCatalog(path.join(tmp, 'one-bad.json'));
  check('one bad entry refuses the whole file, never the other eleven', !r3.ok && !r3.catalog);
  // A valid extension (the documented way to extend: add an entry) passes.
  const ext = clone(shipped);
  ext.entries.push({ ...clone(shipped.entries[0]), id: 'contoso-tool', name: 'Contoso Tool', wingetId: 'Contoso.Tool', source: { ...clone(shipped.entries[0].source), manifests: 'https://github.com/microsoft/winget-pkgs/tree/master/manifests/c/Contoso/Tool' } });
  check('an added entry in the documented format validates', C.parseCuratedCatalog(ext).ok);
} finally { rmSync(tmp, { recursive: true, force: true }); }

// ── The detection rule an install signs ─────────────────────────────────────
const afe = (dv) => ({ appsAndFeatures: dv === undefined ? [] : [{ displayName: 'X', displayVersion: dv, productCode: null }] });
const ff = { detection: { kind: 'display_name', name: 'Mozilla Firefox', match: 'prefix', version: 'package' } };
let d = C.curatedDetection(ff, afe(), '162.0.1');
check('package version: display_name, prefix, at least the package version', JSON.stringify(d) === JSON.stringify({ kind: 'display_name', name: 'Mozilla Firefox', match: 'prefix', compare: 'gte', version: '162.0.1' }), JSON.stringify(d));
check('the rule is one the agent accepts (Detection)', cat.Detection.safeParse(d).success);
const key = { detection: { kind: 'uninstall_key', key: 'VLC media player', version: 'apps_and_features' } };
d = C.curatedDetection(key, afe('3.0.24'), '3.0.24.0');
check('apps_and_features: the manifest\'s DisplayVersion', d?.kind === 'uninstall_key' && d.version === '3.0.24' && d.compare === 'gte');
check('apps_and_features with no DisplayVersion in the manifest: null, never a guess', C.curatedDetection(key, afe(), '3.0.24') === null && C.curatedDetection(key, afe(null), '3.0.24') === null);
check('a DisplayVersion the agent would refuse: null', C.curatedDetection(key, afe('-1; rm'), '3.0.24') === null);
check('a package version the agent would refuse: null', C.curatedDetection(ff, afe(), '1 2') === null);
for (const e of entries) {
  const r = C.curatedDetection(e, afe('1.2.3'), '1.2.3');
  check(`${e.id}: its rule compiles to one the agent accepts`, !!r && cat.Detection.safeParse(r).success);
}

// ── The publisher rule: the agent's, over the shared fixture ────────────────
const cases = JSON.parse(readFileSync(path.join(root, 'tools/windows-installer/internal/action/testdata/publisher-cases.json'), 'utf8')).cases;
check('the shared fixture has its cases', cases.length >= 15);
for (const c of cases) {
  const v = C.publisherMatches({ status: c.status, signer: c.signer }, c.expected, !!c.error);
  check(`publisher: ${c.name}`, v.ok === c.ok && (c.ok || v.reason === c.reason), JSON.stringify(v));
}
check('every shipped signer passes SIGNER_RE, and only exact names match', entries.every((e) => e.authenticode.signers.every((s) => C.SIGNER_RE.test(s) && C.publisherMatches({ status: 'valid', signer: s }, e.authenticode.signers).ok && !C.publisherMatches({ status: 'valid', signer: s.toLowerCase() === s ? s.toUpperCase() : s.toLowerCase() }, e.authenticode.signers).ok)));

// ── In words ────────────────────────────────────────────────────────────────
for (const e of entries) {
  const v = C.curatedView(e);
  check(`${e.id}: untested in words, never "supported"`, /^Untested: not yet run on a real device\./.test(v.validation.words) && !/support/i.test(v.validation.words));
}
const val = C.validationWords({ state: 'validated', at: '2026-12-30', device: 'LAB-1', evidence: 'x', detection: true, deployment: true, verification: true });
check('a validated entry says when, and that all three were run', /2026-12-30/.test(val) && /detection, deployment and verification/.test(val));

// ── The request is closed ───────────────────────────────────────────────────
const dto = C.CuratedInstallDto;
check('request: a catalog id', dto.safeParse({ curatedId: 'mozilla-firefox' }).success);
check('request: an older version may be named (the service allows it only with vendor rollback)', dto.safeParse({ curatedId: 'mozilla-firefox', version: '130.0' }).success);
for (const [why, body] of [
  ['a package id instead', { packageId: 'Mozilla.Firefox' }],
  ['a URL', { curatedId: 'mozilla-firefox', url: 'https://example.com/setup.exe' }],
  ['an installer hash', { curatedId: 'mozilla-firefox', installerSha256: 'a'.repeat(64) }],
  ['a detection rule', { curatedId: 'mozilla-firefox', detection: { kind: 'display_name', name: 'x', match: 'exact', compare: 'gte', version: '1' } }],
  ['a signer', { curatedId: 'mozilla-firefox', signers: ['Evil Corp'] }],
  ['an id with a path', { curatedId: '../mozilla-firefox' }],
  ['an upper-case id', { curatedId: 'Mozilla-Firefox' }],
  ['a version starting with "-"', { curatedId: 'mozilla-firefox', version: '-1' }],
]) check(`request refused: ${why}`, !dto.safeParse(body).success);

// ── The agent's table ───────────────────────────────────────────────────────
try {
  execFileSync(process.execPath, [path.join(root, 'scripts/gen-curated-publishers.mjs'), '--check'], { stdio: 'pipe' });
  check('the agent\'s compiled-in table is what the generator writes from this file', true);
} catch (e) { check('the agent\'s compiled-in table is what the generator writes from this file', false, String(e.stderr ?? e)); }
const goTable = readFileSync(path.join(root, 'tools/windows-installer/internal/action/curated_publishers.go'), 'utf8');
check('every curated package is in the agent\'s table, lower-cased', entries.every((e) => goTable.includes(`${JSON.stringify(e.wingetId.toLowerCase())}:`)));

console.log(`curated catalog: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  FAIL ${f}`); process.exit(1); }

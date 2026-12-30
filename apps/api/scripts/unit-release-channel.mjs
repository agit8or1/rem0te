#!/usr/bin/env node
/**
 * Unit (0.163, §154): release channels and release evidence. No database, no
 * network, no Go. Needs a built dist (`npx nest build`) for release-channel.
 *
 *   - admin/release-channel.ts: the update check's words. Unknown is never
 *     "up to date"; a GitHub behind the code is said to be behind; the
 *     refusal names docs/updates.md; install-record.json is read strictly;
 *   - scripts/release-evidence.mjs: its TUF verifier against a repository
 *     signed here with ed25519 (root rotation, tampering, a wrong key, a
 *     missing role), the SQL classifier, the offline lockfile readers and
 *     the CycloneDX document's determinism;
 *   - the panel updater is gone: no route starts one, and the service has no
 *     deploy step.
 *
 *   node apps/api/scripts/unit-release-channel.mjs
 */
import { createHash, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const rc = require(path.join(here, '..', 'dist', 'admin', 'release-channel.js'));
const ev = await import(path.join(ROOT, 'scripts', 'release-evidence.mjs'));

let pass = 0, fail = 0;
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');

console.log('release-channel: the update check');
const ch = (panel, github, signed) => rc.releaseChannel({ panel, github, signed });
let r = ch('0.163.0', '0.103.0', null);
check(r.state === 'github_behind' && r.hasUpdate === false && /behind/.test(r.message) && !/up to date/i.test(r.message), 'GitHub at v0.103.0 under a v0.163.0 panel: "GitHub is behind", never "up to date"', r.message);
r = ch('0.163.0', '0.164.0', null);
check(r.state === 'newer_published' && r.hasUpdate && r.latest === '0.164.0' && r.latestSource === 'github', 'a newer GitHub release: newer_published');
r = ch('0.163.0', '0.103.0', '0.165.0');
check(r.state === 'newer_published' && r.latestSource === 'signed' && r.latest === '0.165.0', 'a newer signed release record wins over an older GitHub');
r = ch('0.163.0', null, null);
check(r.state === 'unknown' && r.hasUpdate === false && /unknown/.test(r.message), 'nothing read: unknown, never up to date');
r = ch('0.163.0', null, '0.163.0');
check(r.state === 'github_unreadable' && !r.hasUpdate, 'GitHub unread, signed record equal: github_unreadable');
r = ch('0.163.0', 'v0.163.0', '0.163.0');
check(r.state === 'current' && /newest published/.test(r.message), 'equal everywhere (a v tag accepted): current');
r = ch('0.163.0', '0.163.0; rm -rf /', '0.163.0-evil');
check(r.github === null && r.signed === null && r.state === 'unknown', 'anything but x.y.z from a source is not read');
r = ch('garbage', '0.1.0', null);
check(r.state === 'unknown' && !r.hasUpdate, 'an unreadable version.json: unknown');
check(rc.compareDotted('0.10.0', '0.9.9') === 1 && rc.compareDotted('1.0.0', '1.0.0') === 0, 'versions compare numerically, not as text');
check(rc.PANEL_UPDATE_REFUSED.code === 'PANEL_UPDATE_REFUSED' && rc.PANEL_UPDATE_REFUSED.docs === 'docs/updates.md#upgrading-the-panel' && /docs\/updates\.md/.test(rc.PANEL_UPDATE_REFUSED.message),
  'the refusal names the documented path in docs/updates.md');
check(readFileSync(path.join(ROOT, 'docs', 'updates.md'), 'utf8').includes('\n## Upgrading the panel\n'), 'and that section exists');
check(rc.parseInstallRecord({ installerVersion: '0.163.0', commit: 'a'.repeat(40), installedAt: '2026-12-09T10:00:00Z' })?.version === '0.163.0', 'install-record.json: a well-formed record is read');
check(rc.parseInstallRecord({ installerVersion: '0.163.0', installedAt: 'yesterday' }) === null && rc.parseInstallRecord({ installerVersion: '<script>', installedAt: '2026-12-09T10:00:00Z' }) === null && rc.parseInstallRecord([]) === null,
  'install-record.json: anything malformed is "not recorded"');
check(rc.parseInstallRecord({ installerVersion: '0.163.0', commit: '$(id)', installedAt: '2026-12-09T10:00:00Z' })?.commit === null, 'a commit outside its charset is dropped');

console.log('the panel updater is gone');
const ctl = readFileSync(path.join(here, '..', 'src', 'admin', 'update.controller.ts'), 'utf8');
const svc = readFileSync(path.join(here, '..', 'src', 'admin', 'update.service.ts'), 'utf8');
check(/@Get\('progress'\)\s*\n\s*panelUpdateRemoved\(\): never \{\s*\n\s*throw new GoneException\(PANEL_UPDATE_REFUSED\);\s*\n\s*\}/.test(ctl), 'GET progress only refuses (410, the documented path)');
check(!/applyUpdate|git', \['checkout|verify-tag|web\/standalone|'pnpm'|ALLOW_IN_APP_UPDATE|SOURCE_DIR/.test(svc), 'the service has no apply, checkout, build or web deploy');

console.log('release-evidence: canonical JSON and the TUF verifier');
check(ev.canonicalJson({ b: 1, a: ['x', 'q"\\'], c: { z: null, y: true } }) === '{"a":["x","q\\"\\\\"],"b":1,"c":{"y":true,"z":null}}', 'canonical JSON: sorted keys, no whitespace, only " and \\ escaped');
const mk = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
  const key = { keytype: 'ed25519', keyval: { public: raw }, scheme: 'ed25519' };
  return { id: sha(ev.canonicalJson(key)), key, privateKey };
};
const signDoc = (signed, ...keys) => ({ signed, signatures: keys.map((k) => ({ keyid: k.id, sig: edSign(null, Buffer.from(ev.canonicalJson(signed)), k.privateKey).toString('hex') })) });
const R1 = [mk(), mk(), mk()], R2 = [mk(), mk(), mk()], T = mk(), S = mk(), TS = mk(), EVIL = mk();
const rootSigned = (v, roots) => ({
  _type: 'root', spec_version: '1.0.31', version: v, expires: '2027-12-01T00:00:00Z', consistent_snapshot: true,
  keys: Object.fromEntries([...roots, T, S, TS].map((k) => [k.id, k.key])),
  roles: { root: { keyids: roots.map((k) => k.id), threshold: 2 }, targets: { keyids: [T.id], threshold: 1 }, snapshot: { keyids: [S.id], threshold: 1 }, timestamp: { keyids: [TS.id], threshold: 1 } },
});
const root1 = signDoc(rootSigned(1, R1), R1[0], R1[1]);
const root2 = signDoc(rootSigned(2, R2), R1[0], R1[2], R2[0], R2[1]);
const targetsSigned = { _type: 'targets', spec_version: '1.0.31', version: 3, expires: '2027-03-01T00:00:00Z', targets: { 'windows/rem0te-agent.exe': { length: 10, hashes: { sha256: 'a'.repeat(64) }, custom: { version: '0.163.0', commit: 'b'.repeat(40) } }, 'windows/install.ps1': { length: 5, hashes: { sha256: 'c'.repeat(64) } } } };
const build = (over = {}) => {
  const files = {};
  files['1.root.json'] = JSON.stringify(root1);
  files['2.root.json'] = JSON.stringify(over.root2 ?? root2);
  files['3.targets.json'] = JSON.stringify(over.targets ?? signDoc(targetsSigned, T));
  const snapSigned = { _type: 'snapshot', spec_version: '1.0.31', version: 7, expires: '2027-01-01T00:00:00Z', meta: { 'targets.json': { version: 3, ...(over.noHash ? {} : { hashes: { sha256: sha(files['3.targets.json']) } }) } } };
  files['7.snapshot.json'] = JSON.stringify(over.snapshot ?? signDoc(snapSigned, S));
  const tsSigned = { _type: 'timestamp', spec_version: '1.0.31', version: 9, expires: '2026-12-16T00:00:00Z', meta: { 'snapshot.json': { version: 7, hashes: { sha256: sha(files['7.snapshot.json']) } } } };
  files['timestamp.json'] = JSON.stringify(over.timestamp ?? signDoc(tsSigned, TS));
  if (over.after) over.after(files);
  return (f, raw = false) => (files[f] === undefined ? null : raw ? files[f] : JSON.parse(files[f]));
};
let v = ev.verifyRepo(build(), root1);
check(v.verified === true && v.roles.root.version === 2 && v.targets.length === 2 && v.targets.find((t) => t.name === 'windows/rem0te-agent.exe')?.custom?.version === '0.163.0',
  'a good repository verifies from root v1 through a rotation to v2, and names the published agent', JSON.stringify(v.steps));
v = ev.verifyRepo(build({ root2: signDoc(rootSigned(2, R2), R1[0], R2[0], R2[1]) }), root1);
check(v.verified === false && /root v2/.test(v.reason), 'a new root signed by only one old root key: refused');
v = ev.verifyRepo(build({ root2: signDoc(rootSigned(2, R2), R1[0], R1[1], R2[0]) }), root1);
check(v.verified === false, 'a new root not signed by its own keys at threshold: refused');
v = ev.verifyRepo(build({ targets: signDoc(targetsSigned, EVIL) }), root1);
check(v.verified === false && /targets/.test(v.reason), 'targets signed by a key the root does not name: refused');
v = ev.verifyRepo(build({ after: (f) => { f['3.targets.json'] = f['3.targets.json'].replace('"length":10', '"length":11'); } }), root1);
check(v.verified === false, 'targets changed after signing: refused (hash in the snapshot, and the signature)');
v = ev.verifyRepo(build({ noHash: true, after: (f) => { const d = JSON.parse(f['3.targets.json']); d.signed.targets['windows/rem0te-agent.exe'].custom.version = '9.9.9'; f['3.targets.json'] = JSON.stringify(d); } }), root1);
check(v.verified === false && /targets/.test(v.reason), 'a forged custom version with no snapshot hash: the signature still refuses it');
v = ev.verifyRepo(build({ timestamp: signDoc({ _type: 'timestamp', version: 9, meta: {} }, EVIL) }), root1);
check(v.verified === false && /timestamp/.test(v.reason), 'a timestamp signed by another key: refused');
v = ev.verifyRepo(build(), signDoc(rootSigned(1, R1), R1[0]));
check(v.verified === false, 'a "trusted" root below its own threshold: refused');
const reordered = JSON.parse(JSON.stringify(root1)); reordered.signed = Object.fromEntries(Object.entries(reordered.signed).reverse());
check(ev.verifyRepo(build(), reordered).verified === true, 'key order in the stored JSON does not matter (canonical form is signed)');

console.log('release-evidence: the signed targets as a sha256sum file (0.320, §335)');
{
  const good = ev.verifyRepo(build(), root1);
  const t = ev.signedTargetSums(good);
  check(t && t.listed === 2 && t.skipped === 0 && t.text === `${'c'.repeat(64)}  windows/install.ps1\n${'a'.repeat(64)}  windows/rem0te-agent.exe\n`,
    'a verified repository: one "<sha256>  <target>" line per target, sorted by name, the format sha256sum -c reads', JSON.stringify(t));
  check(ev.signedTargetSums(ev.verifyRepo(build({ targets: signDoc(targetsSigned, EVIL) }), root1)) === null, 'an unverified repository: no list at all, never a partial one');
  check(ev.signedTargetSums(null) === null && ev.signedTargetSums({ verified: true }) === null, 'nothing read: null');
  const odd = ev.signedTargetSums({ verified: true, targets: [{ name: '../etc/passwd', sha256: 'a'.repeat(64) }, { name: 'a/../b', sha256: 'a'.repeat(64) }, { name: 'x y', sha256: 'a'.repeat(64) }, { name: 'linux/amd64/rem0te-linux-worker', sha256: null }, { name: 'posix/rustdesk.txt', sha256: 'd'.repeat(64) }] });
  check(odd.listed === 1 && odd.skipped === 4 && odd.text === `${'d'.repeat(64)}  posix/rustdesk.txt\n`, 'a name outside the target charset (traversal, a space) or a target with no SHA-256 is left out and counted', JSON.stringify(odd));
  const evSrc = readFileSync(path.join(ROOT, 'scripts', 'release-evidence.mjs'), 'utf8');
  check(/files\['signed-targets\.sha256'\] = tsums\.text/.test(evSrc) && /const sums = \[\.\.\.Object\.keys\(files\)/.test(evSrc), 'the bundle writes signed-targets.sha256 and its own SHA256SUMS covers it');
}

console.log('release-evidence: migrations, lockfiles, SBOM');
const cls = (sql) => ev.classifyMigration(sql).kind;
check(cls('CREATE TABLE "A" ("id" TEXT NOT NULL); CREATE UNIQUE INDEX "A_x" ON "A"("id"); ALTER TABLE "A" ADD CONSTRAINT "c" CHECK ("id" <> \'\');') === 'additive', 'a new table with its own constraints: additive');
check(cls('ALTER TABLE "B" ADD COLUMN "x" TEXT;') === 'additive', 'a nullable column: additive');
check(cls('ALTER TABLE "B" ADD CONSTRAINT "c" CHECK ("x" > 0);') === 'constraining' && cls('ALTER TABLE "B" ADD CONSTRAINT "c" CHECK ("x" > 0) NOT VALID;') === 'additive', 'a validated CHECK on an existing table constrains; NOT VALID does not');
check(cls('ALTER TABLE "B" ADD COLUMN "y" INT NOT NULL;') === 'constraining' && cls('ALTER TABLE "B" ADD COLUMN "y" INT NOT NULL DEFAULT 0;') === 'additive', 'NOT NULL without a default constrains; with one it does not');
check(cls('ALTER TABLE "B" DROP COLUMN "x";') === 'destructive' && cls('DROP TABLE "B";') === 'destructive' && cls('UPDATE "B" SET "x" = 1;') === 'destructive' && cls('ALTER TABLE "B" RENAME COLUMN "x" TO "y";') === 'destructive', 'drop, update and rename: destructive');
check(cls('CREATE FUNCTION f() RETURNS trigger AS $$ BEGIN DELETE FROM "B"; RETURN NULL; END $$ LANGUAGE plpgsql; -- DROP TABLE "B";') === 'additive', 'a DELETE inside a function body, or a commented DROP, is not the migration\'s own');
const lock = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      x: 1.0.0\n\npackages:\n\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: sha512-AAAA}\n    engines: {node: '>=10'}\n\n  plain@4.5.6:\n    resolution: {integrity: sha512-BBBB}\n\n  peer@1.0.0(react@18.0.0):\n    resolution: {integrity: sha512-CCCC}\n\nsnapshots:\n\n  notme@9.9.9: {}\n";
const pk = ev.pnpmPackages(lock);
check(pk.length === 3 && pk[0].name === '@scope/pkg' && pk[0].version === '1.2.3' && pk[0].integrity === 'sha512-AAAA' && pk[2].name === 'peer' && pk[2].version === '1.0.0', 'pnpm v9 packages: scoped, plain and peer-qualified names; snapshots ignored', JSON.stringify(pk));
const gm = ev.goModules('github.com/a/b v1.0.0 h1:AAA=\ngithub.com/a/b v1.0.0/go.mod h1:BBB=\ngolang.org/x/sys v0.1.0 h1:CCC=\n');
check(gm.length === 2 && gm[0].name === 'github.com/a/b' && gm[1].h1 === 'h1:CCC=', 'go.sum: module lines only, not /go.mod lines');
const bom = ev.cycloneDx({ version: '0.163.0', commit: 'f'.repeat(40), commitDate: '2026-12-09T00:00:00Z', npm: pk, go: gm });
const bom2 = ev.cycloneDx({ version: '0.163.0', commit: 'f'.repeat(40), commitDate: '2026-12-09T00:00:00Z', npm: [...pk].reverse(), go: gm });
check(bom.bomFormat === 'CycloneDX' && bom.specVersion === '1.5' && /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(bom.serialNumber) && bom.components.length === 5,
  'CycloneDX 1.5 with a well-formed serial number', bom.serialNumber);
check(JSON.stringify(bom) === JSON.stringify(bom2) && bom.metadata.timestamp === '2026-12-09T00:00:00Z', 'the same inputs in any order give the same document, timed by the commit, not the clock');
check(bom.components.some((c) => c.purl === 'pkg:npm/%40scope/pkg@1.2.3' && c.hashes?.[0]?.alg === 'SHA-512') && bom.components.some((c) => c.purl === 'pkg:golang/golang.org/x/sys@v0.1.0'), 'purls for npm (scope escaped) and Go, npm integrity as SHA-512');

console.log('release-evidence: never the keys, never the network');
const src = readFileSync(path.join(ROOT, 'scripts', 'release-evidence.mjs'), 'utf8');
const code = src.split('\n').filter((l) => !/^\s*(\*|\/\/)/.test(l)).join('\n');
check(!/\/var\/lib\/rem0te-release|\.pem\b|KEY_DIR|privateKey|createPrivateKey|\bsign\(/.test(code), 'names no key directory, key file or signing call');
check(!/node:https?'|\bfetch\(|node:net'|node:dns'|'curl'|'wget'/.test(code), 'imports no HTTP client and calls no network tool');

console.log('release-evidence: version lookup across merge parents');
{
  const { execFileSync: run } = await import('node:child_process');
  const { mkdtempSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const dir = mkdtempSync(path.join(tmpdir(), 'rem0te-version-history-'));
  try {
    const git = (...args) => run('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    const commit = (version) => {
      writeFileSync(path.join(dir, 'version.json'), JSON.stringify({ version }, null, 2) + '\n');
      git('add', 'version.json');
      git('commit', '-qm', version);
      return git('rev-parse', 'HEAD');
    };
    git('init', '-q', '-b', 'trunk');
    git('config', 'user.name', 'Synthetic test');
    git('config', 'user.email', 'test@example.invalid');
    const base = commit('0.1.0');
    const later = commit('0.1.2');
    git('switch', '-q', '-c', 'earlier', base);
    const earlier = commit('0.1.1');
    commit('0.1.3');
    git('switch', '-q', 'trunk');
    git('merge', '-q', '--no-ff', '-s', 'ours', 'earlier', '-m', 'integrate earlier release history');
    check(ev.resolveRef('0.1.1', dir).sha === earlier,
      'a merged earlier release is found in full history, not its removal or the merge tree');
    check(ev.resolveRef('0.1.2', dir).sha === later, 'a first-parent version still resolves to its introducing commit');
    // A reconciliation can set a version neither parent had. It must
    // remain discoverable even after another change removes that version.
    git('switch', '-q', '-c', 'side');
    commit('0.1.5');
    git('switch', '-q', 'trunk');
    git('merge', '-q', '--no-ff', '--no-commit', '-s', 'ours', 'side');
    const merged = commit('0.1.6');
    commit('0.1.7');
    check(ev.resolveRef('0.1.6', dir).sha === merged, 'a version first set by the merge resolves to that exact merge');
    git('switch', '-q', '-c', 'unmerged');
    commit('0.1.4');
    git('switch', '-q', 'trunk');
    let rejected = false;
    try { ev.resolveRef('0.1.4', dir); } catch { rejected = true; }
    check(rejected, 'an unmerged version cannot be used as release evidence');
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log('release-evidence: the checks pass on the target\'s own tree (0.224.2)');
{
  // From 0.224 the invariants list tracked files with `git ls-files`, and an unpacked archive had no
  // repository, so every bundle from 0.224.0 recorded security-invariants=fail. Build this commit's
  // bundle as the integrator does and require all three checks to pass on its tree.
  const { execFileSync: run } = await import('node:child_process');
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const head = run('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
  const out = mkdtempSync(path.join(tmpdir(), 'rem0te-ev-test-'));
  try {
    run(process.execPath, [path.join(ROOT, 'scripts', 'release-evidence.mjs'), head, '--out', out], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 600_000 });
    const e = JSON.parse(readFileSync(path.join(out, 'evidence.json'), 'utf8'));
    const res = Object.fromEntries((e.checks ?? []).map((c) => [c.name, c.result]));
    check(e.target?.commit === head && ['check-versions', 'security-invariants', 'dev-status'].every((n) => res[n] === 'pass'),
      'a bundle for this commit records check-versions, security-invariants and dev-status as pass', JSON.stringify(res));
  } catch (err) {
    check(false, 'a bundle for this commit records check-versions, security-invariants and dev-status as pass', `${err.message}\n${err.stderr ?? ''}`.slice(0, 2000));
  } finally { rmSync(out, { recursive: true, force: true }); }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

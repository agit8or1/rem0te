#!/usr/bin/env node
/**
 * Unit (0.177, §167): release operations. No database and no Go. It needs
 * npm and the npm registry (as CI's check job has), because what it proves is
 * that npm resolves the tree the installer installs.
 *
 *   - deploy/scripts/install.sh's production-manifest block, run as written
 *     (extracted from the file, with stub `step` / `error`): it generates the
 *     manifest with scripts/make-prod-manifest.mjs (what `pnpm
 *     deploy:manifest` runs) and npm resolves it, exiting 0; a manifest npm
 *     cannot resolve stops it with its message. The file's step order: the
 *     resolution check comes before the first write under ${INSTALL_DIR}, the
 *     target receives that manifest and lockfile and never
 *     apps/api/package.json, and nothing installs prisma separately;
 *   - ioredis is gone: not a dependency, not in the lockfile's api importer,
 *     not imported by any API source, not in the production manifest;
 *   - scripts/release-evidence.mjs's govulncheck reader: only govulncheck's
 *     own summary lines are believed, anything else is unrecognised;
 *   - apps/web/proxy.ts (Next 16's proxy convention): the matcher still
 *     leaves api/ and assist/ to the rewrites, and gates the console.
 *
 *   node apps/api/scripts/unit-release-ops.mjs
 */
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');
const ev = await import(path.join(ROOT, 'scripts', 'release-evidence.mjs'));
const read = (f) => readFileSync(path.join(ROOT, f), 'utf8');

let pass = 0, fail = 0;
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };

// ── install.sh: the step order ───────────────────────────────────────────────
console.log('install.sh: the production manifest, in order');
const inst = read('deploy/scripts/install.sh');
const BEGIN = "# ─── The API's production manifest (0.177)";
const END = '# ─── Deploy built artifacts';
const iBegin = inst.indexOf(BEGIN), iEnd = inst.indexOf(END);
const block = iBegin >= 0 && iEnd > iBegin ? inst.slice(iBegin, iEnd) : '';
const iGen = inst.indexOf('node "${REPO_DIR}/scripts/make-prod-manifest.mjs" -o "${PROD_MANIFEST_DIR}/package.json"');
const iResolve = inst.indexOf('npm install --omit=dev --package-lock-only');
const firstTargetWrite = Math.min(...[/"\$\{INSTALL_DIR\}\/api\//, /"\$\{INSTALL_DIR\}\/version\.json"/, /cd "\$\{INSTALL_DIR\}\/api"/]
  .map((re) => { const m = re.exec(inst); return m ? m.index : Infinity; }));
const iCopy = inst.indexOf('cp "${PROD_MANIFEST_DIR}/package.json" "${PROD_MANIFEST_DIR}/package-lock.json" "${INSTALL_DIR}/api/"');
const iInstall = inst.search(/cd "\$\{INSTALL_DIR\}\/api"\nnpm install --omit=dev --no-audit --no-fund --quiet \\\n {2}\|\| error /);
check(block.length > 0 && iGen > iBegin && iGen < iEnd, 'the block generates the manifest with scripts/make-prod-manifest.mjs into a scratch directory');
check(/^PROD_MANIFEST_DIR="\$\(mktemp -d\)"$/m.test(block), 'the scratch directory is a fresh mktemp -d');
check(iResolve > iGen && iResolve < iEnd && /\(cd "\$\{PROD_MANIFEST_DIR\}" && npm install --omit=dev --package-lock-only[^\n]*\) \\\n {2}\|\| error /.test(block),
  'npm resolves it there (--package-lock-only), and a failure is error(), which exits');
check(!/\|\s*(tail|head|grep)\b/.test(block), 'npm\'s exit code is not hidden behind a pipe');
check(iResolve < firstTargetWrite && iEnd < firstTargetWrite, 'the resolution check runs before anything under ${INSTALL_DIR} is written', `resolve@${iResolve}, first write@${firstTargetWrite}`);
check(!/INSTALL_DIR\}\//.test(block.replace(/^#.*$/gm, '')), 'the block itself writes nothing under ${INSTALL_DIR}');
check(iCopy > iEnd && iInstall > iCopy, 'the target gets that manifest and its lockfile, then npm install --omit=dev, which must succeed');
check(!/cp "\$\{REPO_DIR\}\/apps\/api\/package\.json"/.test(inst), 'apps/api/package.json is never copied to the target');
check(!/npm install prisma/.test(inst), 'nothing installs prisma separately (the manifest pins it to @prisma/client\'s range)');

// ── install.sh: the block, run as written ────────────────────────────────────
const runBlock = (repoDir) => spawnSync('bash', ['-c', [
  'set -euo pipefail',
  'step() { echo "STEP $*"; }',
  'error() { echo "ERROR $*" >&2; exit 1; }',
  block,
  'printf "DIR=%s\\n" "${PROD_MANIFEST_DIR}"',
].join('\n')], { env: { ...process.env, REPO_DIR: repoDir, INSTALL_DIR: '/nonexistent/rem0te-unit-release-ops' }, encoding: 'utf8', timeout: 300_000 });

console.log('install.sh: the manifest block, run against this tree (npm resolves it)');
const ok = runBlock(ROOT);
const dir = /^DIR=(.+)$/m.exec(ok.stdout ?? '')?.[1];
check(ok.status === 0 && !!dir, 'the block exits 0 for this tree', `${ok.status} ${(ok.stderr ?? '').slice(-600)}`);
if (dir) {
  const made = spawnSync(process.execPath, [path.join(ROOT, 'scripts/make-prod-manifest.mjs')], { encoding: 'utf8' }).stdout;
  const manifest = readFileSync(path.join(dir, 'package.json'), 'utf8');
  check(manifest === made, 'the manifest is exactly what pnpm deploy:manifest prints');
  const lock = existsSync(path.join(dir, 'package-lock.json')) ? JSON.parse(readFileSync(path.join(dir, 'package-lock.json'), 'utf8')) : null;
  check(!!lock && lock.lockfileVersion >= 2 && Object.keys(lock.packages ?? {}).length > 50, 'npm wrote a resolved lockfile beside it', String(lock?.lockfileVersion));
  check(!!lock && !Object.keys(lock.packages).some((k) => /node_modules\/ioredis$/.test(k)), 'the resolved tree has no ioredis');
  check(!!lock && Object.keys(lock.packages).some((k) => k === 'node_modules/prisma'), 'the resolved tree has the prisma CLI the migrations use');
  rmSync(dir, { recursive: true, force: true });
}

console.log('install.sh: a manifest npm cannot resolve stops the block');
const bad = mkdtempSync(path.join(tmpdir(), 'rem0te-release-ops-'));
try {
  mkdirSync(path.join(bad, 'scripts'), { recursive: true });
  mkdirSync(path.join(bad, 'apps/api'), { recursive: true });
  cpSync(path.join(ROOT, 'scripts/make-prod-manifest.mjs'), path.join(bad, 'scripts/make-prod-manifest.mjs'));
  cpSync(path.join(ROOT, 'pnpm-workspace.yaml'), path.join(bad, 'pnpm-workspace.yaml'));
  const api = JSON.parse(read('apps/api/package.json'));
  api.dependencies = { ...api.dependencies, zod: '^999.0.0' };
  writeFileSync(path.join(bad, 'apps/api/package.json'), JSON.stringify(api, null, 2));
  const r = spawnSync('bash', ['-c', ['set -euo pipefail', 'step() { :; }', 'error() { echo "ERROR $*" >&2; exit 1; }', block, 'echo REACHED'].join('\n')],
    { env: { ...process.env, REPO_DIR: bad, INSTALL_DIR: '/nonexistent/rem0te-unit-release-ops' }, encoding: 'utf8', timeout: 300_000 });
  check(r.status !== 0 && /ERROR npm cannot resolve the API's production manifest/.test(r.stderr ?? '') && !/REACHED/.test(r.stdout ?? ''),
    'zod ^999 is refused: the block exits non-zero with its message and goes no further', `${r.status} ${(r.stderr ?? '').slice(-300)}`);
} finally { rmSync(bad, { recursive: true, force: true }); }

// ── ioredis ──────────────────────────────────────────────────────────────────
console.log('ioredis: removed');
const apiPkg = JSON.parse(read('apps/api/package.json'));
check(!('ioredis' in (apiPkg.dependencies ?? {})) && !('ioredis' in (apiPkg.devDependencies ?? {})), 'apps/api/package.json does not depend on ioredis');
const lockText = read('pnpm-lock.yaml');
check(!/^\s+ioredis:/m.test(lockText) && !/^\s+ioredis@/m.test(lockText), 'pnpm-lock.yaml has no ioredis');
const files = [];
const walk = (d) => { for (const n of readdirSync(d)) { const f = path.join(d, n); if (statSync(f).isDirectory()) walk(f); else if (/\.(ts|js|mjs)$/.test(n)) files.push(f); } };
walk(path.join(ROOT, 'apps/api/src'));
const importers = files.filter((f) => /['"](ioredis|redis)['"]/.test(readFileSync(f, 'utf8')));
check(files.length > 100 && importers.length === 0, 'no API source names ioredis or redis as a module', importers.join(', '));

// ── govulncheck reports ──────────────────────────────────────────────────────
console.log('release-evidence: govulncheck reports');
const s = ev.summarizeGovulncheck;
const NONE = 'Go: go1.27.4\nScanner: govulncheck@v1.11.0\nDB: https://vuln.go.dev\nDB updated: 2026-12-04 21:12:45 +0000 UTC\n\nNo vulnerabilities found.\n';
check(s(NONE).result === 'none' && s(NONE).affected === 0, '"No vulnerabilities found." is none');
check(s('=== Symbol Results ===\n\nYour code is affected by 0 vulnerabilities.\nThis scan also found 2 vulnerabilities in packages you import\n').result === 'none',
  'affected by 0 (vulnerable packages imported but not called) is none, as govulncheck itself says');
const two = s('Vulnerability #1: GO-2026-0001\n...\nYour code is affected by 2 vulnerabilities from 1 module.\n');
check(two.result === 'affected' && two.affected === 2, 'affected by 2 is affected, with the count');
check(s('Your code is affected by 1 vulnerability from the Go standard library.').affected === 1, 'the singular form is read');
for (const t of ['', 'govulncheck: loading packages: exit status 1', 'No vulnerabilities found? maybe', 'Scanning your code and 40 packages...\n'])
  check(s(t).result === 'unrecognised' && s(t).affected === null, `unrecognised, never a pass: ${JSON.stringify(t.slice(0, 40))}`);
check(s('Your code is affected by 3 vulnerabilities.\nNo vulnerabilities found.\n').result === 'affected', 'an affected line wins over a stray "none" line');
check(ev.GOVULN_NAME_RE.test('govulncheck-windows.txt') && ev.GOVULN_NAME_RE.test('govulncheck-darwin.txt') && !ev.GOVULN_NAME_RE.test('govulncheck-freebsd.txt') && !ev.GOVULN_NAME_RE.test('../govulncheck-linux.txt'),
  'a report is named for one of the three OSes, and nothing else');

console.log('release-evidence: a bundle with three reports');
const sha = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).stdout.trim();
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-release-ops-ev-'));
try {
  for (const os of ['windows', 'linux', 'darwin']) writeFileSync(path.join(work, `govulncheck-${os}.txt`), NONE);
  const out = path.join(work, 'out');
  const args = [path.join(ROOT, 'scripts/release-evidence.mjs'), sha, '--skip-checks', '--out', out, ...['windows', 'linux', 'darwin'].flatMap((os) => ['--govulncheck', path.join(work, `govulncheck-${os}.txt`)])];
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' });
  const e = r.status === 0 ? JSON.parse(readFileSync(path.join(out, 'evidence.json'), 'utf8')) : null;
  check(r.status === 0 && e?.vulnerabilities?.go?.map((g) => `${g.goos}:${g.result}`).join(',') === 'darwin:none,linux:none,windows:none',
    'evidence.json records each OS\'s result, sorted', `${r.status} ${r.stderr}`);
  const sums = r.status === 0 ? readFileSync(path.join(out, 'SHA256SUMS'), 'utf8') : '';
  check(/ {2}govulncheck\/govulncheck-windows\.txt$/m.test(sums) && readFileSync(path.join(out, 'govulncheck/govulncheck-linux.txt'), 'utf8') === NONE,
    'the reports are copied byte for byte and listed in SHA256SUMS');
  check(r.status === 0 && /govulncheck\): darwin none, linux none, windows none/.test(readFileSync(path.join(out, 'release-notes.md'), 'utf8')), 'the draft notes say so');
  writeFileSync(path.join(work, 'govulncheck-linux.txt'), 'govulncheck: network unreachable\n');
  const r2 = spawnSync(process.execPath, [...args.slice(0, 4), path.join(work, 'out2'), ...args.slice(5)], { cwd: ROOT, encoding: 'utf8' });
  check(r2.status === 1, 'an unrecognised report makes the script exit 1, like a failed check', String(r2.status));
  const r3 = spawnSync(process.execPath, [path.join(ROOT, 'scripts/release-evidence.mjs'), sha, '--skip-checks', '--out', path.join(work, 'out3'), '--govulncheck', path.join(work, 'govulncheck-linux.txt'), '--govulncheck', path.join(work, 'govulncheck-linux.txt')], { cwd: ROOT, encoding: 'utf8' });
  check(r3.status === 2 && /two reports for linux/.test(r3.stderr), 'two reports for one OS are refused');
  writeFileSync(path.join(work, 'vulns.txt'), NONE);
  const r4 = spawnSync(process.execPath, [path.join(ROOT, 'scripts/release-evidence.mjs'), sha, '--skip-checks', '--out', path.join(work, 'out4'), '--govulncheck', path.join(work, 'vulns.txt')], { cwd: ROOT, encoding: 'utf8' });
  check(r4.status === 2 && /govulncheck-<windows\|linux\|darwin>\.txt/.test(r4.stderr), 'a report not named for its OS is refused');
} finally { rmSync(work, { recursive: true, force: true }); }

// ── apps/web/proxy.ts ────────────────────────────────────────────────────────
console.log('apps/web/proxy.ts: Next 16\'s proxy convention');
const proxy = read('apps/web/proxy.ts');
check(!existsSync(path.join(ROOT, 'apps/web/middleware.ts')) && !existsSync(path.join(ROOT, 'apps/web/src/middleware.ts')), 'no middleware.ts remains (Next refuses both files at once)');
check(/^export function proxy\(request: NextRequest\) \{$/m.test(proxy) && !/export (?:function|const) middleware\b/.test(proxy) && !/export const runtime\b/.test(proxy),
  'it exports proxy (never middleware) and sets no runtime');
const pat = /matcher: \['([^']+)'\]/.exec(proxy)?.[1]?.replace(/\\\\/g, '\\');
const matcher = pat ? new RegExp(`^${pat}$`) : null;
check(!!matcher, 'one matcher', String(pat));
if (matcher) {
  for (const p of ['/api/v1/chat/x/attachments', '/api/v1/auth/login', '/assist/', '/assist/chat/files', '/_next/static/chunks/a.js', '/docs-img/a.png', '/world-basemap.json'])
    check(!matcher.test(p), `${p} is not matched (left to the rewrites or served as is)`);
  for (const p of ['/', '/dashboard', '/endpoints/abc', '/assistant', '/apiary', '/login'])
    check(matcher.test(p), `${p} goes through the gate`);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
/**
 * Unit tests for 0.187 (§177): the GitHub Actions audit
 * (scripts/lib/workflow-audit.mjs), the scan gate (scripts/scan-gate.mjs) and
 * the production SBOM (scripts/sbom.mjs). No network, no database.
 *
 *   node scripts/unit-security-scans.mjs
 */
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ruffPolicyOK } from './lib/ruff-policy.mjs';
import { auditWorkflow, runScripts, usesOf } from './lib/workflow-audit.mjs';
import { gateGitleaks, gateGovulncheck, gateOsv, gateSemgrep, gateTrivy, parseJsonStream, readSemgrepExceptions } from './scan-gate.mjs';
import { parsePnpmGraph, pnpmProdClosure, productionSbom, snapshotKey } from './sbom.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${e.message.split('\n').join('\n      ')}`); }
};

t('OSS scanner uses pinned Bookworm stages and the installer toolchain', () => {
  const recipe = readFileSync(join(ROOT, '.oss-scanner/Dockerfile'), 'utf8');
  const moduleText = readFileSync(join(ROOT, 'tools/windows-installer/go.mod'), 'utf8');
  const go = moduleText.match(/^toolchain go(\d+\.\d+\.\d+)$/m)?.[1];
  assert.ok(go);
  const stages = recipe.split('\n').filter((line) => /^\s*FROM\s/i.test(line));
  assert.equal(stages.length, 3);
  const [compiler, rust, node] = stages;
  assert.equal(compiler.split('@')[0], `FROM golang:${go}-bookworm`);
  assert.match(compiler, /^FROM golang:\d+\.\d+\.\d+-bookworm@sha256:[a-f0-9]{64} AS go-tools$/);
  assert.match(rust, /^FROM rust:1\.\d+\.\d+-bookworm@sha256:[a-f0-9]{64} AS rust-tools$/);
  assert.match(node, /^FROM node:22\.\d+\.\d+-bookworm@sha256:[a-f0-9]{64}$/);
  for (const [stage, dir] of [['go-tools', 'go'], ['rust-tools', 'rustup'], ['rust-tools', 'cargo']]) {
    assert.ok(recipe.split('\n').includes(`COPY --from=${stage} /usr/local/${dir} /usr/local/${dir}`));
  }
  assert.match(recipe, /\bGOTOOLCHAIN=local\b/);
  assert.doesNotMatch(recipe, /sh\.rustup\.rs|go\.dev\/dl\//i);
});

t('OSS scanner verifies the workspace pnpm archive before invoking it offline', () => {
  const recipe = readFileSync(join(ROOT, '.oss-scanner/Dockerfile'), 'utf8');
  const { packageManager } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const pin = recipe.match(/^RUN corepack enable pnpm && corepack install --global (pnpm@(\d+\.\d+\.\d+))\+sha512\.[a-f0-9]{128}$/m);
  assert.ok(pin);
  assert.equal(pin[1], packageManager);
  const bootstrap = [
    pin[0],
    'ENV COREPACK_ENABLE_NETWORK=0',
    `RUN test "$(pnpm --version)" = "${pin[2]}"`,
  ].join('\n');
  assert.ok(recipe.includes(bootstrap));
  assert.ok(recipe.indexOf(bootstrap) < recipe.indexOf('RUN pnpm install --frozen-lockfile'));
  assert.doesNotMatch(recipe, /\bnpm\s+(?:install|i|add)\b/i);
});

t('the installer bootstraps only the workspace pnpm with the scanner digest', () => {
  const read = (path) => readFileSync(join(ROOT, path), 'utf8');
  const manifest = JSON.parse(read('deploy/pnpm-bootstrap/package.json'));
  const { packages } = JSON.parse(read('deploy/pnpm-bootstrap/package-lock.json'));
  const pkg = packages['node_modules/pnpm'];
  const manager = JSON.parse(read('package.json')).packageManager;
  assert.equal(manager, `pnpm@${pkg.version}`);
  assert.deepEqual(manifest.dependencies, { pnpm: pkg.version });
  assert.deepEqual(packages[''].dependencies, manifest.dependencies);
  assert.deepEqual(Object.keys(packages).sort(), ['', 'node_modules/pnpm']);
  assert.equal(pkg.resolved, `https://registry.npmjs.org/pnpm/-/pnpm-${pkg.version}.tgz`);
  const digest = read('.oss-scanner/Dockerfile').match(/\+sha512\.([a-f0-9]{128})$/m)?.[1];
  assert.ok(digest);
  assert.equal(pkg.integrity, 'sha512-' + Buffer.from(digest, 'hex').toString('base64'));
  const script = read('deploy/scripts/install.sh');
  assert.ok(script.includes('deploy/pnpm-bootstrap/"{package.json,package-lock.json}'));
  assert.match(script, /^    npm ci --ignore-scripts --engine-strict --no-audit --no-fund$/m);
  assert.doesNotMatch(script, /\bnpm\s+(?:install|i|add)\b[^\n]*\bpnpm\b/);
});

t('the NodeSource installer checks the pinned script in private storage before running it', () => {
  const script = readFileSync(join(ROOT, 'deploy/scripts/install.sh'), 'utf8');
  const start = script.indexOf('  step "Installing Node.js 22…"');
  const end = script.indexOf('  apt-get install -y nodejs', start);
  assert.ok(start >= 0 && end > start);
  const setup = script.slice(start, end);
  assert.doesNotMatch(script, /curl[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/);
  const lines = setup.split('\n').map((s) => s.trim());
  assert.ok(lines.includes('setup_dir="$(mktemp -d)"'));
  assert.ok(lines.includes("trap 'rm -rf -- \"$setup_dir\"' EXIT"));
  assert.equal(lines.filter((line) => line.startsWith('bash ')).length, 1);
  const run = lines.indexOf('bash "$setup_dir/setup_22.x"');
  assert.ok(run >= 6);
  assert.equal(lines[run - 1], '| sha256sum --check --status - || error "NodeSource setup checksum mismatch"');
  assert.equal(lines[run - 2], `printf '%s  %s\\n' '575583bbac2fccc0b5edd0dbc03e222d9f9dc8d724da996d22754d6411104fd1' "$setup_dir/setup_22.x" \\`);
  assert.equal(lines[run - 3], '|| error "NodeSource setup download failed"');
  assert.equal(lines[run - 4], "'https://raw.githubusercontent.com/nodesource/distributions/c6e581b0d24e5d043476ddb947d70e6fe10e83c9/scripts/deb/setup_22.x' \\");
  assert.equal(lines[run - 5], '--output "$setup_dir/setup_22.x" \\');
});

console.log('workflow audit');
const SHA = 'a'.repeat(40);
const good = `name: x
on:
  push:
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      BASE: \${{ github.event.before }}
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:${'b'.repeat(64)}
      - run: echo "$BASE"
      - run: |
          echo "\${{ runner.temp }}"
          echo "\${{ matrix.os }}"
`;
t('a pinned, permissioned workflow with event values in env passes', () => assert.deepEqual(auditWorkflow(good, 'good'), []));
t('a tag, a branch, a short SHA and a SHA without its version comment are each refused', () => {
  for (const u of ['actions/checkout@v7', 'actions/checkout@main', 'actions/checkout@abc1234', `actions/checkout@${SHA}`]) {
    const p = auditWorkflow(good.replace(`actions/checkout@${SHA} # v7.0.1`, u), 'w');
    assert.equal(p.length, 1, `${u}: ${p}`);
    assert.match(p[0], /not pinned/);
  }
});
t('a docker action by tag is refused', () => {
  assert.match(auditWorkflow(good.replace(/docker:\/\/alpine@sha256:b+/, 'docker://alpine:3'), 'w')[0], /docker action not pinned/);
});
t('a workflow without top-level permissions is refused', () => {
  assert.match(auditWorkflow(good.replace('permissions:\n  contents: read\n', ''), 'w').join('\n'), /no top-level permissions/);
});
t('job-level permissions alone do not count as top-level', () => {
  const s = good.replace('permissions:\n  contents: read\n', '').replace('    runs-on: ubuntu-latest\n', '    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n');
  assert.match(auditWorkflow(s, 'w').join('\n'), /no top-level permissions/);
});
t('github.event in a single-line run: is refused', () => {
  const p = auditWorkflow(good.replace('- run: echo "$BASE"', '- run: echo "${{ github.event.pull_request.title }}"'), 'w');
  assert.match(p.join('\n'), /interpolated into run/);
});
t('github.event in a block run: is refused, at the run: line', () => {
  const p = auditWorkflow(good.replace('echo "${{ matrix.os }}"', 'echo "${{ github.event.issue.body }}"'), 'w');
  assert.equal(p.length, 1);
  assert.match(p[0], /:16: .*interpolated into run/);
});
t('github.head_ref in run: is refused', () => {
  assert.match(auditWorkflow(good.replace('echo "$BASE"', 'git switch ${{ github.head_ref }}'), 'w').join('\n'), /interpolated/);
});
t('a block run ends where its indentation ends', () => {
  const r = runScripts('    steps:\n      - run: |\n          a\n\n          b\n      - name: next\n        env:\n          X: ${{ github.event.before }}\n');
  assert.equal(r.length, 1);
  assert.ok(!r[0].body.includes('github.event'));
});
t('pull_request_target and workflow_run triggers are refused', () => {
  assert.match(auditWorkflow(good.replace('  push:\n', '  pull_request_target:\n'), 'w').join('\n'), /pull_request_target/);
  assert.match(auditWorkflow(good.replace('  push:\n', '  workflow_run:\n    workflows: [CI]\n'), 'w').join('\n'), /workflow_run/);
});
t('usesOf reads quoted values and the comment', () => {
  assert.deepEqual(usesOf(`      - uses: 'actions/x@${SHA}' # v1\n`).map((u) => u.value), [`actions/x@${SHA} # v1`]);
});
t('every workflow in .github/workflows passes', () => {
  const dir = join(ROOT, '.github/workflows');
  const files = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
  assert.ok(files.length >= 8, `only ${files.length} workflows`);
  const problems = files.flatMap((f) => auditWorkflow(readFileSync(join(dir, f), 'utf8'), f));
  assert.deepEqual(problems, []);
});

console.log('\nscan gate');
t('gitleaks: a format rule blocks, generic-api-key reports, and no secret is in the row', () => {
  const rows = gateGitleaks([
    { RuleID: 'aws-access-token', File: 'a.js', StartLine: 3, Commit: 'c'.repeat(40), Secret: 'AKIAREALLYSECRET' },
    { RuleID: 'generic-api-key', File: 'b.js', StartLine: 9, Secret: 'abcdef0123456789' },
  ]);
  assert.deepEqual(rows.map((r) => r.blocking), [true, false]);
  assert.ok(!JSON.stringify(rows).includes('AKIAREALLYSECRET') && !JSON.stringify(rows).includes('abcdef0123456789'));
});
const osv = (maxSev, fixed, dbSev) => ({ results: [{ source: { path: '/x/pnpm-lock.yaml' }, packages: [{
  package: { name: 'lib', version: '1.0.0', ecosystem: 'npm' },
  vulnerabilities: [{ id: 'GHSA-1', ...(dbSev ? { database_specific: { severity: dbSev } } : {}),
    affected: [{ package: { name: 'lib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, ...(fixed ? [{ fixed: '1.0.1' }] : [])] }] }] }],
  groups: [{ ids: ['GHSA-1'], ...(maxSev ? { max_severity: maxSev } : {}) }],
}] }] });
t('osv: high with a fix blocks; high without a fix, medium, and an unscored advisory do not', () => {
  assert.equal(gateOsv(osv('7.5', true))[0].blocking, true);
  assert.equal(gateOsv(osv('9.8', false))[0].blocking, false);
  assert.equal(gateOsv(osv('5.3', true))[0].blocking, false);
  assert.equal(gateOsv(osv(null, true))[0].blocking, false);
  assert.equal(gateOsv(osv(null, true, 'CRITICAL'))[0].blocking, true);
  assert.deepEqual(gateOsv({ results: [] }), []);
});
t('trivy: high/critical with a fix and high secrets block; misconfigurations never', () => {
  const rows = gateTrivy({ Results: [{ Target: 'pnpm-lock.yaml', Vulnerabilities: [
    { VulnerabilityID: 'CVE-1', PkgName: 'a', InstalledVersion: '1', FixedVersion: '2', Severity: 'CRITICAL' },
    { VulnerabilityID: 'CVE-2', PkgName: 'b', InstalledVersion: '1', FixedVersion: '', Severity: 'HIGH' },
    { VulnerabilityID: 'CVE-3', PkgName: 'c', InstalledVersion: '1', FixedVersion: '2', Severity: 'MEDIUM' },
  ], Secrets: [{ RuleID: 'aws-access-key-id', StartLine: 1, Severity: 'CRITICAL' }],
  Misconfigurations: [{ ID: 'DS-0002', Status: 'FAIL', Severity: 'HIGH' }, { ID: 'DS-0001', Status: 'PASS', Severity: 'HIGH' }] }] });
  assert.deepEqual(rows.map((r) => [r.id, r.blocking]), [['CVE-1', true], ['CVE-2', false], ['CVE-3', false], ['aws-access-key-id', true], ['DS-0002', false]]);
});
t('govulncheck: a called, fixable vulnerability blocks; imported-only does not', () => {
  const stream = `{"config":{"scanner_name":"govulncheck"}}\n{"finding":{"osv":"GO-1","fixed_version":"v1.2.3","trace":[{"module":"m","version":"v1.0.0","package":"m/p","function":"F"}]}}\n{"finding":{"osv":"GO-2","fixed_version":"v2","trace":[{"module":"n","version":"v1","package":"n/p"}]}}\n{"finding":{"osv":"GO-3","trace":[{"module":"o","version":"v1","function":"G"}]}}`;
  const objs = parseJsonStream(stream);
  assert.equal(objs.length, 4);
  assert.deepEqual(gateGovulncheck(objs).map((r) => [r.id, r.blocking]), [['GO-1', true], ['GO-2', false], ['GO-3', false]]);
});
t('a JSON stream with braces inside strings parses; a truncated one throws', () => {
  assert.equal(parseJsonStream('{"a":"}{"}\n{"b":"\\"{"}').length, 2);
  assert.throws(() => parseJsonStream('{"a":1}{"b":'), /truncated/);
});

console.log('\nproduction SBOM');
const LOCK = `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      typescript:
        specifier: ^5
        version: 5.9.3

  apps/api:
    dependencies:
      '@scope/core':
        specifier: ^1
        version: 1.0.0(peer@2.0.0)
      shared:
        specifier: ^1
        version: 1.1.0
      ws-link:
        specifier: workspace:*
        version: link:../other
    devDependencies:
      devonly:
        specifier: ^3
        version: 3.0.0

  apps/web:
    dependencies:
      shared:
        specifier: ^1
        version: 1.1.0
    optionalDependencies:
      opt:
        specifier: ^1
        version: 1.0.0

packages:

  '@scope/core@1.0.0':
    resolution: {integrity: sha512-AAAA}

  shared@1.1.0:
    resolution: {integrity: sha512-BBBB}

snapshots:

  '@scope/core@1.0.0(peer@2.0.0)':
    dependencies:
      peer: 2.0.0
      str-cjs: string-width@4.2.3

  devonly@3.0.0:
    dependencies:
      devdep: 1.0.0

  devdep@1.0.0: {}

  opt@1.0.0: {}

  peer@2.0.0: {}

  shared@1.1.0: {}

  string-width@4.2.3: {}

  typescript@5.9.3: {}
`;
t('the lockfile graph is read: importers by section, snapshots with their dependencies', () => {
  const g = parsePnpmGraph(LOCK);
  assert.equal(g.importers['apps/api'].dependencies['@scope/core'], '1.0.0(peer@2.0.0)');
  assert.equal(g.importers['apps/api'].devDependencies.devonly, '3.0.0');
  assert.deepEqual(g.snapshots['@scope/core@1.0.0(peer@2.0.0)'].dependencies, { peer: '2.0.0', 'str-cjs': 'string-width@4.2.3' });
  assert.deepEqual(g.snapshots['opt@1.0.0'], {});
});
t('snapshot keys: a plain version, a peer suffix, an alias and a workspace link', () => {
  assert.equal(snapshotKey('a', '1.0.0'), 'a@1.0.0');
  assert.equal(snapshotKey('a', '1.0.0(p@2.0.0)'), 'a@1.0.0(p@2.0.0)');
  assert.equal(snapshotKey('str-cjs', 'string-width@4.2.3'), 'string-width@4.2.3');
  assert.equal(snapshotKey('@s/x', '@s/y@1.0.0'), '@s/y@1.0.0');
  assert.equal(snapshotKey('w', 'link:../w'), null);
});
t('the production closure takes dependencies and optional ones, transitively, and no devDependencies', () => {
  const c = pnpmProdClosure(LOCK);
  assert.deepEqual([...c.keys()].sort(), ['@scope/core@1.0.0', 'opt@1.0.0', 'peer@2.0.0', 'shared@1.1.0', 'string-width@4.2.3']);
  assert.deepEqual([...c.get('shared@1.1.0')].sort(), ['api', 'web']);
  assert.deepEqual([...c.get('opt@1.0.0')], ['web']);
  assert.ok(!c.has('devonly@3.0.0') && !c.has('devdep@1.0.0') && !c.has('typescript@5.9.3'));
});
const GOSUM = 'example.com/a v1.0.0 h1:AAAA=\nexample.com/a v1.0.0/go.mod h1:BBBB=\nexample.com/old v0.9.0 h1:CCCC=\n';
const args = { version: '0.187.0', commit: 'f'.repeat(40), commitDate: '2026-12-10T00:00:00Z', lock: LOCK, gosum: GOSUM };
t('the SBOM is CycloneDX 1.5, each component says who uses it, and Go is what is compiled in', () => {
  const b = productionSbom({ ...args, goCompiled: new Set(['example.com/a@v1.0.0']) });
  assert.equal(b.bomFormat, 'CycloneDX');
  assert.equal(b.specVersion, '1.5');
  const by = Object.fromEntries(b.components.map((c) => [c.purl, c.properties.find((p) => p.name === 'rem0te:used-by').value]));
  assert.equal(by['pkg:npm/shared@1.1.0'], 'api,web');
  assert.equal(by['pkg:golang/example.com/a@v1.0.0'], 'agent');
  assert.ok(!('pkg:golang/example.com/old@v0.9.0' in by));
  assert.ok(b.components.find((c) => c.purl === 'pkg:npm/%40scope/core@1.0.0').hashes, 'integrity carried');
  assert.match(b.metadata.properties[0].value, /no devDependencies/);
});
t('without go list, every go.sum module is listed and the document says so', () => {
  const b = productionSbom({ ...args, goCompiled: null });
  assert.equal(b.components.filter((c) => c.purl.startsWith('pkg:golang/')).length, 2);
  assert.match(b.metadata.properties[0].value, /every module in tools\/windows-installer\/go.sum/);
});
t('the same input gives the same bytes', () => {
  assert.equal(JSON.stringify(productionSbom({ ...args, goCompiled: null })), JSON.stringify(productionSbom({ ...args, goCompiled: null })));
});
t('the real lockfile: the API ships @nestjs/core and Prisma\'s client, never typescript, eslint or @nestjs/cli', () => {
  const c = pnpmProdClosure(readFileSync(join(ROOT, 'pnpm-lock.yaml'), 'utf8'));
  const names = new Set([...c.keys()].map((k) => k.slice(0, k.lastIndexOf('@'))));
  for (const n of ['@nestjs/core', '@prisma/client', 'next', 'react']) assert.ok(names.has(n), `missing ${n}`);
  for (const n of ['typescript', 'eslint', '@nestjs/cli', 'prettier']) assert.ok(!names.has(n), `dev dependency ${n} is in the closure`);
});

console.log('\nAES-GCM tag length (Semgrep gcm-no-tag-length, fixed in 0.187)');
{
  const { sealSecret, openSecret } = await import('../apps/api/src/common/secret-box.ts');
  const KEY = 'ab'.repeat(32);
  const sealed = sealSecret(KEY, 'rem0te-ai-key-v1', 'not a real secret');
  t('a sealed value opens with its full 16-byte tag', () => assert.equal(openSecret(KEY, 'rem0te-ai-key-v1', sealed), 'not a real secret'));
  t('a tag cut to 4 bytes is refused before any guessing can start', () => {
    const [iv, tag, e] = sealed.split(':');
    assert.throws(() => openSecret(KEY, 'rem0te-ai-key-v1', `${iv}:${tag.slice(0, 8)}:${e}`), /tag length|authentication/i);
  });
  t('every AES-GCM decipher in apps/api/src fixes the tag at 16 bytes', () => {
    const files = [];
    const walk = (d) => { for (const n of readdirSync(join(ROOT, d), { withFileTypes: true })) { if (n.isDirectory()) walk(`${d}/${n.name}`); else if (n.name.endsWith('.ts')) files.push(`${d}/${n.name}`); } };
    walk('apps/api/src');
    const sites = files.flatMap((f) => (readFileSync(join(ROOT, f), 'utf8').match(/createDecipheriv\(.*$/gm) ?? []).map((m) => [f, m]));
    assert.ok(sites.length >= 6, `only ${sites.length} sites`);
    // 0.292.3 (owner, 2026-12-24): the tag-length rule applies to AES-GCM, the
    // only mode here with a tag. A decipher in any other mode is refused unless
    // it is one of the exact sites below, each with its reason. SNMPv3 USM
    // privacy is AES-128-CFB by RFC 3826 and has no tag to fix.
    const NON_GCM = [['apps/api/src/network-monitors/snmp.ts', 'aes-128-cfb']];
    const gcm = sites.filter(([, m]) => /createDecipheriv\(\s*'aes-256-gcm'/.test(m));
    const other = sites.filter((s) => !gcm.includes(s));
    assert.ok(gcm.length >= 6, 'expected at least six GCM sites');
    assert.deepEqual(other, [['apps/api/src/network-monitors/snmp.ts',
      "createDecipheriv('aes-128-cfb', privKey.subarray(0, 16), aesIv(boots, time, salt));"]]);
    assert.deepEqual(gcm.filter(([, m]) => !/authTagLength: 16/.test(m)), []);
    assert.deepEqual(other.filter(([f, m]) => !NON_GCM.some(([nf, mode]) => nf === f && m.includes(`'${mode}'`))), []);
  });
  t('the non-GCM decipher list names only sites that exist, in the mode they use', () => {
    const snmp = readFileSync(join(ROOT, 'apps/api/src/network-monitors/snmp.ts'), 'utf8');
    const auth = snmp.indexOf("if (!verifyV3(b, p, cfg.auth, keys.auth)) throw new SnmpError('auth',");
    assert.ok(auth >= 0 && snmp.indexOf('plain = aesDecrypt(keys.priv,') > auth);
    assert.match(snmp, /createDecipheriv\('aes-128-cfb'/);
  });
}

console.log('\nSemgrep gate (0.195)');
{
  const rule = (id, level, conf) => ({ id, defaultConfiguration: { level }, properties: conf ? { tags: [`${conf} CONFIDENCE`] } : {} });
  const res = (ruleId, uri, line, extra = {}) => ({ ruleId, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }], ...extra });
  const report = (results, rules, invocations = [{ executionSuccessful: true, toolExecutionNotifications: [] }]) =>
    ({ version: '2.1.0', runs: [{ tool: { driver: { name: 'Semgrep OSS', rules } }, invocations, results }] });
  const rules = [rule('r.high', 'error', 'HIGH'), rule('r.custom', 'error'), rule('r.med', 'error', 'MEDIUM'), rule('r.low', 'error', 'LOW'), rule('r.warn', 'warning', 'HIGH')];
  const none = { accepted: [], knownParseErrors: [] };
  // 0.225 (§220): every entry carries evidence, an owner and a review date.
  const soon = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
  const gov = { evidence: 'triaged in this test', owner: 'agit8or1', review: soon };
  const blocks = (rows) => rows.filter((r) => r.blocking).map((r) => r.id);
  t('a clean report passes', () => assert.deepEqual(blocks(gateSemgrep(report([], rules), none)), []));
  t('an error-level, high-confidence result blocks', () => assert.deepEqual(blocks(gateSemgrep(report([res('r.high', 'a.ts', 1)], rules), none)), ['r.high']));
  t('an error-level rule with no stated confidence (our own rules) blocks', () => assert.deepEqual(blocks(gateSemgrep(report([res('r.custom', 'a.ts', 1)], rules), none)), ['r.custom']));
  t('medium or low confidence, or warning level, is listed, not blocking', () => {
    const rows = gateSemgrep(report([res('r.med', 'a.ts', 1), res('r.low', 'b.ts', 2), res('r.warn', 'c.ts', 3)], rules), none);
    assert.equal(rows.length, 3); assert.deepEqual(blocks(rows), []);
  });
  t('an inline nosemgrep (a SARIF suppression) is not a finding', () => assert.deepEqual(gateSemgrep(report([res('r.high', 'a.ts', 1, { suppressions: [{ kind: 'inSource' }] })], rules), none), []));
  t('an accepted exception names one rule at one path, and only that', () => {
    const ex = readSemgrepExceptions(JSON.stringify({ accepted: [{ rule: 'r.high', path: 'a.ts', reason: 'triaged: constant input only', ...gov }] }));
    assert.deepEqual(blocks(gateSemgrep(report([res('r.high', 'a.ts', 1), res('r.high', 'b.ts', 1)], rules), ex)), ['r.high']);
    assert.equal(gateSemgrep(report([res('r.high', 'a.ts', 1)], rules), ex)[0].blocking, false);
  });
  t('an exception without a reason, rule or path is refused', () => {
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ accepted: [{ rule: 'r.high', path: 'a.ts', ...gov }] })), /reason/);
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ accepted: [{ path: 'a.ts', reason: 'long enough reason', ...gov }] })), /rule/);
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ knownParseErrors: [{ path: 'x.yml', reason: 'short', ...gov }] })), /reason/);
    assert.throws(() => readSemgrepExceptions('{not json'));
  });
  t('0.225 (§220): an exception without evidence, an owner or a review date, or whose review date has passed, is refused', () => {
    const pe = (o) => JSON.stringify({ knownParseErrors: [{ path: 'x.yml', reason: 'Semgrep cannot parse this expression syntax', ...gov, ...o }] });
    assert.ok(readSemgrepExceptions(pe({})));
    for (const [o, re] of [[{ evidence: undefined }, /evidence/], [{ owner: '' }, /owner/], [{ review: undefined }, /review/], [{ review: '2026-02-30' }, /review/]]) assert.throws(() => readSemgrepExceptions(pe(o)), re, JSON.stringify(o));
    assert.throws(() => readSemgrepExceptions(pe({}), new Date(Date.now() + 40 * 86_400_000).toISOString().slice(0, 10)), /has passed/);
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ accepted: [{ rule: 'r.high', path: 'src/', reason: 'a directory is never one path', ...gov }] })), /one repository file/);
  });
  t('a scan that did not complete blocks', () => assert.deepEqual(blocks(gateSemgrep(report([], rules, [{ executionSuccessful: false }]), none)), ['execution']));
  t('a file Semgrep could not scan blocks unless listed, with a reason', () => {
    const inv = [{ executionSuccessful: true, toolExecutionNotifications: [{ level: 'error', descriptor: { id: 'Syntax error' }, message: { text: 'Syntax error at line .github/workflows/lab-windows.yml:12' } }] }];
    assert.deepEqual(blocks(gateSemgrep(report([], rules, inv), none)), ['Syntax error']);
    const ex = readSemgrepExceptions(JSON.stringify({ knownParseErrors: [{ path: '.github/workflows/lab-windows.yml', reason: 'Semgrep internal matching error, covered by actionlint', ...gov }] }));
    assert.deepEqual(blocks(gateSemgrep(report([], rules, inv), ex)), []);
    const note = [{ executionSuccessful: true, toolExecutionNotifications: [{ level: 'note', message: { text: 'rules loaded' } }] }];
    const rows = gateSemgrep(report([], rules, note), none); assert.equal(rows.length, 1); assert.equal(rows[0].blocking, false);
  });
  t('a syntax or internal matching error blocks even at warning level (as Semgrep reports them), unless the file is listed', () => {
    const inv = [{ executionSuccessful: true, toolExecutionNotifications: [
      { level: 'warning', descriptor: { id: 'Syntax error' }, message: { text: 'Syntax error at line scripts/new.sh:3:\n `x`' } },
      { level: 'warning', descriptor: { id: 'Internal matching error' }, message: { text: 'Internal matching error when running r on .github/workflows/ci.yml' } }] }];
    const rows = gateSemgrep(report([], rules, inv), none);
    assert.deepEqual(blocks(rows), ['Syntax error', 'Internal matching error']);
    assert.ok(rows.every((r) => !/\n/.test(r.where)), 'one line per row');
    const ex = readSemgrepExceptions(JSON.stringify({ knownParseErrors: [{ path: '.github/workflows/ci.yml', reason: 'expression syntax, audited in full elsewhere', ...gov }] }));
    assert.deepEqual(blocks(gateSemgrep(report([], rules, inv), ex)), ['Syntax error']);
  });
  t('every shell script listed as a known parse error passes bash -n, as its reason says', () => {
    const ex = readSemgrepExceptions(readFileSync(join(ROOT, '.semgrep-gate.json'), 'utf8'));
    const sh = ex.knownParseErrors.filter((e) => /bash -n/.test(e.reason)).map((e) => e.path);
    assert.ok(sh.length >= 4);
    for (const f of sh) execFileSync('bash', ['-n', join(ROOT, f)]);
  });
  t('a missing, malformed or foreign report cannot pass', () => {
    assert.throws(() => gateSemgrep(null), /SARIF/);
    assert.throws(() => gateSemgrep({ version: '2.1.0', runs: [] }), /runs/);
    assert.throws(() => gateSemgrep({ version: '2.0.0', runs: [{}] }), /SARIF/);
    assert.throws(() => gateSemgrep({ version: '2.1.0', runs: [{ tool: { driver: { name: 'CodeQL', rules } }, results: [] }] }), /not Semgrep/);
    assert.throws(() => gateSemgrep({ version: '2.1.0', runs: [{ tool: { driver: { name: 'Semgrep OSS', rules } } }] }), /results/);
    assert.throws(() => gateSemgrep({ version: '2.1.0', runs: [{ tool: { driver: { name: 'Semgrep OSS', rules: [] } }, results: [] }] }), /no rules/);
  });
  t('the repository exceptions file reads, and every entry has its reason', () => {
    const ex = readSemgrepExceptions(readFileSync(join(ROOT, '.semgrep-gate.json'), 'utf8'));
    for (const e of [...ex.accepted, ...ex.knownParseErrors]) assert.ok(!/[*]|\/$/.test(e.path), `no wildcard or directory: ${e.path}`);
  });
  t('the workflow gates the Semgrep report in its own job', () => {
    const wf = readFileSync(join(ROOT, '.github/workflows/security-scans.yml'), 'utf8');
    assert.match(wf, /semgrep-gate:[\s\S]*needs: semgrep[\s\S]*scan-gate\.mjs --semgrep/);
    assert.match(wf, /name: semgrep-sarif[\s\S]*if-no-files-found: error/);
  });
}

console.log('\nShellCheck, cargo-audit, Bandit and Ruff (0.224, §219)');
{
  const { gateShellcheck, gateCargoAudit, gateBandit, gateRuff } = await import('./scan-gate.mjs');
  const { matchesRuffPolicy, readScanExceptions, inlineSuppressions, reconcileExceptions } = await import('./lib/scan-exceptions.mjs');
  const { isShellScript, trackedShellFiles, extractAgent, REQUIRED_SHELL_FILES, SHIPPED, MIN_SHELL_FILES } = await import('./shell-files.mjs');
  const { inlineScannedFiles } = await import('./lib/scan-exceptions-repo.mjs');
  const blocks = (rows) => rows.filter((r) => r.blocking).map((r) => r.id);
  const files = [...REQUIRED_SHELL_FILES, ...Array.from({ length: MIN_SHELL_FILES }, (_, i) => `x/${i}.sh`), ...SHIPPED.map((n) => `/tmp/shipped/${n}`)];

  t('shellcheck: error and warning block, info and style are listed', () => {
    const rows = gateShellcheck({ comments: [
      { file: 'a.sh', line: 1, level: 'error', code: 1072, message: 'parse' }, { file: 'a.sh', line: 2, level: 'warning', code: 2164, message: 'cd' },
      { file: 'b.sh', line: 3, level: 'info', code: 2086, message: 'quote' }, { file: 'b.sh', line: 4, level: 'style', code: 2250, message: 'braces' }] }, files);
    assert.deepEqual(blocks(rows), ['SC1072', 'SC2164']);
    assert.equal(rows.length, 4);
  });
  t('shellcheck: a clean report passes only with the full file list; a missing list, a short one, or one without the shipped installers cannot pass', () => {
    assert.deepEqual(gateShellcheck({ comments: [] }, files), []);
    assert.throws(() => gateShellcheck({ comments: [] }), /list of scanned files/);
    assert.throws(() => gateShellcheck({ comments: [] }, files.filter((f) => !f.endsWith('/macos-agent.sh'))), /macos-agent\.sh/);
    assert.throws(() => gateShellcheck({ comments: [] }, files.filter((f) => f !== 'deploy/release/rem0te-signed-publish')), /rem0te-signed-publish/);
    assert.throws(() => gateShellcheck({ comments: [] }, [...REQUIRED_SHELL_FILES, ...SHIPPED.map((n) => `/t/${n}`)]), /only \d+ files/);
    assert.throws(() => gateShellcheck({}, files), /json1/);
  });
  const ca = (list, warnings = {}) => ({ database: { 'advisory-count': 1654 }, lockfile: { 'dependency-count': 450 }, vulnerabilities: { found: list.length > 0, count: list.length, list }, warnings });
  const vuln = (id, patched, extra = {}) => ({ advisory: { id, ...extra }, versions: { patched }, package: { name: 'smallvec', version: '1.6.0' } });
  t('cargo-audit: a patched vulnerability blocks; unpatched, informational, withdrawn and warnings are listed', () => {
    const rows = gateCargoAudit(ca([vuln('RUSTSEC-2021-0003', ['>=1.6.1']), vuln('RUSTSEC-2099-0001', []), vuln('RUSTSEC-2024-0429', ['>=0.20.0'], { informational: 'unsound' }),
      vuln('RUSTSEC-2024-0415', [], { withdrawn: '2026-08-14' })], { unmaintained: [{ kind: 'unmaintained', advisory: { id: 'RUSTSEC-2024-0436' }, package: { name: 'paste', version: '1.0.15' } }] }));
    assert.deepEqual(blocks(rows), ['RUSTSEC-2021-0003']);
    assert.equal(rows.length, 5);
  });
  t('cargo-audit: a registered advisory is accepted; a report with no database or no lockfile cannot pass', () => {
    assert.deepEqual(blocks(gateCargoAudit(ca([vuln('RUSTSEC-2021-0003', ['>=1.6.1'])]), [{ tool: 'cargo-audit', rule: 'RUSTSEC-2021-0003', reason: 'triaged: the function is never called' }])), []);
    assert.throws(() => gateCargoAudit({ ...ca([]), database: { 'advisory-count': 0 } }), /database/);
    assert.throws(() => gateCargoAudit({ ...ca([]), lockfile: { 'dependency-count': 0 } }), /lockfile/);
    assert.throws(() => gateCargoAudit(null), /vulnerabilities/);
  });
  const bandit = (results, errors = [], loc = 400) => ({ results, errors, metrics: { _totals: { loc } } });
  const bi = (test_id, sev, conf) => ({ test_id, issue_severity: sev, issue_confidence: conf, filename: 'x.py', line_number: 1, issue_text: 't' });
  t('bandit: medium or high severity at medium or high confidence blocks; low either way is listed; an unparsed file blocks', () => {
    assert.deepEqual(blocks(gateBandit(bandit([bi('B310', 'MEDIUM', 'HIGH'), bi('B602', 'HIGH', 'MEDIUM'), bi('B101', 'LOW', 'HIGH'), bi('B105', 'MEDIUM', 'LOW')]))), ['B310', 'B602']);
    assert.deepEqual(blocks(gateBandit(bandit([], [{ filename: 'bad.py', reason: 'syntax error' }]))), ['error']);
    assert.throws(() => gateBandit(bandit([], [], 0)), /no code/);
    assert.throws(() => gateBandit({ results: [] }), /errors/);
  });
  t('ruff: require a selection and refuse suppression settings and tables', () => {
    const selected = '[lint]\nselect = ["F"]\n';
    assert.equal(ruffPolicyOK(selected), true);
    assert.equal(ruffPolicyOK('[lint]\n'), false);
    for (const key of ['ignore', 'extend-ignore', 'per-file-ignores', 'extend-per-file-ignores', 'unfixable', 'exclude', 'extend-exclude']) {
      assert.equal(ruffPolicyOK(selected + '  ' + key + ' = []'), false, key);
      assert.equal(ruffPolicyOK('lint."' + key + '" = []\n' + selected), false, key);
    }
    for (const table of ['[lint.per-file-ignores]', '[ lint . "per-file-ignores" ]', '[lint.extend-per-file-ignores]']) {
      assert.equal(ruffPolicyOK(selected + table), false, table);
    }
  });
  t('ruff: the complete policy matches with blank lines, comments and CRLF', () => {
    const policy = readFileSync(join(ROOT, 'ruff.toml'), 'utf8');
    assert.ok(matchesRuffPolicy(policy));
    assert.ok(matchesRuffPolicy('# [lint.per-file-ignores]\r\n\r\n' + policy.replace(/\r?\n/g, '\r\n')));
  });
  t('ruff: quoted keys, per-file tables, exclusions and reduced rule sets fail closed', () => {
    const policy = readFileSync(join(ROOT, 'ruff.toml'), 'utf8');
    for (const setting of ['ignore = ["F"]', '"ignore" = ["B"]', 'extend-ignore = ["E4"]',
      '[lint.per-file-ignores]', '[lint."per-file-ignores"]', 'exclude = ["scripts"]', 'unfixable = ["ALL"]']) {
      assert.equal(matchesRuffPolicy(policy + '\n' + setting), false, setting);
    }
    assert.equal(matchesRuffPolicy(policy.replace('"B", ', '')), false);
    assert.equal(matchesRuffPolicy(policy.replace('[lint]', '[format]')), false);
  });
  t('ruff: a valid selection alone cannot replace the full repository policy', () => {
    const policy = readFileSync(join(ROOT, 'ruff.toml'), 'utf8');
    assert.ok(ruffPolicyOK(policy) && matchesRuffPolicy(policy));
    const reduced = policy.replace(/^select = .*$/m, 'select = ["F"]');
    assert.ok(ruffPolicyOK(reduced));
    assert.equal(matchesRuffPolicy(reduced), false);
    assert.equal(matchesRuffPolicy(policy.replace('py310', 'py311')), false);
  });
  t('ruff: every result blocks, a syntax error included; a non-array report cannot pass', () => {
    assert.deepEqual(blocks(gateRuff([{ code: 'F401', filename: 'a.py', location: { row: 1 }, message: 'unused' }, { code: null, filename: 'b.py', location: { row: 2 }, message: 'SyntaxError' }])), ['F401', 'syntax-error']);
    assert.deepEqual(gateRuff([]), []);
    assert.throws(() => gateRuff({}), /array/);
  });

  const entry = (o = {}) => ({ tool: 'shellcheck', rule: 'SC2034', path: 'deploy/release/lib.sh', count: 1, reason: 'a library variable the sourcing commands read', evidence: 'read in rem0te-signed-status', owner: 'agit8or1', review: '2027-06-16', ...o });
  const reg = (...e) => JSON.stringify({ exceptions: e });
  t('the register: a complete entry reads clean; each missing or weak field is named', () => {
    assert.deepEqual(readScanExceptions(reg(entry()), '2026-12-16').problems, []);
    for (const [o, re] of [[{ reason: 'short' }, /reason/], [{ evidence: '' }, /evidence/], [{ owner: ' ' }, /owner/], [{ review: '2027-13-01' }, /review/],
      [{ review: undefined }, /review/], [{ path: 'deploy/release/' }, /path/], [{ path: 'deploy/*.sh' }, /path/], [{ rule: 'SC20' }, /rule/], [{ tool: 'pylint' }, /unknown tool/],
      [{ count: 0 }, /count/], [{ tool: 'cargo-audit', rule: 'RUSTSEC-2021-0003', path: 'apps/launcher/src-tauri/Cargo.lock' }, /no count/]]) {
      assert.match(readScanExceptions(reg(entry(o)), '2026-12-16').problems.join('\n'), re, JSON.stringify(o));
    }
    assert.throws(() => readScanExceptions('{"exceptions":{}}'), /array/);
    assert.throws(() => readScanExceptions('{nope'));
  });
  t('the register: a passed review date, one more than a year away, and a duplicate are refused', () => {
    assert.match(readScanExceptions(reg(entry()), '2027-06-17').problems.join(), /has passed/);
    assert.deepEqual(readScanExceptions(reg(entry()), '2027-06-16').problems, []);
    assert.match(readScanExceptions(reg(entry({ review: '2028-06-16' })), '2026-12-16').problems.join(), /more than a year/);
    assert.match(readScanExceptions(reg(entry(), entry()), '2026-12-16').problems.join(), /listed twice/);
  });
  t('inline suppressions: one rule per directive is found; blanket forms are refused', () => {
    assert.deepEqual(inlineSuppressions('shellcheck', 'a.sh', '# shellcheck source=lib.sh\n# shellcheck disable=SC2034,SC2086 # why\nx=1\n').found.map((s) => [s.rule, s.line]), [['SC2034', 2], ['SC2086', 2]]);
    assert.match(inlineSuppressions('shellcheck', 'a.sh', '# shellcheck disable=all\n').problems.join(), /blanket/);
    assert.deepEqual(inlineSuppressions('ruff', 'a.py', 'import x  # noqa: E402 # django first\n').found.map((s) => s.rule), ['E402']);
    assert.match(inlineSuppressions('ruff', 'a.py', 'import x  # noqa\n').problems.join(), /bare # noqa/);
    assert.match(inlineSuppressions('ruff', 'a.py', '# ruff: noqa\n').problems.join(), /file-level/);
    assert.deepEqual(inlineSuppressions('bandit', 'a.py', 'urlopen(r)  # nosec B310 # scheme checked\n').found.map((s) => s.rule), ['B310']);
    assert.match(inlineSuppressions('bandit', 'a.py', 'urlopen(r)  # nosec\n').problems.join(), /bare # nosec/);
    assert.deepEqual(inlineSuppressions('bandit', 'a.py', '# nosemgrep: rule -- reason\n').found, []);
  });
  t('reconcile: an unlisted, miscounted or stale suppression is a problem; a matching one is not', () => {
    const f = [{ tool: 'shellcheck', path: 'deploy/release/lib.sh', text: '# shellcheck disable=SC2034 # x\nA=1\n' }];
    assert.deepEqual(reconcileExceptions([entry()], f), []);
    assert.match(reconcileExceptions([], f).join(), /does not list/);
    assert.match(reconcileExceptions([entry({ count: 2 })], f).join(), /says 2 inline, the file has 1/);
    assert.match(reconcileExceptions([entry(), entry({ rule: 'SC2086' })], f).join(), /nothing inline uses it/);
    assert.match(reconcileExceptions([{ tool: 'cargo-audit', rule: 'RUSTSEC-2021-0003', path: 'nope/Cargo.lock' }], [], { pathExists: () => false }).join(), /no such lockfile/);
  });
  t('shell scripts are found by name and by shebang, extensionless commands included; zsh and others are not', () => {
    for (const l of ['#!/bin/sh', '#!/bin/bash', '#!/usr/bin/env bash', '#!/usr/bin/env -S bash -e', '#!/bin/dash', '#!/usr/bin/ksh']) assert.ok(isShellScript('cmd', l), l);
    for (const l of ['#!/usr/bin/env node', '#!/bin/zsh', '#!/usr/bin/env python3', '#!/usr/bin/fish', '']) assert.ok(!isShellScript('cmd', l), l);
    assert.ok(isShellScript('lib.sh', ''));
    const tracked = trackedShellFiles(ROOT);
    for (const f of [...REQUIRED_SHELL_FILES, 'deploy/sbin/rem0te-f2b', 'deploy/sbin/rem0te-rustdesk-server-upgrade']) assert.ok(tracked.includes(f), f);
    assert.ok(tracked.length >= MIN_SHELL_FILES, `${tracked.length}`);
  });
  t('the shipped agent is extracted from its installer byte for byte; an installer without it cannot pass', () => {
    const inst = "#!/usr/bin/env bash\nset -e\n  cat > \"${AGENT_TMP}\" <<'REM0TE_AGENT_EOF'\n#!/bin/sh\necho 'agent'\nREM0TE_AGENT_EOF\nrest\n";
    assert.equal(extractAgent(inst), "#!/bin/sh\necho 'agent'\n");
    assert.throws(() => extractAgent('#!/bin/sh\n'), /heredoc/);
    assert.throws(() => extractAgent("x <<'REM0TE_AGENT_EOF'\n#!/bin/sh\n"), /does not end/);
  });
  t('the repository register reads clean and matches every inline suppression in the files the tools scan', () => {
    const r = readScanExceptions(readFileSync(join(ROOT, '.scan-exceptions.json'), 'utf8'));
    assert.deepEqual(r.problems, []);
    // From 0.225 (§220) the files Semgrep reads are gathered with the rest, in one place.
    const scanned = inlineScannedFiles(ROOT);
    for (const tool of ['shellcheck', 'ruff', 'bandit', 'semgrep']) assert.ok(scanned.some((f) => f.tool === tool), tool);
    assert.ok(scanned.some((f) => f.tool === 'shellcheck' && f.path === 'apps/api/src/public/posix-installers.ts'));
    assert.deepEqual(reconcileExceptions(r.entries, scanned), []);
  });
  t('the workflow runs the four scanners, pinned and checksum verified, each gated by scan-gate.mjs', () => {
    const wf = readFileSync(join(ROOT, '.github/workflows/security-scans.yml'), 'utf8');
    for (const [job, gate] of [['shellcheck', '--shellcheck '], ['cargo-audit', '--cargo-audit '], ['bandit', '--bandit '], ['ruff', '--ruff ']]) {
      const body = (wf.match(new RegExp(`\\n  ${job}:\\n[\\s\\S]*?(?=\\n  [a-z-]+:\\n|$)`)) ?? [''])[0];
      assert.ok(body, `no ${job} job`);
      assert.ok(body.includes(`scan-gate.mjs ${gate}`), `${job}: no gate`);
      assert.ok(/sha256sum -c -|--require-hashes/.test(body), `${job}: no checksum`);
    }
  });
}

console.log('\nSemgrep, Trivy and Gitleaks exceptions in the register (0.225, §220)');
{
  const lib = await import('./lib/scan-exceptions.mjs');
  const { repositoryExceptionProblems, semgrepScannedFiles } = await import('./lib/scan-exceptions-repo.mjs');
  const T = '2026-12-17';
  const g = { reason: 'a reason of twenty characters or more', evidence: 'what shows it', owner: 'agit8or1', review: '2027-06-16' };
  const reg = (...e) => JSON.stringify({ exceptions: e });
  t('Semgrep inline: each named rule is found, with its line; a mention in backticks is not a suppression', () => {
    const r = lib.inlineSuppressions('semgrep', 'a.ts', 'x\n  // nosemgrep: a.b.regex-dos, c.tls -- constant input (0.187)\nnew RegExp(x)\nsee the `nosemgrep` comment\n');
    assert.deepEqual(r.found.map((s) => [s.rule, s.line]), [['a.b.regex-dos', 2], ['c.tls', 2]]);
    assert.deepEqual(r.problems, []);
    assert.deepEqual(lib.inlineSuppressions('semgrep', 'p.tsx', '{/* nosemgrep: g.secrets.x -- help text; no key (0.187) */}\n').found.map((s) => s.rule), ['g.secrets.x']);
  });
  t('Semgrep inline: a bare mark, one with no rule, one with no inline reason, and the short nosem form are refused', () => {
    for (const l of ['x(); // nosemgrep', '# nosemgrep -- reason only', '// NOSEMGREP', 'see the inline nosemgrep, here', 'a nosem b']) {
      assert.match(lib.inlineSuppressions('semgrep', 'a.ts', `${l}\n`).problems.join(), /blanket/, l);
    }
    assert.match(lib.inlineSuppressions('semgrep', 'a.ts', '// nosemgrep: a.rule\n').problems.join(), /reason inline/);
    assert.deepEqual(lib.inlineSuppressions('semgrep', 'a.ts', '// nosemgrep: a.rule\n').found, []);
  });
  t('Semgrep inline: reconciled per rule and file like the other inline tools', () => {
    const f = [{ tool: 'semgrep', path: 'a.ts', text: '// nosemgrep: a.rule -- why it is safe\nx\n// nosemgrep: a.rule -- again\n' }];
    const e = { tool: 'semgrep', rule: 'a.rule', path: 'a.ts', count: 2, ...g };
    assert.deepEqual(lib.reconcileExceptions([e], f), []);
    assert.match(lib.reconcileExceptions([{ ...e, count: 1 }], f).join(), /says 1 inline, the file has 2/);
    assert.match(lib.reconcileExceptions([], f).join(), /does not list/);
    assert.match(lib.reconcileExceptions([e], []).join(), /nothing inline uses it/);
  });
  const tri = `secrets:\n  - id: gcp-service-account\n    paths:\n      - "a/page.tsx"\n    statement: "help text"\n    expired_at: 2027-06-10\n\nmisconfigurations:\n  # a comment\n  - id: DS-0002\n    paths:\n      - ".oss/Dockerfile"\n      - "b/Dockerfile"\n    statement: "never deployed"\n    expired_at: 2027-06-10\n`;
  const te = (kind, rule, path, o = {}) => ({ tool: 'trivy', kind, rule, path, ...g, review: '2027-06-10', ...o });
  const tAll = [te('secrets', 'gcp-service-account', 'a/page.tsx'), te('misconfigurations', 'DS-0002', '.oss/Dockerfile'), te('misconfigurations', 'DS-0002', 'b/Dockerfile')];
  t('Trivy: every entry and path of .trivyignore.yaml needs its register entry, with the expiry as its review date', () => {
    assert.equal(lib.parseTrivyIgnore(tri).length, 2);
    assert.deepEqual(lib.reconcileTrivyIgnore(tAll, tri), []);
    assert.match(lib.reconcileTrivyIgnore(tAll.slice(0, 2), tri).join(), /b\/Dockerfile: in \.trivyignore\.yaml/);
    assert.match(lib.reconcileTrivyIgnore([...tAll.slice(0, 2), te('misconfigurations', 'DS-0002', 'b/Dockerfile', { review: '2027-06-16' })], tri).join(), /not the file's expired_at/);
    assert.match(lib.reconcileTrivyIgnore([...tAll, te('secrets', 'aws-key', 'x.ts')], tri).join(), /not in \.trivyignore\.yaml/);
    assert.match(lib.reconcileTrivyIgnore([], 'secrets:\n  - id: x\n    statement: "s"\n    expired_at: 2027-01-01\n').join(), /names no paths/);
  });
  t('Trivy: a file this cannot read is refused, not taken as empty', () => {
    assert.throws(() => lib.parseTrivyIgnore('secrets:\n  - id: x\n    purls: [a]\n'), /not understood/);
    assert.throws(() => lib.parseTrivyIgnore('rules:\n  - id: x\n'), /unknown section/);
    assert.throws(() => lib.parseTrivyIgnore('  - id: x\n'), /outside a section/);
  });
  const gtoml = `title = "x"\n[extend]\nuseDefault = true\n\n# why\n[[allowlists]]\ndescription = "labels, not secrets"\ntargetRules = ["generic-api-key"]\nregexTarget = "secret"\nregexes = ['''^rem0te-[a-z]+$''']\n\n[[allowlists]]\ndescription = "test fixtures"\ntargetRules = ["generic-api-key", "jwt"]\npaths = [\n  '''^a\\.mjs$''',\n]\n`;
  const ge = (allowlist, rules) => ({ tool: 'gitleaks', allowlist, rules, ...g });
  t('Gitleaks: every allowlist needs its register entry naming the same rules; a stale entry is refused', () => {
    assert.deepEqual(lib.parseGitleaksAllowlists(gtoml).map((a) => [a.description, a.targetRules]), [['labels, not secrets', ['generic-api-key']], ['test fixtures', ['generic-api-key', 'jwt']]]);
    const ok = [ge('labels, not secrets', ['generic-api-key']), ge('test fixtures', ['jwt', 'generic-api-key'])];
    assert.deepEqual(lib.reconcileGitleaks(ok, gtoml), []);
    assert.match(lib.reconcileGitleaks(ok.slice(0, 1), gtoml).join(), /test fixtures: in \.gitleaks\.toml/);
    assert.match(lib.reconcileGitleaks([ok[0], ge('test fixtures', ['jwt'])], gtoml).join(), /the register names rules jwt/);
    assert.match(lib.reconcileGitleaks([...ok, ge('gone allowlist', ['jwt'])], gtoml).join(), /no \.gitleaks\.toml allowlist/);
    assert.match(lib.reconcileGitleaks(ok, gtoml.replace('description = "test fixtures"\n', '')).join(), /no description/);
  });
  t('.semgrepignore: every pattern but Semgrep\'s restated defaults needs its entry; a stale one is refused', () => {
    const si = ':include .gitignore\nnode_modules/\ndist/\n.next/\n# tests\nscripts/unit-*.mjs\n*_test.go\n';
    const se = (pattern) => ({ tool: 'semgrepignore', pattern, ...g });
    assert.deepEqual(lib.parseSemgrepIgnore(si), ['scripts/unit-*.mjs', '*_test.go']);
    assert.deepEqual(lib.reconcileSemgrepIgnore([se('scripts/unit-*.mjs'), se('*_test.go')], si), []);
    assert.match(lib.reconcileSemgrepIgnore([se('scripts/unit-*.mjs')], si).join(), /\*_test\.go: in \.semgrepignore/);
    assert.match(lib.reconcileSemgrepIgnore([se('scripts/unit-*.mjs'), se('*_test.go'), se('apps/')], si).join(), /not in \.semgrepignore/);
    assert.match(lib.reconcileSemgrepIgnore([], `${si}!keep.mjs\n`).join(), /negated/);
  });
  t('the register: the new entry shapes are checked, and each missing §9 field or passed review date is named', () => {
    const entries = [{ tool: 'semgrep', rule: 'a.rule', path: 'a.ts', count: 1, ...g }, tAll[0], ge('labels, not secrets', ['generic-api-key']), { tool: 'semgrepignore', pattern: '*_test.go', ...g }];
    assert.deepEqual(lib.readScanExceptions(reg(...entries), T).problems, []);
    for (const [e, re] of [[{ ...entries[0], path: 'src/' }, /path/], [{ ...tAll[0], kind: 'rules' }, /kind/], [{ ...tAll[0], count: 1 }, /no count/],
      [{ ...entries[2], rules: [] }, /rules must list/], [{ ...entries[2], path: 'x' }, /scoped by its allowlist/], [{ ...entries[3], pattern: 'node_modules/' }, /default/],
      [{ ...entries[3], owner: undefined }, /owner/], [{ ...entries[2], evidence: '' }, /evidence/], [{ ...entries[1], review: undefined }, /review/]]) {
      assert.match(lib.readScanExceptions(reg(e), T).problems.join('\n'), re, JSON.stringify(e));
    }
    assert.match(lib.readScanExceptions(reg(entries[2]), '2027-06-17').problems.join(), /has passed/);
    assert.match(lib.readScanExceptions(reg(entries[3], entries[3]), T).problems.join(), /listed twice/);
  });
  t('the files Semgrep reads leave out what .semgrepignore excludes, by git\'s own matching', () => {
    const files = semgrepScannedFiles(ROOT);
    assert.ok(files.includes('apps/api/src/common/text.ts') && files.includes('docs/security-scans.md'));
    assert.ok(!files.includes('scripts/unit-security-scans.mjs') && !files.some((f) => f.endsWith('_test.go')) && !files.some((f) => f.startsWith('apps/web/scripts/')));
  });
  t('the repository: every Semgrep, Trivy, Gitleaks and .semgrepignore exception is registered with its §9 fields, and nothing is stale', () => {
    const r = repositoryExceptionProblems(ROOT);
    assert.deepEqual(r.problems, []);
    for (const tool of ['semgrep', 'trivy', 'gitleaks', 'semgrepignore']) assert.ok(r.entries.some((e) => e.tool === tool), tool);
  });
}

console.log('\nPer-pull-request checks: actionlint, PSScriptAnalyzer, dependency review, clippy (0.232, §224)');
{
  const { gateActionlint, gatePsscriptanalyzer, gateClippy, readWarningsBaseline, MIN_WORKFLOWS } = await import('./scan-gate.mjs');
  const { resolveState, parseArgs, record, summaryLine, STATES, PASSING } = await import('./check-result.mjs');
  const pf = await import('./powershell-files.mjs');
  const blocks = (rows) => rows.filter((r) => r.blocking).map((r) => r.id);
  const wfs = ['.github/workflows/ci.yml', '.github/workflows/security-scans.yml', ...Array.from({ length: MIN_WORKFLOWS }, (_, i) => `.github/workflows/w${i}.yml`)];

  t('actionlint: every error blocks, a shellcheck finding in a run: block included; a clean report passes only with the workflow list', () => {
    const rows = gateActionlint([{ message: 'shellcheck reported issue in this script: SC2034:warning:4:1: i appears unused', filepath: '.github/workflows/a.yml', line: 9, kind: 'shellcheck' },
      { message: 'property "x" is not defined', filepath: '.github/workflows/b.yml', line: 3, kind: 'expression' }], wfs);
    assert.deepEqual(blocks(rows), ['shellcheck', 'expression']);
    assert.deepEqual(gateActionlint([], wfs), []);
    assert.throws(() => gateActionlint([]), /list of scanned workflows/);
    assert.throws(() => gateActionlint([], wfs.filter((f) => !f.endsWith('/ci.yml'))), /ci\.yml/);
    assert.throws(() => gateActionlint([], wfs.slice(0, 2)), /only 2 workflow/);
    assert.throws(() => gateActionlint({}, wfs), /JSON array/);
  });

  const base = (warnings, measured = '2026-12-17') => readWarningsBaseline(JSON.stringify({ tool: 'psscriptanalyzer', warnings, measured }), 'psscriptanalyzer');
  t('a warnings baseline is a whole number with its date, or null; anything else, or another tool\'s, is refused', () => {
    assert.equal(base(3).warnings, 3);
    assert.equal(base(null, null).warnings, null);
    assert.throws(() => base(-1), /whole number/);
    assert.throws(() => base('3'), /whole number/);
    assert.throws(() => base(3, null), /its date/);
    assert.throws(() => readWarningsBaseline(JSON.stringify({ tool: 'clippy', warnings: 0, measured: '2026-12-17' }), 'psscriptanalyzer'), /not psscriptanalyzer's/);
  });

  const psFiles = [...pf.REQUIRED_POWERSHELL_FILES, 'x/a.ps1', ...pf.GENERATED.map((n) => `/tmp/gen/${n}`)];
  const d = (severity, rule = 'PSAvoidUsingWriteHost', file = 'x/a.ps1') => ({ file, line: 1, column: 1, rule, severity, message: 'm' });
  const report = (diagnostics, files = psFiles) => ({ tool: 'PSScriptAnalyzer', version: '1.25.0', files, diagnostics });
  t('PSScriptAnalyzer: an Error or ParseError blocks; Warnings within the baseline pass; Information is counted, not gated', () => {
    const rows = gatePsscriptanalyzer(report([d('Error', 'PSAvoidUsingConvertToSecureStringWithPlainText'), d('ParseError', 'MissingEndCurlyBrace'), d('Warning'), d('Information', 'PSAvoidUsingPositionalParameters')]), psFiles, base(1));
    assert.deepEqual(blocks(rows), ['PSAvoidUsingConvertToSecureStringWithPlainText', 'MissingEndCurlyBrace']);
    assert.ok(rows.some((r) => r.id === 'information' && /1 information/.test(r.why)));
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('Warning'), d('Information')]), psFiles, base(1))), []);
  });
  t('PSScriptAnalyzer: warnings above the baseline block; below it is a WARNING to lower it; an unmeasured baseline blocks any warning', () => {
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('Warning'), d('Warning', 'PSUseSingularNouns')]), psFiles, base(1))), ['warnings-baseline']);
    const fell = gatePsscriptanalyzer(report([]), psFiles, base(2)).find((r) => r.id === 'warnings-baseline');
    assert.ok(!fell.blocking && fell.warn && /lower it to 0/.test(fell.why));
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('Warning')]), psFiles, base(null, null))), ['warnings-baseline']);
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([]), psFiles, base(null, null))), []);
  });
  t('PSScriptAnalyzer: a scan without the bootstrap, wua.ps1 or a generated script, or a report that skipped a listed file, cannot pass', () => {
    assert.throws(() => gatePsscriptanalyzer(report([]), undefined, base(0)), /list of scanned files/);
    assert.throws(() => gatePsscriptanalyzer(report([]), psFiles.filter((f) => !f.endsWith('/windows-heartbeat.ps1')), base(0)), /windows-heartbeat\.ps1/);
    assert.throws(() => gatePsscriptanalyzer(report([]), psFiles.filter((f) => f !== 'tools/windows-installer/internal/patch/wua.ps1'), base(0)), /wua\.ps1/);
    assert.throws(() => gatePsscriptanalyzer(report([], psFiles.slice(1)), psFiles, base(0)), /does not cover/);
    assert.throws(() => gatePsscriptanalyzer({ diagnostics: [] }, psFiles, base(0)), /files array/);
  });

  const cm = (level, code, file = 'src/main.rs', line = 1) => ({ reason: 'compiler-message', message: { level, message: 'm', code: code ? { code } : null, spans: [{ file_name: file, line_start: line, column_start: 1, is_primary: true }] } });
  const stream = (...m) => [{ reason: 'compiler-artifact' }, ...m, { reason: 'build-finished', success: true }];
  const cbase = (warnings, measured = '2026-12-17') => readWarningsBaseline(JSON.stringify({ tool: 'clippy', warnings, measured }), 'clippy');
  t('clippy: a compile error blocks; a warning reported for two targets counts once; the summary line without a span is not a warning', () => {
    const rows = gateClippy(stream(cm('warning', 'clippy::needless_return'), cm('warning', 'clippy::needless_return'), cm('error', 'E0308', 'src/report.rs'),
      { reason: 'compiler-message', message: { level: 'warning', message: '2 warnings emitted', code: null, spans: [] } }), cbase(1));
    assert.deepEqual(blocks(rows), ['E0308']);
    assert.match(rows.find((r) => r.id === 'warnings-baseline').why, /^1 warning\(s\), the baseline's 1/);
  });
  t('clippy: warnings above the baseline, or any with none measured, block; a stream that did not finish or compiled nothing cannot pass', () => {
    assert.deepEqual(blocks(gateClippy(stream(cm('warning', 'clippy::a'), cm('warning', 'clippy::b', 'src/x.rs')), cbase(1))), ['warnings-baseline']);
    assert.deepEqual(blocks(gateClippy(stream(cm('warning', 'clippy::a')), cbase(null, null))), ['warnings-baseline']);
    assert.deepEqual(blocks(gateClippy(stream(), cbase(null, null))), []);
    assert.throws(() => gateClippy([{ reason: 'compiler-artifact' }], cbase(0)), /did not finish/);
    assert.throws(() => gateClippy([{ reason: 'build-finished' }], cbase(0)), /nothing was compiled/);
  });

  const st = (...o) => o.map(([name, outcome, install]) => ({ name, outcome, install: !!install }));
  t('check-result: six states; only PASS, WARNING and NOT APPLICABLE pass', () => {
    assert.deepEqual(STATES, ['PASS', 'FAIL', 'WARNING', 'NOT RUN', 'NOT APPLICABLE', 'UNAVAILABLE']);
    assert.deepEqual([...PASSING].sort(), ['NOT APPLICABLE', 'PASS', 'WARNING']);
  });
  t('check-result: a failed install is UNAVAILABLE, never PASS; a later failure is FAIL; a skipped or cancelled step is NOT RUN', () => {
    assert.equal(resolveState({ steps: st(['install', 'failure', 1], ['scan', 'skipped'], ['gate', 'skipped']) }).state, 'UNAVAILABLE');
    assert.equal(resolveState({ steps: st(['deps', 'failure', 1], ['install', 'skipped', 1]) }).state, 'UNAVAILABLE');
    assert.equal(resolveState({ steps: st(['install', 'success', 1], ['scan', 'failure'], ['gate', 'skipped']) }).state, 'FAIL');
    assert.equal(resolveState({ steps: st(['install', 'success', 1], ['scan', 'success'], ['gate', 'failure']), gate: { state: 'FAIL' }, gateExpected: true }).state, 'FAIL');
    assert.equal(resolveState({ steps: st(['install', 'cancelled', 1]) }).state, 'NOT RUN');
    assert.equal(resolveState({ steps: st(['install', '', 1]) }).state, 'NOT RUN');
    assert.equal(resolveState({ steps: st(['review', 'skipped']) }).state, 'NOT RUN');
    assert.equal(resolveState({ steps: [] }).state, 'NOT RUN');
    assert.equal(resolveState({ steps: st(['x', 'bogus']) }).state, 'FAIL');
  });
  t('check-result: with every step green the gate decides PASS or WARNING; a missing or unknown gate result is not a pass', () => {
    const ok = st(['install', 'success', 1], ['scan', 'success'], ['gate', 'success']);
    assert.equal(resolveState({ steps: ok, gate: { state: 'PASS' }, gateExpected: true }).state, 'PASS');
    assert.equal(resolveState({ steps: ok, gate: { state: 'WARNING', detail: 'lower it' }, gateExpected: true }).state, 'WARNING');
    assert.equal(resolveState({ steps: ok, gateExpected: true }).state, 'NOT RUN');
    assert.equal(resolveState({ steps: ok, gate: { state: 'NOT APPLICABLE' }, gateExpected: true }).state, 'FAIL');
    assert.equal(resolveState({ steps: st(['review', 'success']) }).state, 'PASS');
  });
  t('check-result: NOT APPLICABLE carries its reason; the record names the repository, commit and date; bad arguments are refused', () => {
    const r = resolveState({ notApplicable: 'no pull request', steps: st(['review', 'skipped']) });
    assert.deepEqual(r, { state: 'NOT APPLICABLE', detail: 'no pull request' });
    const rec = record('dependency-review', 'x v1', r, { GITHUB_REPOSITORY: 'o/r', GITHUB_SHA: 'a'.repeat(40), GITHUB_EVENT_NAME: 'push' }, new Date('2026-12-17T00:00:00Z'));
    assert.equal(rec.repository, 'o/r'); assert.equal(rec.sha, 'a'.repeat(40)); assert.equal(rec.date, '2026-12-17T00:00:00.000Z'); assert.equal(rec.state, 'NOT APPLICABLE');
    assert.match(summaryLine('actionlint', 'actionlint 1.7.12', { state: 'UNAVAILABLE', detail: 'install failed' }), /\*\*UNAVAILABLE\*\*/);
    assert.deepEqual(parseArgs(['--check', 'a', '--install', 'deps=failure', '--install', 'success', '--step', 'scan=success']).steps.map((s) => [s.name, s.install]), [['deps', true], ['install', true], ['scan', false]]);
    assert.throws(() => parseArgs(['--install', 'success']), /--check NAME/);
    assert.throws(() => parseArgs(['--check', 'a', '--step', 'success']), /NAME=OUTCOME/);
    assert.throws(() => parseArgs(['--check', 'a', '--bogus', 'x']), /unknown flag/);
  });
  t('check-result: end to end, a failed install exits 1 and says UNAVAILABLE; NOT APPLICABLE exits 0', () => {
    let out = '';
    try { execFileSync(process.execPath, [join(ROOT, 'scripts/check-result.mjs'), '--check', 'x', '--install', 'failure', '--step', 'scan=skipped'], { encoding: 'utf8', env: { PATH: process.env.PATH } }); assert.fail('exited 0'); }
    catch (e) { assert.equal(e.status, 1); out = e.stdout; }
    assert.match(out, /\*\*UNAVAILABLE\*\*/);
    assert.match(execFileSync(process.execPath, [join(ROOT, 'scripts/check-result.mjs'), '--check', 'x', '--step', 'review=skipped', '--not-applicable', 'a push'], { encoding: 'utf8', env: { PATH: process.env.PATH } }), /NOT APPLICABLE/);
  });

  t('powershell-files: the tracked PowerShell includes the bootstrap and wua.ps1; the heartbeat comes out of its here-string with a BOM', () => {
    const files = pf.trackedPowerShellFiles(ROOT);
    for (const f of pf.REQUIRED_POWERSHELL_FILES) assert.ok(files.includes(f), f);
    assert.ok(files.length >= pf.MIN_POWERSHELL_FILES);
    const body = `Write-Output 1\n${'# x\n'.repeat(300)}`;
    assert.equal(pf.extractHeartbeat(`a\n$hbBody = @'\n${body}\n'@\nb`), `﻿${body}\n`);
    assert.throws(() => pf.extractHeartbeat("$hbBody = @'\nshort\n'@"), /plausible size/);
    assert.throws(() => pf.extractHeartbeat('nothing'), /plausible size/);
  });

  t('the workflows: the three new jobs and clippy each end in check-result.mjs, read-only, with no soft failure', () => {
    const ss = readFileSync(join(ROOT, '.github/workflows/security-scans.yml'), 'utf8');
    const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
    const jobOf = (text, name) => (text.match(new RegExp(`\\n  ${name}:\\n[\\s\\S]*?(?=\\n  [a-z-]+:\\n|$)`)) ?? [''])[0];
    for (const [text, job, check] of [[ss, 'actionlint', 'actionlint'], [ss, 'psscriptanalyzer', 'psscriptanalyzer'], [ss, 'dependency-review', 'dependency-review'], [ci, 'launcher-rust', 'clippy']]) {
      const b = jobOf(text, job);
      assert.ok(b, `no ${job} job`);
      assert.match(b, /\n    permissions:\n      contents: read\n/, job);
      assert.ok(!/:\s*write\b|continue-on-error/.test(b), `${job}: writes or soft-fails`);
      assert.ok(b.includes(`node scripts/check-result.mjs --check ${check} `), `${job}: no check-result`);
    }
    assert.match(jobOf(ss, 'dependency-review'), /fail-on-severity: high\n/);
  });
  t('the repository: the PSScriptAnalyzer baseline is measured; clippy\'s reads as a count or as never measured', () => {
    const p = readWarningsBaseline(readFileSync(join(ROOT, '.psscriptanalyzer-baseline.json'), 'utf8'), 'psscriptanalyzer');
    assert.ok(Number.isInteger(p.warnings));
    const sum = Object.values(p.byRule ?? {}).reduce((a, b) => a + b, 0);
    assert.equal(sum, p.warnings, 'byRule adds up to warnings');
    const c = readWarningsBaseline(readFileSync(join(ROOT, 'apps/launcher/src-tauri/clippy-baseline.json'), 'utf8'), 'clippy');
    assert.ok(c.warnings === null || Number.isInteger(c.warnings));
  });
}

console.log('\nSemgrep reads its large files, and the PowerShell the API assembles at run time (0.236, §231)');
{
  const { gateSemgrepPaths, gatePsscriptanalyzer, readWarningsBaseline, readSemgrepExceptions, PSSA_RUNTIME } = await import('./scan-gate.mjs');
  const repo = await import('./lib/scan-exceptions-repo.mjs');
  const rt = await import('./powershell-runtime-files.mjs');
  const blocks = (rows) => rows.filter((r) => r.blocking).map((r) => `${r.id} ${r.where}`);
  const sg = (skipped, extra = {}) => ({ version: '1.189.0', results: [], errors: [], paths: { scanned: ['a.ts'], skipped }, ...extra });

  t('the Semgrep JSON report: a file skipped for its size blocks (the 0.235 run skipped four, silently); a clean list passes', () => {
    // The four 1.189 listed with --verbose on 2026-12-19, at the 1,000,000-byte default.
    const old = ['CHANGELOG.md', 'apps/web/lib/docs-content.generated.ts', 'apps/web/public/world-basemap-detail.json', 'scripts/check-security-invariants.mjs'];
    const rows = gateSemgrepPaths(sg(old.map((path) => ({ path, reason: 'exceeded_size_limit' }))));
    assert.deepEqual(blocks(rows), old.map((p) => `exceeded_size_limit ${p}`));
    assert.deepEqual(blocks(gateSemgrepPaths(sg([{ path: 'node_modules/x.js', reason: 'semgrepignore_patterns_match' }]))), []);
  });
  t('the Semgrep JSON report: a rule timeout, or a file given up after timeouts, is a file not fully scanned and blocks', () => {
    const rows = gateSemgrepPaths(sg([{ path: 'b.ts', reason: 'too_many_matching_timeouts' }], { errors: [
      { type: 'Timeout', rule_id: 'r.one', path: 'scripts/check-security-invariants.mjs', level: 'warn' },
      { type: 'Timeout', rule_id: 'r.two', path: 'scripts/check-security-invariants.mjs', level: 'warn' },
      { type: 'Syntax error', rule_id: 'r.three', path: 'c.yml', level: 'warn' }] }));
    assert.deepEqual(blocks(rows), ['too_many_matching_timeouts b.ts', 'timeout scripts/check-security-invariants.mjs']);
    assert.match(rows.find((r) => r.id === 'timeout').why, /2 rule\(s\) timed out \(r\.one, r\.two\)/);
  });
  t('the repository blocks either previously timed-out rule on the shipped docs bundle', () => {
    const policy = readSemgrepExceptions(readFileSync(join(ROOT, '.semgrep-gate.json'), 'utf8'));
    const path = 'apps/web/lib/docs-content.generated.ts';
    for (const rule of [
      'generic.ci.security.bash-reverse-shell.bash_reverse_shell',
      'generic.secrets.security.detected-username-and-password-in-uri.detected-username-and-password-in-uri',
    ]) {
      const report = sg([], { errors: [{ type: 'Timeout', path, rule_id: rule }] });
      assert.deepEqual(blocks(gateSemgrepPaths(report, null, policy)), [`timeout ${path}`], rule);
    }
    assert.deepEqual(policy.knownTimeouts, []);
  });
  t('the Semgrep JSON report: a timeout listed in knownTimeouts (one rule, one path) is partly scanned, not blocking; another rule on that file still blocks; a listed one that did not happen is flagged', () => {
    const soon = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
    const ex = readSemgrepExceptions(JSON.stringify({ knownTimeouts: [{ path: 'big.mjs', rule: 'r.slow', reason: 'a taint rule that cannot finish on this file', evidence: 'measured in this test', owner: 'agit8or1', review: soon },
      { path: 'big.mjs', rule: 'r.gone', reason: 'a rule that used to time out here', evidence: 'measured in this test', owner: 'agit8or1', review: soon }] }));
    const rows = gateSemgrepPaths(sg([], { errors: [{ type: 'Timeout', rule_id: 'r.slow', path: 'big.mjs' }, { type: 'Timeout', rule_id: 'r.new', path: 'big.mjs' }] }), null, ex);
    assert.deepEqual(blocks(rows), ['timeout big.mjs']);
    assert.match(rows.find((r) => r.blocking).why, /1 rule\(s\) timed out \(r\.new\)/);
    assert.ok(rows.some((r) => !r.blocking && /partly scanned, known: r\.slow/.test(r.why)));
    assert.ok(rows.some((r) => r.warn && /r\.gone no longer times out/.test(r.why)));
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ knownTimeouts: [{ path: 'big.mjs', reason: 'no rule named here at all', evidence: 'x', owner: 'agit8or1', review: soon }] })), /known timeout needs rule/);
    assert.throws(() => readSemgrepExceptions(JSON.stringify({ knownTimeouts: [{ path: 'big.mjs', rule: 'r.slow', reason: 'a reason long enough to pass', owner: 'agit8or1', review: soon }] })), /evidence/);
  });
  t('the Semgrep JSON report: no skipped list (no --verbose), nothing scanned, another run\'s version, or not a report at all, cannot pass', () => {
    assert.throws(() => gateSemgrepPaths({ paths: { scanned: ['a.ts'] } }), /--verbose/);
    assert.throws(() => gateSemgrepPaths({ paths: { scanned: [], skipped: [] } }), /no file was scanned/);
    assert.throws(() => gateSemgrepPaths(sg([]), '1.188.0'), /two different runs/);
    assert.throws(() => gateSemgrepPaths(null), /paths\.scanned/);
    assert.deepEqual(blocks(gateSemgrepPaths(sg([]), '1.189.0')), []);
  });
  t('scan-gate: --semgrep without --semgrep-json blocks (which files were skipped would be unknown)', () => {
    const sarif = JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'Semgrep OSS', semanticVersion: '1.189.0', rules: [{ id: 'r', defaultConfiguration: { level: 'warning' } }] } }, invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }], results: [] }] });
    const dir = mkdtempSync(join(tmpdir(), 'rem0te-sg-'));
    try {
      writeFileSync(join(dir, 's.sarif'), sarif);
      writeFileSync(join(dir, 'ok.json'), JSON.stringify(sg([])));
      writeFileSync(join(dir, 'big.json'), JSON.stringify(sg([{ path: 'scripts/new-large.mjs', reason: 'exceeded_size_limit' }])));
      const run = (...a) => spawnSync(process.execPath, [join(ROOT, 'scripts/scan-gate.mjs'), '--semgrep', join(dir, 's.sarif'), ...a], { cwd: ROOT, encoding: 'utf8', env: { PATH: process.env.PATH } });
      const none = run();
      assert.equal(none.status, 1); assert.match(none.stdout, /--semgrep-json FILE is required/);
      assert.equal(run('--semgrep-json', join(dir, 'ok.json')).status, 0);
      const big = run('--semgrep-json', join(dir, 'big.json'));
      assert.equal(big.status, 1); assert.match(big.stdout, /exceeded_size_limit \| scripts\/new-large\.mjs/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  t('the repository: security-scans.yml raises --max-target-bytes above the docs bundle, scans with --verbose and gates the JSON report; no tracked file would be skipped for its size', () => {
    const wf = readFileSync(join(ROOT, '.github/workflows/security-scans.yml'), 'utf8');
    const limit = repo.semgrepMaxTargetBytes(wf);
    assert.ok(limit > 1.5 * statSync(join(ROOT, 'apps/web/lib/docs-content.generated.ts')).size, `limit ${limit}`);
    assert.match(wf, /--verbose[\s\S]{0,400}--json-output=semgrep\.json \./);
    assert.match(wf, /scan-gate\.mjs --semgrep "\$RUNNER_TEMP\/semgrep\/semgrep\.sarif" --semgrep-json "\$RUNNER_TEMP\/semgrep\/semgrep\.json"/);
    const r = repo.semgrepSizeReport(ROOT, limit);
    assert.deepEqual(r.skipped, []);
    const state = Object.fromEntries(r.large.map((f) => [f.path, f.state]));
    assert.equal(state['apps/web/lib/docs-content.generated.ts'], 'scanned');
    assert.equal(state['scripts/check-security-invariants.mjs'], 'excluded by name');
    assert.equal(state['CHANGELOG.md'], 'excluded by name');
    assert.ok(r.large.every((f) => f.state !== 'excluded by a pattern' || !/^apps\/(api|web)\/(src|app|components|lib)\//.test(f.path)), 'shipped code is never excluded for its size by a pattern');
    assert.equal(repo.semgrepMaxTargetBytes('semgrep scan --metrics=off .'), null);
  });

  const files = [...rt.RUNTIME.map((n) => `/tmp/rt/${n}`), ...Array.from({ length: rt.MIN_STARTER_SCRIPTS }, (_, i) => `/tmp/rt/starter-${String(i + 1).padStart(2, '0')}.ps1`)];
  const rbase = (warnings, measured = '2026-12-19') => readWarningsBaseline(JSON.stringify({ tool: 'psscriptanalyzer-runtime', warnings, measured }), 'psscriptanalyzer-runtime');
  const report = (diagnostics, f = files) => ({ tool: 'PSScriptAnalyzer', version: '1.25.0', files: f, diagnostics });
  const d = (severity, rule = 'PSAvoidUsingWriteHost', file = files[0]) => ({ file, line: 1, column: 1, rule, severity, message: 'm' });
  t('PSScriptAnalyzer over the runtime PowerShell: an Error or ParseError blocks; warnings count against their own baseline', () => {
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('ParseError', 'MissingEndCurlyBrace'), d('Warning')]), files, rbase(1), PSSA_RUNTIME)), [`MissingEndCurlyBrace ${files[0]}:1`]);
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('Warning'), d('Warning')]), files, rbase(1), PSSA_RUNTIME)), ['warnings-baseline PSAvoidUsingWriteHost 2']);
    assert.deepEqual(blocks(gatePsscriptanalyzer(report([d('Warning')]), files, rbase(null, null), PSSA_RUNTIME)), ['warnings-baseline PSAvoidUsingWriteHost 1']);
    assert.equal(gatePsscriptanalyzer(report([]), files, rbase(0), PSSA_RUNTIME).find((r) => r.id === 'warnings-baseline').tool, 'psscriptanalyzer-runtime');
    assert.throws(() => readWarningsBaseline(JSON.stringify({ tool: 'psscriptanalyzer', warnings: 1, measured: '2026-12-19' }), 'psscriptanalyzer-runtime'), /not psscriptanalyzer-runtime's/);
  });
  t('PSScriptAnalyzer over the runtime PowerShell: a list without a fixed source, or with too few starter scripts, cannot pass', () => {
    assert.throws(() => gatePsscriptanalyzer(report([]), files.filter((f) => !f.endsWith('/rustdesk-connect.ps1')), rbase(0), PSSA_RUNTIME), /rustdesk-connect\.ps1/);
    assert.throws(() => gatePsscriptanalyzer(report([]), files.filter((f) => !f.endsWith('/starter-01.ps1')), rbase(0), PSSA_RUNTIME), /starter-/);
    assert.throws(() => gatePsscriptanalyzer(report([]), undefined, rbase(0), PSSA_RUNTIME), /--psscriptanalyzer-runtime-files/);
  });
  t('powershell-runtime-files: the body under a .cmd\'s marker and its loader come out whole; a .cmd without them is refused', () => {
    const body = `Write-Host 'x'\r\n${'# y\r\n'.repeat(200)}Write-Host 'end'`;
    const cmd = ['@echo off', 'set "REM0TE_SELF=%~f0"', 'powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = 1; Invoke-Expression $t"', 'exit /b', '::REM0TE-PS-BODY::', body, ''].join('\r\n');
    const p = rt.cmdParts(cmd);
    assert.equal(p.body, `${body}\n`);
    assert.equal(p.loader, '$t = 1; Invoke-Expression $t');
    assert.throws(() => rt.cmdParts('@echo off\r\nexit /b\r\n'), /marker/);
    assert.throws(() => rt.cmdParts(['@echo off', 'exit /b', '::REM0TE-PS-BODY::', body, ''].join('\r\n')), /loader/);
    assert.throws(() => rt.runtimePowerShell(join(tmpdir(), 'no-such-dist')), /build the API first/);
  });
  const dist = join(ROOT, 'apps/api/dist');
  if (!existsSync(join(dist, 'common/rustdesk.service.js'))) console.log('  (apps/api/dist not built: the extraction from the compiled API is not run here; the PSScriptAnalyzer job runs it)');
  else {
    t('powershell-runtime-files: from the compiled API, every source comes out, with synthetic values only', () => {
      const out = rt.runtimePowerShell(dist);
      for (const n of rt.RUNTIME) assert.ok(out[n]?.length > 20, n);
      const starters = Object.keys(out).filter((n) => /^starter-\d{2}\.ps1$/.test(n));
      assert.ok(starters.length >= rt.MIN_STARTER_SCRIPTS, `${starters.length} starter scripts`);
      assert.ok(!/::REM0TE-PS-BODY::|@echo off/.test(out['rustdesk-setup.ps1'] + out['rustdesk-connect.ps1']), 'the batch half is not in the PowerShell');
      assert.match(out['rustdesk-connect.ps1'], /\$ErrorActionPreference = 'Stop'/);
      assert.ok(!/<portal host>/.test(out['operator-commands.ps1']));
      const hosts = new Set(Object.values(out).join('\n').match(/https:\/\/[A-Za-z0-9.-]+/g) ?? []);
      assert.deepEqual([...hosts].filter((h) => !/example\.com$|github\.com$/.test(h)), [], 'no real host');
    });
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

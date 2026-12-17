#!/usr/bin/env node
/**
 * Unit tests for 0.226 (§221): scripts/scanner-versions.mjs, the pinned
 * scanners' update path. Offline: every upstream answer is a fixture passed
 * in as the network, so nothing here reaches GitHub, PyPI or the Go proxy.
 * The live check runs only in .github/workflows/scanner-versions.yml.
 *
 *   node scripts/unit-scanner-versions.mjs
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BANDIT_REQUIREMENTS, COOLDOWN_DAYS, SCANNERS, WORKFLOW, checksumFor, compareVersions, evaluate, liveNet, parsePins, pinForm, planUpdate,
  publishedChecksums, rewritePins, summary, upstream, versionFromTag,
} from './scanner-versions.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
let pass = 0, fail = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

const wf = read(WORKFLOW);
const bandit = read(BANDIT_REQUIREMENTS);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const NOW = new Date('2026-12-17T12:00:00Z');
const daysAgo = (n) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

/** A fake network: a map of URL to a value (JSON, text or bytes); anything else is a 404. Records what was asked. */
function fakeNet(routes) {
  const asked = [];
  const get = async (u) => {
    asked.push(u);
    if (!Object.hasOwn(routes, u)) throw new Error(`${u}: HTTP 404`);
    const v = routes[u];
    return typeof v === 'function' ? v() : v;
  };
  return { json: get, text: get, bytes: get, asked };
}

const asset = (name, body, url = `https://dl/${name}`) => ({ name, digest: body === null ? null : `sha256:${sha(body)}`, browser_download_url: url });

t('the pins are read from the workflow and the Bandit requirements: every downloaded scanner has a version and a SHA-256', () => {
  const pins = parsePins(wf, bandit);
  assert.deepEqual(Object.keys(pins).sort(), Object.keys(SCANNERS).sort());
  for (const [tool, p] of Object.entries(pins)) {
    if (SCANNERS[tool].source === 'github') assert.match(p.sha256, /^[0-9a-f]{64}$/, tool);
    else assert.equal(p.sha256, null, tool);
  }
  assert.match(pins.bandit.version, /^\d+\.\d+\.\d+$/);
});
t('a missing or malformed pin is refused, not skipped', () => {
  assert.throws(() => parsePins(wf.replace(/^ {2}TRIVY_SHA256: '[0-9a-f]+'$/m, "  TRIVY_SHA256: 'abc'"), bandit), /TRIVY_SHA256/);
  assert.throws(() => parsePins(wf.replace(/^ {2}RUFF_VERSION: .*$/m, ''), bandit), /RUFF_VERSION/);
  assert.throws(() => parsePins(wf, 'attrs==1.0 \\\n'), /bandit==/);
});
t('rewritePins changes exactly the tool\'s two lines and refuses anything that is not a SHA-256', () => {
  const s = 'a'.repeat(64);
  const out = rewritePins(wf, 'trivy', '0.78.0', s);
  const diff = out.split('\n').filter((l, i) => l !== wf.split('\n')[i]);
  assert.deepEqual(diff, ["  TRIVY_VERSION: '0.78.0'", `  TRIVY_SHA256: '${s}'`]);
  assert.throws(() => rewritePins(wf, 'trivy', '0.78.0', 'A'.repeat(64)), /refusing/);
  assert.throws(() => rewritePins(wf, 'trivy', '0.78.0', null), /refusing/);
  assert.throws(() => rewritePins(wf, 'trivy', 'latest', s), /not a version/);
  assert.throws(() => rewritePins(wf, 'bandit', '1.9.5', s), /not a pin/);
  const go = rewritePins(wf, 'govulncheck', 'v1.12.0', null);
  assert.equal(go.split('\n').filter((l, i) => l !== wf.split('\n')[i]).join(), "  GOVULNCHECK_VERSION: 'v1.12.0'");
});
t('versions compare numerically; tags map back to the pin\'s own form, and another tool\'s tag is not this one\'s', () => {
  assert.equal(compareVersions('0.9.0', '0.10.0'), -1);
  assert.equal(compareVersions('v1.11.0', '1.11.0'), 0);
  assert.equal(compareVersions('8.30.1', '8.4.9'), 1);
  assert.equal(versionFromTag('gitleaks', 'v8.30.1'), '8.30.1');
  assert.equal(versionFromTag('shellcheck', 'v0.12.0'), 'v0.12.0');
  assert.equal(versionFromTag('cargo-audit', 'cargo-audit/v0.23.0'), '0.23.0');
  assert.equal(versionFromTag('cargo-audit', 'rustsec/v0.31.0'), null);
  assert.equal(versionFromTag('ruff', '0.18.0rc1'), null);
  assert.equal(pinForm('shellcheck', 'v0.12.0', '0.13.0'), 'v0.13.0');
  assert.equal(pinForm('trivy', '0.77.0', 'v0.78.0'), '0.78.0');
});
t('a checksums file is read for the named file only', () => {
  const txt = `${'1'.repeat(64)}  trivy_0.78.0_Linux-32bit.tar.gz\n${'2'.repeat(64)}  trivy_0.78.0_Linux-64bit.tar.gz\n${'3'.repeat(64)} *ruff.tar.gz\n`;
  assert.equal(checksumFor(txt, 'trivy_0.78.0_Linux-64bit.tar.gz'), '2'.repeat(64));
  assert.equal(checksumFor(txt, 'ruff.tar.gz'), '3'.repeat(64));
  assert.equal(checksumFor(txt, 'trivy_0.78.0_Linux-64bit.tar'), null);
});

const pin = { version: '0.77.0', sha256: sha('trivy 0.77.0') };
const pub = (...list) => ({ asset: 'x', url: 'u', list });
t('evaluate: current when the pin is the latest and matches every published checksum', () => {
  const r = evaluate('trivy', pin, { latest: '0.77.0', latestAt: daysAgo(16), pinnedAt: daysAgo(16), published: pub({ source: 'digest', sha256: pin.sha256 }) }, NOW);
  assert.equal(r.status, 'current'); assert.equal(r.fails, false); assert.equal(r.pinnedAgeDays, 16);
});
t('evaluate: a pinned SHA-256 that disagrees with upstream always fails, whatever the version', () => {
  const r = evaluate('trivy', pin, { latest: '0.77.0', latestAt: daysAgo(1), published: pub({ source: 'digest', sha256: pin.sha256 }, { source: 'checksums.txt', sha256: 'f'.repeat(64) }) }, NOW);
  assert.equal(r.status, 'checksum mismatch'); assert.equal(r.fails, true); assert.match(r.why, /checksums\.txt/);
  assert.equal(evaluate('trivy', pin, { latest: '0.77.0', published: pub() }, NOW).status, 'unverified');
});
t(`evaluate: a newer release counts after the ${COOLDOWN_DAYS}-day cooldown, and fails only past the window`, () => {
  const up = (age) => ({ latest: '0.78.0', latestAt: daysAgo(age), pinnedAt: daysAgo(40), published: pub({ source: 'digest', sha256: pin.sha256 }) });
  assert.deepEqual([3, 10, 14, 15].map((a) => [evaluate('trivy', pin, up(a), NOW).status, evaluate('trivy', pin, up(a), NOW).fails]),
    [['newer in cooldown', false], ['behind', false], ['behind', false], ['stale', true]]);
  assert.equal(evaluate('trivy', pin, up(10), NOW, 9).status, 'stale');
  assert.equal(evaluate('trivy', pin, { ...up(10), latestAt: null }, NOW).fails, true);
  assert.equal(evaluate('trivy', pin, { latest: null, published: pub({ source: 'digest', sha256: pin.sha256 }) }, NOW).status, 'unknown');
});
t('evaluate: Bandit and govulncheck carry no download hash and are judged on version alone', () => {
  assert.equal(evaluate('bandit', { version: '1.9.4', sha256: null }, { latest: '1.9.4', latestAt: daysAgo(295), published: [] }, NOW).status, 'current');
  assert.equal(evaluate('govulncheck', { version: 'v1.11.0', sha256: null }, { latest: 'v1.12.0', latestAt: daysAgo(30), published: [] }, NOW).status, 'stale');
});
t('the summary is a table, and says how to update when something fails', () => {
  const rows = [evaluate('trivy', pin, { latest: '0.78.0', latestAt: daysAgo(30), published: pub({ source: 'd', sha256: pin.sha256 }) }, NOW)];
  const s = summary(rows);
  assert.match(s, /\| trivy \| 0\.77\.0 \|/); assert.match(s, /\*\*stale\*\*/); assert.match(s, /scanner-versions\.mjs update <tool>/);
  assert.doesNotMatch(summary([{ ...rows[0], fails: false, status: 'current' }]), /To update/);
});

const v77 = 'trivy 0.77.0', v78 = 'trivy 0.78.0 binary';
const trivyRel = (v, body, sums = true, extra = {}) => ({ tag_name: `v${v}`, published_at: daysAgo(20), assets: [
  asset(`trivy_${v}_Linux-64bit.tar.gz`, body), ...(sums ? [asset(`trivy_${v}_checksums.txt`, 'x')] : [])], ...extra });
const trivyRoutes = (over = {}) => ({
  'https://api.github.com/repos/aquasecurity/trivy/releases/latest': trivyRel('0.78.0', v78),
  'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.77.0': trivyRel('0.77.0', v77),
  'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.78.0': trivyRel('0.78.0', v78),
  'https://dl/trivy_0.77.0_checksums.txt': `${sha(v77)}  trivy_0.77.0_Linux-64bit.tar.gz\n`,
  'https://dl/trivy_0.78.0_checksums.txt': `${'0'.repeat(64)}  trivy_0.78.0_Linux-32bit.tar.gz\n${sha(v78)}  trivy_0.78.0_Linux-64bit.tar.gz\n`,
  'https://dl/trivy_0.78.0_Linux-64bit.tar.gz': Buffer.from(v78),
  ...over,
});
const wf77 = rewritePins(wf, 'trivy', '0.77.0', sha(v77));
t('upstream: the latest release, its age, and every checksum published for the pinned asset', async () => {
  const up = await upstream('trivy', { version: '0.77.0', sha256: sha(v77) }, fakeNet(trivyRoutes()));
  assert.equal(up.latest, '0.78.0');
  assert.deepEqual(up.published.list.map((p) => [p.source, p.sha256]), [['GitHub asset digest', sha(v77)], ['trivy_0.77.0_checksums.txt', sha(v77)]]);
  assert.equal(evaluate('trivy', { version: '0.77.0', sha256: sha(v77) }, up, NOW).status, 'stale');
});
t('upstream: a monorepo\'s latest is the newest stable release with this tool\'s tag', async () => {
  const rel = (tag, extra = {}) => ({ tag_name: tag, published_at: daysAgo(9), draft: false, prerelease: false, assets: [], ...extra });
  const body = 'cargo-audit 0.23.0';
  const net = fakeNet({
    'https://api.github.com/repos/rustsec/rustsec/releases?per_page=100': [rel('rustsec/v0.40.0'), rel('cargo-audit/v0.24.0', { prerelease: true }), rel('cargo-audit/v0.23.1'), rel('cargo-audit/v0.9.9'), rel('cargo-audit/v0.24.0-rc.1')],
    'https://api.github.com/repos/rustsec/rustsec/releases/tags/cargo-audit%2Fv0.23.0': rel('cargo-audit/v0.23.0', { assets: [asset('cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz', body)] }),
  });
  const up = await upstream('cargo-audit', { version: '0.23.0', sha256: sha(body) }, net);
  assert.equal(up.latest, '0.23.1');
  assert.deepEqual(up.published.list.map((p) => p.source), ['GitHub asset digest']);
});
t('upstream: PyPI\'s newest stable, unyanked release; the Go proxy\'s latest', async () => {
  const f = (at, yanked = false) => [{ upload_time_iso_8601: at, yanked }];
  const py = await upstream('bandit', { version: '1.9.4' }, fakeNet({ 'https://pypi.org/pypi/bandit/json': { info: { version: '2.0.0b1' }, releases: { '1.9.4': f(daysAgo(300)), '1.10.0': f(daysAgo(20)), '1.11.0': f(daysAgo(2), true), '2.0.0b1': f(daysAgo(1)) } } }));
  assert.equal(py.latest, '1.10.0'); assert.equal(py.pinnedAt, daysAgo(300));
  const go = await upstream('govulncheck', { version: 'v1.11.0' }, fakeNet({ 'https://proxy.golang.org/golang.org/x/vuln/@latest': { Version: 'v1.11.0', Time: daysAgo(6) }, 'https://proxy.golang.org/golang.org/x/vuln/@v/v1.11.0.info': { Version: 'v1.11.0', Time: daysAgo(6) } }));
  assert.equal(go.latest, 'v1.11.0');
});
t('update: the downloaded file must hash to every published checksum; then exactly the pin lines change', async () => {
  const p = await planUpdate('trivy', undefined, wf77, fakeNet(trivyRoutes()));
  assert.equal(p.to, '0.78.0'); assert.equal(p.sha256, sha(v78));
  assert.deepEqual(p.verified, ['GitHub asset digest', 'trivy_0.78.0_checksums.txt']);
  assert.deepEqual(p.text.split('\n').filter((l, i) => l !== wf77.split('\n')[i]), ["  TRIVY_VERSION: '0.78.0'", `  TRIVY_SHA256: '${sha(v78)}'`]);
  assert.equal((await planUpdate('trivy', 'v0.78.0', wf77, fakeNet(trivyRoutes()))).to, '0.78.0');
});
t('update: a download that does not match (substituted file, wrong checksums line, wrong digest) writes nothing', async () => {
  await assert.rejects(planUpdate('trivy', '0.78.0', wf77, fakeNet(trivyRoutes({ 'https://dl/trivy_0.78.0_Linux-64bit.tar.gz': Buffer.from('substituted') }))), /nothing written/);
  await assert.rejects(planUpdate('trivy', '0.78.0', wf77, fakeNet(trivyRoutes({ 'https://dl/trivy_0.78.0_checksums.txt': `${'9'.repeat(64)}  trivy_0.78.0_Linux-64bit.tar.gz\n` }))), /trivy_0\.78\.0_checksums\.txt \(9{64}\); nothing written/);
  const badDigest = trivyRel('0.78.0', 'other bytes');
  await assert.rejects(planUpdate('trivy', '0.78.0', wf77, fakeNet(trivyRoutes({ 'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.78.0': badDigest }))), /GitHub asset digest.*nothing written/);
});
t('update: a pre-release, a missing asset or checksums file, a release with no checksum at all, and Bandit are refused', async () => {
  await assert.rejects(planUpdate('trivy', '0.78.0', wf77, fakeNet(trivyRoutes({ 'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.78.0': trivyRel('0.78.0', v78, true, { prerelease: true }) }))), /pre-release/);
  await assert.rejects(planUpdate('trivy', '0.78.0', wf77, fakeNet(trivyRoutes({ 'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.78.0': trivyRel('0.78.0', v78, false) }))), /no checksums file/);
  await assert.rejects(planUpdate('trivy', '0.79.0', wf77, fakeNet(trivyRoutes())), /404/);
  const scRel = { tag_name: 'v0.13.0', assets: [asset('shellcheck-v0.13.0.linux.x86_64.tar.xz', null)] };
  await assert.rejects(planUpdate('shellcheck', '0.13.0', wf, fakeNet({ 'https://api.github.com/repos/koalaman/shellcheck/releases/tags/v0.13.0': scRel })), /publishes no checksum/);
  await assert.rejects(planUpdate('bandit', '1.10.0', wf, fakeNet({})), /Dependabot/);
  await assert.rejects(planUpdate('nope', '1.0.0', wf, fakeNet({})), /unknown tool/);
});
t('publishedChecksums: Ruff\'s own .sha256 file is read beside GitHub\'s digest', async () => {
  const body = 'ruff 0.17.7';
  const rel = { assets: [asset('ruff-x86_64-unknown-linux-musl.tar.gz', body), asset('ruff-x86_64-unknown-linux-musl.tar.gz.sha256', 'x')] };
  const p = await publishedChecksums('ruff', '0.17.7', rel, fakeNet({ 'https://dl/ruff-x86_64-unknown-linux-musl.tar.gz.sha256': `${sha(body)}  ruff-x86_64-unknown-linux-musl.tar.gz\n` }));
  assert.deepEqual(p.list.map((x) => x.sha256), [sha(body), sha(body)]);
});
t('0.232: actionlint is checked against its digest and its own checksums file; PSScriptAnalyzer\'s .nupkg against its digest, and an update writes its two lines', async () => {
  const al = 'actionlint 1.7.13';
  const alRel = { tag_name: 'v1.7.13', assets: [asset('actionlint_1.7.13_linux_amd64.tar.gz', al), asset('actionlint_1.7.13_checksums.txt', 'x')] };
  const p = await publishedChecksums('actionlint', '1.7.13', alRel, fakeNet({ 'https://dl/actionlint_1.7.13_checksums.txt': `${sha('other')}  actionlint_1.7.13_darwin_amd64.tar.gz\n${sha(al)}  actionlint_1.7.13_linux_amd64.tar.gz\n` }));
  assert.deepEqual(p.list.map((x) => x.source), ['GitHub asset digest', 'actionlint_1.7.13_checksums.txt']);
  assert.equal(versionFromTag('actionlint', 'v1.7.13'), '1.7.13');
  const ps = 'PSScriptAnalyzer 1.26.0';
  const psRel = { tag_name: '1.26.0', draft: false, prerelease: false, assets: [asset('PSScriptAnalyzer.1.26.0.nupkg', ps)] };
  const plan = await planUpdate('psscriptanalyzer', '1.26.0', wf, fakeNet({
    'https://api.github.com/repos/PowerShell/PSScriptAnalyzer/releases/tags/1.26.0': psRel, 'https://dl/PSScriptAnalyzer.1.26.0.nupkg': Buffer.from(ps) }));
  assert.deepEqual(plan.text.split('\n').filter((l, i) => l !== wf.split('\n')[i]), ["  PSSA_VERSION: '1.26.0'", `  PSSA_SHA256: '${sha(ps)}'`]);
  await assert.rejects(planUpdate('psscriptanalyzer', '1.26.0', wf, fakeNet({
    'https://api.github.com/repos/PowerShell/PSScriptAnalyzer/releases/tags/1.26.0': psRel, 'https://dl/PSScriptAnalyzer.1.26.0.nupkg': Buffer.from('substituted') })), /nothing written/);
});

t('the live fetcher refuses plain http and sends the token to api.github.com only (fetch stubbed: no network)', async () => {
  const real = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, opts) => { seen.push([url, opts.headers.authorization ?? null]); return { ok: true, json: async () => ({}), text: async () => '', arrayBuffer: async () => new ArrayBuffer(0) }; };
  try {
    const net = liveNet({ token: 'tok' });
    await net.json('https://api.github.com/repos/a/b/releases/latest');
    await net.text('https://github.com/a/b/releases/download/v1/sums.txt');
    await net.json('https://pypi.org/pypi/bandit/json');
    await assert.rejects(net.bytes('http://example.com/x'), /not https/);
  } finally { globalThis.fetch = real; }
  assert.deepEqual(seen.map(([u, a]) => [new URL(u).hostname, a]), [['api.github.com', 'Bearer tok'], ['github.com', null], ['pypi.org', null]]);
});
t('the staleness check runs only in its own scheduled workflow, read-only, and the required check job makes no network call for it', () => {
  const sv = read('.github/workflows/scanner-versions.yml');
  assert.match(sv, /^on:\n {2}schedule:\n {4}- cron: '[^']+'[^\n]*\n {2}workflow_dispatch:\n\n/m);
  assert.doesNotMatch(sv, /^\s+(push|pull_request|pull_request_target):/m);
  assert.match(sv, /^permissions:\n {2}contents: read\n/m);
  assert.doesNotMatch(sv, /:\s*write\b/);
  assert.match(sv, /run: node scripts\/scanner-versions\.mjs check --max-behind-days \d+/);
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci, /run: node scripts\/unit-scanner-versions\.mjs/);
  assert.doesNotMatch(ci, /scanner-versions\.mjs check/);
});
t('Dependabot proposes Bandit\'s hashed requirements, grouped, with the seven-day cooldown', () => {
  const d = read('.github/dependabot.yml');
  const pip = (d.split(/\n {2}- package-ecosystem: /).find((b) => b.startsWith('pip')) ?? '');
  assert.match(pip, /directory: "\/\.github"/); assert.match(pip, /default-days: 7/); assert.match(pip, /groups:\n\s+bandit:\n\s+patterns:\n\s+- "\*"/);
});

for (const [name, fn] of tests) {
  try { await fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${String(e.message).split('\n').join('\n      ')}`); }
}
console.log(`\nunit-scanner-versions: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

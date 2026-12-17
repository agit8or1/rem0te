#!/usr/bin/env node
/**
 * The security scanners' pinned versions and their update path (0.226, §221;
 * docs/security-scans.md, ENGINEERING_STANDARDS.md §2).
 *
 *   node scripts/scanner-versions.mjs pins
 *   node scripts/scanner-versions.mjs check [--max-behind-days N] [--json]
 *   node scripts/scanner-versions.mjs update <tool> [<version>]
 *
 * The pins are where the workflow reads them: the `env:` block of
 * .github/workflows/security-scans.yml (a version and a SHA-256 per
 * downloaded scanner; govulncheck a version only, which `go install` checks
 * against the Go checksum database), and Bandit's hash-pinned
 * .github/bandit-requirements.txt, which Dependabot's pip entry updates.
 * SCANNERS below says where each comes from upstream.
 *
 * - `pins` prints them (offline).
 * - `check` asks upstream for each tool's latest release and for the
 *   checksums it publishes for the pinned one. It fails when a pinned
 *   SHA-256 disagrees with upstream, or when a newer release has been out
 *   more than N days (default 14; a release younger than the seven-day
 *   cooldown Dependabot also uses is never counted). Network; run by the
 *   scheduled scanner-versions.yml, never by the required `check` job.
 * - `update` moves one pin: it downloads the release asset, computes its
 *   SHA-256 and writes it only when it equals every checksum upstream
 *   publishes for that asset (GitHub's asset digest, and the project's own
 *   checksums file where it has one). Nothing is written otherwise. A
 *   maintainer runs it; the result is a reviewed commit like any other.
 *
 * The decisions are pure functions with the network injected, so
 * scripts/unit-scanner-versions.mjs (CI) tests them offline.
 */
import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const WORKFLOW = '.github/workflows/security-scans.yml';
export const BANDIT_REQUIREMENTS = '.github/bandit-requirements.txt';
export const COOLDOWN_DAYS = 7;
export const DEFAULT_MAX_BEHIND_DAYS = 14;
const DAY = 86_400_000;

/**
 * Where each pinned scanner comes from. `tag` and `asset` are templates on
 * the version exactly as the workflow writes it ({v}: '8.30.1', 'v0.12.0');
 * `sums` names the project's own checksums file, if it publishes one
 * (`{asset}.sha256` holds one line for that asset). GitHub's asset digest is
 * read for every GitHub release. `monorepo`: the repository releases other
 * things too, so the latest is found among this tool's tags.
 */
export const SCANNERS = {
  gitleaks: { env: 'GITLEAKS', source: 'github', repo: 'gitleaks/gitleaks', tag: 'v{v}', asset: 'gitleaks_{v}_linux_x64.tar.gz', sums: 'gitleaks_{v}_checksums.txt' },
  'osv-scanner': { env: 'OSV', source: 'github', repo: 'google/osv-scanner', tag: 'v{v}', asset: 'osv-scanner_linux_amd64', sums: 'osv-scanner_SHA256SUMS' },
  trivy: { env: 'TRIVY', source: 'github', repo: 'aquasecurity/trivy', tag: 'v{v}', asset: 'trivy_{v}_Linux-64bit.tar.gz', sums: 'trivy_{v}_checksums.txt' },
  shellcheck: { env: 'SHELLCHECK', source: 'github', repo: 'koalaman/shellcheck', tag: '{v}', asset: 'shellcheck-{v}.linux.x86_64.tar.xz', sums: null },
  'cargo-audit': { env: 'CARGO_AUDIT', source: 'github', repo: 'rustsec/rustsec', tag: 'cargo-audit/v{v}', asset: 'cargo-audit-x86_64-unknown-linux-musl-v{v}.tgz', sums: null, monorepo: true },
  ruff: { env: 'RUFF', source: 'github', repo: 'astral-sh/ruff', tag: '{v}', asset: 'ruff-x86_64-unknown-linux-musl.tar.gz', sums: '{asset}.sha256' },
  // 0.232 (§224): the workflow linter and the PowerShell analyser. PSScriptAnalyzer's
  // release carries the same .nupkg PowerShell Gallery serves (the Gallery's
  // SHA-512 of it was compared by hand when the pin was set).
  actionlint: { env: 'ACTIONLINT', source: 'github', repo: 'rhysd/actionlint', tag: 'v{v}', asset: 'actionlint_{v}_linux_amd64.tar.gz', sums: 'actionlint_{v}_checksums.txt' },
  psscriptanalyzer: { env: 'PSSA', source: 'github', repo: 'PowerShell/PSScriptAnalyzer', tag: '{v}', asset: 'PSScriptAnalyzer.{v}.nupkg', sums: null },
  govulncheck: { env: 'GOVULNCHECK', source: 'goproxy', module: 'golang.org/x/vuln' },
  bandit: { source: 'pypi', project: 'bandit' },
};

const fill = (tpl, v, asset = '') => tpl.replaceAll('{v}', v).replaceAll('{asset}', asset);

/** The pins in the workflow's env block: { tool: { version, sha256 } }. Throws when one is missing or malformed. */
export function parsePins(workflowText, banditText) {
  const env = new Map([...workflowText.matchAll(/^ {2}([A-Z0-9_]+): '([^']*)'$/gm)].map((m) => [m[1], m[2]]));
  const pins = {};
  for (const [tool, s] of Object.entries(SCANNERS)) {
    if (s.source === 'pypi') continue;
    const version = env.get(`${s.env}_VERSION`);
    if (!version || !/^v?\d+\.\d+\.\d+$/.test(version)) throw new Error(`${tool}: ${s.env}_VERSION is missing or not a version`);
    const sha256 = env.get(`${s.env}_SHA256`);
    if (s.source === 'github' && !/^[0-9a-f]{64}$/.test(sha256 ?? '')) throw new Error(`${tool}: ${s.env}_SHA256 is missing or not a SHA-256`);
    pins[tool] = { version, sha256: sha256 ?? null };
  }
  const b = /^bandit(?:\[[a-z,]+\])?==([\w.]+) \\$/m.exec(banditText ?? '');
  if (!b) throw new Error(`bandit: no bandit==<version> line in ${BANDIT_REQUIREMENTS}`);
  pins.bandit = { version: b[1], sha256: null };
  return pins;
}

/** The workflow with one tool's version and SHA-256 replaced; throws unless exactly those lines change. */
export function rewritePins(workflowText, tool, version, sha256) {
  const s = SCANNERS[tool];
  if (!s || s.source === 'pypi') throw new Error(`${tool}: not a pin in ${WORKFLOW}`);
  if (!/^v?\d+\.\d+\.\d+$/.test(version)) throw new Error(`${tool}: ${version} is not a version`);
  let out = workflowText;
  // A line match, not a RegExp built from the name: the line is `  NAME: 'value'` exactly.
  const set = (name, value) => {
    const lines = out.split('\n');
    const prefix = `  ${name}: '`;
    const at = lines.findIndex((l) => l.startsWith(prefix) && l.endsWith("'") && !l.slice(prefix.length, -1).includes("'"));
    if (at < 0) throw new Error(`${tool}: ${name} not found in ${WORKFLOW}`);
    lines[at] = `${prefix}${value}'`;
    out = lines.join('\n');
  };
  set(`${s.env}_VERSION`, version);
  if (s.source === 'github') {
    if (!/^[0-9a-f]{64}$/.test(sha256 ?? '')) throw new Error(`${tool}: refusing to write ${JSON.stringify(sha256)} as a SHA-256`);
    set(`${s.env}_SHA256`, sha256);
  }
  return out;
}

/** Semantic-version order of "v1.2.3" / "1.2.3"; pre-releases are not compared (callers drop them). */
export function compareVersions(a, b) {
  const pa = String(a).replace(/^v/, '').split('.').map(Number), pb = String(b).replace(/^v/, '').split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) < (pb[i] ?? 0) ? -1 : 1;
  return 0;
}

/** The SHA-256 a checksums file gives for one file name, or null. Lines are `<hex>  <name>` or `<hex> *<name>`. */
export function checksumFor(text, name) {
  for (const l of String(text).split('\n')) {
    const m = /^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$/.exec(l.trim());
    if (m && (m[2] === name || m[2].split('/').pop() === name)) return m[1].toLowerCase();
  }
  return null;
}

const digestOf = (asset) => (/^sha256:([0-9a-f]{64})$/.exec(asset?.digest ?? '') ?? [])[1] ?? null;

/** A release tag back to the version as the workflow writes it ('v8.30.1' → '8.30.1' for Gitleaks), or null for another tool's tag or a pre-release. */
export function versionFromTag(tool, tag) {
  const s = SCANNERS[tool];
  const pre = s.tag.slice(0, s.tag.indexOf('{v}'));
  if (typeof tag !== 'string' || !tag.startsWith(pre)) return null;
  const v = tag.slice(pre.length);
  return /^v?\d+\.\d+\.\d+$/.test(v) ? v : null;
}

/** A version typed by hand, written the way this tool's pin is ('v' or not). */
export function pinForm(tool, pinned, v) {
  const bare = String(v).replace(/^v/, '');
  return pinned.startsWith('v') ? `v${bare}` : bare;
}

/**
 * Upstream's view of one tool, through injected fetchers ({ json, text }).
 * Returns { latest, latestAt, pinnedAt, published: [{ source, sha256 }] } where
 * `published` is every checksum upstream gives for the pinned asset.
 */
export async function upstream(tool, pin, net) {
  const s = SCANNERS[tool];
  if (s.source === 'pypi') {
    const j = await net.json(`https://pypi.org/pypi/${s.project}/json`);
    const at = (v) => j.releases?.[v]?.[0]?.upload_time_iso_8601 ?? null;
    const stable = Object.keys(j.releases ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v) && (j.releases[v] ?? []).length && !(j.releases[v] ?? []).every((f) => f.yanked));
    const latest = stable.sort(compareVersions).pop() ?? j.info?.version;
    return { latest, latestAt: at(latest), pinnedAt: at(pin.version), published: [] };
  }
  if (s.source === 'goproxy') {
    const l = await net.json(`https://proxy.golang.org/${s.module}/@latest`);
    const p = await net.json(`https://proxy.golang.org/${s.module}/@v/${pin.version}.info`);
    return { latest: l.Version, latestAt: l.Time, pinnedAt: p.Time ?? null, published: [] };
  }
  const api = `https://api.github.com/repos/${s.repo}`;
  let latestRel;
  if (!s.monorepo) latestRel = await net.json(`${api}/releases/latest`);
  else {
    // A monorepo (rustsec): the newest stable release whose tag is this tool's.
    const all = await net.json(`${api}/releases?per_page=100`);
    latestRel = all.filter((r) => !r.draft && !r.prerelease && versionFromTag(tool, r.tag_name))
      .sort((a, b) => compareVersions(versionFromTag(tool, a.tag_name), versionFromTag(tool, b.tag_name))).pop();
  }
  const latest = latestRel ? versionFromTag(tool, latestRel.tag_name) : null;
  const rel = await net.json(`${api}/releases/tags/${encodeURIComponent(fill(s.tag, pin.version))}`);
  const published = await publishedChecksums(tool, pin.version, rel, net);
  return { latest, latestAt: latestRel?.published_at ?? null, pinnedAt: rel.published_at ?? null, published };
}

/** Every checksum upstream publishes for one release's asset: GitHub's digest and the project's own file. */
export async function publishedChecksums(tool, version, rel, net) {
  const s = SCANNERS[tool];
  const assetName = fill(s.asset, version);
  const asset = (rel.assets ?? []).find((a) => a.name === assetName);
  if (!asset) throw new Error(`${tool} ${version}: the release has no asset ${assetName}`);
  const out = [];
  const d = digestOf(asset);
  if (d) out.push({ source: 'GitHub asset digest', sha256: d });
  if (s.sums) {
    const sumsName = fill(s.sums, version, assetName);
    const sumsAsset = (rel.assets ?? []).find((a) => a.name === sumsName);
    if (!sumsAsset) throw new Error(`${tool} ${version}: the release has no checksums file ${sumsName}`);
    const sum = checksumFor(await net.text(sumsAsset.browser_download_url), assetName);
    if (!sum) throw new Error(`${tool} ${version}: ${sumsName} has no line for ${assetName}`);
    out.push({ source: sumsName, sha256: sum });
  }
  if (out.length === 0) throw new Error(`${tool} ${version}: upstream publishes no checksum for ${assetName}`);
  return { asset: assetName, url: asset.browser_download_url, list: out };
}

/**
 * The verdict on one tool. `now` is a Date. A newer release counts only
 * once it is COOLDOWN_DAYS old; the pin is stale when one has been out more
 * than maxBehindDays. A pinned SHA-256 that disagrees with anything upstream
 * publishes always fails.
 */
export function evaluate(tool, pin, up, now, maxBehindDays = DEFAULT_MAX_BEHIND_DAYS) {
  const days = (iso) => (iso ? Math.floor((now.getTime() - Date.parse(iso)) / DAY) : null);
  const row = { tool, pinned: pin.version, pinnedAgeDays: days(up.pinnedAt), latest: up.latest ?? '?', latestAgeDays: days(up.latestAt), status: 'current', fails: false, why: '' };
  const pub = up.published?.list ?? [];
  const bad = pub.filter((p) => pin.sha256 && p.sha256 !== pin.sha256);
  if (bad.length) return { ...row, status: 'checksum mismatch', fails: true, why: `the pinned SHA-256 is not ${bad.map((b) => b.source).join(' or ')}'s` };
  if (pin.sha256 && SCANNERS[tool].source === 'github' && pub.length === 0) return { ...row, status: 'unverified', fails: true, why: 'upstream published no checksum to compare' };
  if (!up.latest) return { ...row, status: 'unknown', fails: true, why: 'upstream gave no latest release' };
  if (compareVersions(pin.version, up.latest) >= 0) return { ...row, why: pub.length ? `pin matches ${pub.map((p) => p.source).join(' and ')}` : 'latest' };
  const age = row.latestAgeDays;
  if (age === null) return { ...row, status: 'behind', fails: true, why: `${up.latest} is out, with no publication date` };
  if (age < COOLDOWN_DAYS) return { ...row, status: 'newer in cooldown', why: `${up.latest} is ${age} day(s) old; counted from ${COOLDOWN_DAYS}` };
  if (age > maxBehindDays) return { ...row, status: 'stale', fails: true, why: `${up.latest} has been out ${age} days (more than ${maxBehindDays}): update the pin` };
  return { ...row, status: 'behind', why: `${up.latest} has been out ${age} days; stale after ${maxBehindDays}` };
}

/** The job summary: one table and what to do. */
export function summary(rows, maxBehindDays = DEFAULT_MAX_BEHIND_DAYS) {
  const failing = rows.filter((r) => r.fails);
  const lines = ['### Scanner versions', '',
    failing.length ? `**${failing.length} pin(s) need attention.**` : 'Every pin is current or within its window.', '',
    '| Tool | Pinned | Pin age (days) | Latest | Latest age (days) | Status | Why |', '|---|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${r.tool} | ${r.pinned} | ${r.pinnedAgeDays ?? '?'} | ${r.latest} | ${r.latestAgeDays ?? '?'} | ${r.fails ? `**${r.status}**` : r.status} | ${r.why} |`), ''];
  if (failing.length) {
    lines.push('**To update** (a maintainer, on a branch): `node scripts/scanner-versions.mjs update <tool> [<version>]` for a downloaded scanner, which writes the new',
      'version and SHA-256 into security-scans.yml only when the downloaded file matches every checksum upstream publishes; Bandit moves through',
      `Dependabot's pip pull request, or by regenerating ${BANDIT_REQUIREMENTS} as its header says. Then the changelog and docs/security-scans.md's table.`,
      `A newer release counts after ${COOLDOWN_DAYS} days and is stale after ${maxBehindDays}.`, '');
  }
  return lines.join('\n');
}

/** Network fetchers with a bounded timeout; GITHUB_TOKEN, when set, only for api.github.com. */
export function liveNet({ token = process.env.GITHUB_TOKEN, timeoutMs = 30_000 } = {}) {
  const get = async (url, kind) => {
    const u = new URL(url);
    if (u.protocol !== 'https:') throw new Error(`refusing ${url}: not https`);
    const headers = { 'user-agent': 'scanner-versions', accept: kind === 'json' ? 'application/json' : '*/*' };
    if (token && u.hostname === 'api.github.com') headers.authorization = `Bearer ${token}`;
    const res = await fetch(url, { headers, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    if (kind === 'json') return res.json();
    if (kind === 'text') return res.text();
    return Buffer.from(await res.arrayBuffer());
  };
  return { json: (u) => get(u, 'json'), text: (u) => get(u, 'text'), bytes: (u) => get(u, 'bytes') };
}

/**
 * Move one pin. Downloads the asset, hashes it, and returns the new workflow
 * text only when the hash equals every checksum upstream publishes for it.
 */
export async function planUpdate(tool, version, workflowText, net) {
  const s = SCANNERS[tool];
  if (!s) throw new Error(`unknown tool ${tool} (one of ${Object.keys(SCANNERS).join(', ')})`);
  if (s.source === 'pypi') throw new Error(`bandit: updated by Dependabot's pip entry, or by regenerating ${BANDIT_REQUIREMENTS} with hashes as its header says`);
  const pins = parsePins(workflowText, 'bandit==0.0.0 \\\n');
  const pin = pins[tool];
  let target = version;
  if (!target) {
    const up = await upstream(tool, pin, net);
    if (!up.latest) throw new Error(`${tool}: upstream gave no latest release`);
    target = up.latest;
  }
  target = pinForm(tool, pin.version, target);
  if (s.source === 'goproxy') {
    await net.json(`https://proxy.golang.org/${s.module}/@v/${target}.info`); // exists; go install checks the sum database itself
    return { tool, from: pin.version, to: target, sha256: null, verified: ['the Go checksum database, at go install'], text: rewritePins(workflowText, tool, target, null) };
  }
  const rel = await net.json(`https://api.github.com/repos/${s.repo}/releases/tags/${encodeURIComponent(fill(s.tag, target))}`);
  if (rel.draft || rel.prerelease) throw new Error(`${tool} ${target}: a draft or pre-release is never pinned`);
  const pub = await publishedChecksums(tool, target, rel, net);
  const bytes = await net.bytes(pub.url);
  const got = createHash('sha256').update(bytes).digest('hex');
  const wrong = pub.list.filter((p) => p.sha256 !== got);
  if (wrong.length) throw new Error(`${tool} ${target}: the downloaded ${pub.asset} hashes to ${got}, which is not ${wrong.map((w) => `${w.source} (${w.sha256})`).join(' or ')}; nothing written`);
  return { tool, from: pin.version, to: target, sha256: got, verified: pub.list.map((p) => p.source), text: rewritePins(workflowText, tool, target, got) };
}

async function main(argv) {
  const cmd = argv[0];
  const wfPath = join(ROOT, WORKFLOW);
  const wf = readFileSync(wfPath, 'utf8');
  const pins = parsePins(wf, readFileSync(join(ROOT, BANDIT_REQUIREMENTS), 'utf8'));
  if (cmd === 'pins') {
    for (const [t, p] of Object.entries(pins)) console.log(`${t.padEnd(12)} ${p.version.padEnd(10)} ${p.sha256 ?? '(no download hash: ' + (SCANNERS[t].source === 'pypi' ? 'hash-pinned wheels' : 'Go checksum database') + ')'}`);
    return 0;
  }
  if (cmd === 'check') {
    const at = argv.indexOf('--max-behind-days');
    const maxBehind = at >= 0 ? Number(argv[at + 1]) : DEFAULT_MAX_BEHIND_DAYS;
    if (!Number.isInteger(maxBehind) || maxBehind < COOLDOWN_DAYS) throw new Error(`--max-behind-days must be a whole number of at least ${COOLDOWN_DAYS}`);
    const net = liveNet();
    const now = new Date();
    const rows = [];
    for (const [tool, pin] of Object.entries(pins)) {
      try { rows.push(evaluate(tool, pin, await upstream(tool, pin, net), now, maxBehind)); }
      catch (e) { rows.push({ tool, pinned: pin.version, pinnedAgeDays: null, latest: '?', latestAgeDays: null, status: 'unreadable', fails: true, why: e.message.slice(0, 160) }); }
    }
    const text = argv.includes('--json') ? JSON.stringify(rows, null, 2) : summary(rows, maxBehind);
    console.log(text);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary(rows, maxBehind)}\n`);
    return rows.some((r) => r.fails) ? 1 : 0;
  }
  if (cmd === 'update') {
    const plan = await planUpdate(argv[1], argv[2], wf, liveNet());
    writeFileSync(wfPath, plan.text);
    console.log(`${plan.tool}: ${plan.from} → ${plan.to}${plan.sha256 ? `, SHA-256 ${plan.sha256}` : ''}, verified against ${plan.verified.join(' and ')}.`);
    console.log('Now: the changelog entry, docs/security-scans.md\'s "What runs where" table, and a run of the scan on a branch.');
    return 0;
  }
  console.error('usage: scanner-versions.mjs pins | check [--max-behind-days N] [--json] | update <tool> [<version>]');
  return 2;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { console.error(`scanner-versions: ${e.message}`); process.exitCode = 1; });
}

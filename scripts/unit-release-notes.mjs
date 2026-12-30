#!/usr/bin/env node
// scripts/release-notes.mjs on a synthetic changelog (0.322, §341,
// rel.release-notes-range): the range is (from, to], security fixes come
// first, upgrade notes next, every version in full after them, unreleased
// versions and the [Unreleased] section are labelled, and nothing else is
// touched. Offline; no git, no network. Run by CI's check job.
import { readFileSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { parseChangelog, classify, selectRange, render, cmpVersion, blocks } from './release-notes.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const FIX = readFileSync(join(here, 'fixtures', 'release-notes-changelog.md'), 'utf8');
let pass = 0; const fails = [];
const t = (name, f) => { let ok = false; try { ok = f() === true; } catch (e) { ok = false; name += ` (threw: ${e.message})`; } if (ok) pass++; else fails.push(name); console.log(`${ok ? '✓' : '✗'} ${name}`); };
const throws = (f, re) => { try { f(); return false; } catch (e) { return re.test(e.message); } };

t('versions compare numerically (0.10.0 after 0.9.9)', () => cmpVersion('0.10.0', '0.9.9') === 1 && cmpVersion('1.2.3', '1.2.3') === 0 && cmpVersion('0.191.2', '0.233.8') === -1);

const S = parseChangelog(FIX);
t('every section is parsed in file order, [Unreleased] with a null version', () =>
  JSON.stringify(S.map((s) => s.version)) === JSON.stringify([null, '9.3.0', '9.2.1', '9.2.0', '9.1.0']));
t('date and codename are read from the heading', () => S[1].date === '2030-03-03' && S[1].codename === 'Gamma');

t('a fenced "### Security" is not a subsection', () => {
  const b = blocks(S[2].body);
  return b.every((x) => x.sub === null) && b.some((x) => x.text.includes('### Security'));
});

const c930 = classify(S[1]);
t('9.3.0: the **Security paragraph is a security fix; the ordinary paragraph is not', () =>
  c930.security.length === 1 && /widget route checks scope first/.test(c930.security[0]) && !c930.security.some((x) => /Something else/.test(x)));
t('9.3.0: the ### Upgrade notes subsection is an upgrade note', () => c930.upgrade.length === 1 && /Run the migration/.test(c930.upgrade[0]));
const c921 = classify(S[2]);
t('9.2.1: a bullet naming a GHSA id is a security fix; the unrelated bullet is not', () =>
  c921.security.length === 1 && /GHSA-abcd-efgh-ijkl/.test(c921.security[0]) && !c921.security.some((x) => /unrelated/.test(x)));
const c920 = classify(S[3]);
t('9.2.0: everything under ### Security is a security fix, nothing under ### Added is', () =>
  c920.security.length === 1 && /CVE-2030-12345/.test(c920.security[0]) && !c920.security.some((x) => /A page/.test(x)));

t('the range is (from, to], newest first', () => JSON.stringify(selectRange(S, '9.1.0', '9.3.0').map((s) => s.version)) === JSON.stringify(['9.3.0', '9.2.1', '9.2.0']));
t('a version with no section is refused', () => throws(() => selectRange(S, '9.0.0', '9.3.0'), /no "## \[9\.0\.0\]" section/));
t('from must be older than to', () => throws(() => selectRange(S, '9.3.0', '9.2.0'), /must be older/));
t('a version that is not x.y.z is refused', () => throws(() => selectRange(S, '9.1', '9.3.0'), /must be a version/));

const md = render(FIX, { from: '9.1.0', to: '9.3.0', publishedThrough: '9.2.0' });
const at = (s) => md.indexOf(s);
t('security fixes come first, then upgrade notes, then every version in full', () =>
  at('## Security fixes') > 0 && at('## Security fixes') < at('## Upgrade notes') && at('## Upgrade notes') < at('## Every version in full'));
t('the security section lists 9.3.0, 9.2.1 and 9.2.0, newest first', () => {
  const sec = md.slice(at('## Security fixes'), at('## Upgrade notes'));
  return sec.indexOf('### 9.3.0') < sec.indexOf('### 9.2.1') && sec.indexOf('### 9.2.1') < sec.indexOf('### 9.2.0') && sec.indexOf('### 9.2.0') > 0;
});
t('versions above --published-through are labelled unreleased, the rest are not', () =>
  /### 9\.3\.0 \(unreleased\)/.test(md) && /### 9\.2\.1 \(unreleased\)/.test(md) && /### 9\.2\.0\n/.test(md) && /2 versions in this range are marked \*\(unreleased\)\*/.test(md));
t('the version before the range is not in the notes', () => !md.includes('The release before the range'));
t('every version in range appears in full, its headings demoted one level', () => {
  const full = md.slice(at('## Every version in full'));
  return full.includes('### 9.3.0] — 2030-03-03 · *Gamma* — unreleased'.replace('### ', '### [')) && full.includes('#### Security') && full.includes('#### Added') && full.includes('Nothing about security here.');
});
t('[Unreleased] is left out unless asked for', () => !md.includes('Work merged after 9.3.0'));
const mdU = render(FIX, { from: '9.1.0', to: '9.3.0', includeUnreleased: true });
t('with --include-unreleased it is printed last, labelled as not part of the release', () =>
  mdU.indexOf('## Unreleased — not part of this release') > mdU.indexOf('## Every version in full') && mdU.includes('Work merged after 9.3.0') && !mdU.includes('(unreleased)'));
const mdH = render(FIX, { from: '9.1.0', to: '9.3.0', headingsOnly: true });
t('--headings-only keeps security fixes and upgrade notes in full and lists each version by its heading', () =>
  mdH.includes('widget route checks scope first') && mdH.includes('Run the migration') && /^- \[9\.2\.0\] — 2030-02-01 · \*Beta\*$/m.test(mdH)
    && !mdH.includes('Nothing about security here.') && !mdH.includes('## Every version in full'));
t('the same input gives the same bytes', () => render(FIX, { from: '9.1.0', to: '9.3.0', publishedThrough: '9.2.0' }) === md);
const none = render(FIX, { from: '9.2.0', to: '9.2.1' });
t('a one-version range (9.2.0 → 9.2.1) lists that version\'s fix', () => /GHSA-abcd/.test(none.slice(none.indexOf('## Security fixes'), none.indexOf('## Every version'))));
const noSec = render(FIX.replace(/\*\*Security[^\n]*\n[^\n]*\n/, '').replace(/GHSA-abcd-efgh-ijkl/, 'an advisory').replace(/### Security\n\nThe whole subsection counts, CVE-2030-12345 or not./, ''), { from: '9.1.0', to: '9.3.0' });
t('with none, the security section says none was recorded', () => /None recorded as security fixes in this range/.test(noSec));

// The command line: writes only --out, refuses bad input with exit 2.
const dir = mkdtempSync(join(tmpdir(), 'relnotes-'));
try {
  const out = join(dir, 'notes.md');
  const ok = spawnSync(process.execPath, [join(here, 'release-notes.mjs'), '--changelog', join(here, 'fixtures', 'release-notes-changelog.md'), '--from', 'v9.1.0', '--to', 'v9.3.0', '--published-through', '9.2.0', '--out', out], { encoding: 'utf8' });
  t('the command writes --out, accepting a v prefix, and prints nothing', () => ok.status === 0 && ok.stdout === '' && existsSync(out) && readFileSync(out, 'utf8') === md);
  const bad = spawnSync(process.execPath, [join(here, 'release-notes.mjs'), '--changelog', join(here, 'fixtures', 'release-notes-changelog.md'), '--from', '9.0.0', '--to', '9.3.0'], { encoding: 'utf8' });
  t('a missing version exits 2 with the reason', () => bad.status === 2 && /no "## \[9\.0\.0\]" section/.test(bad.stderr));
  const unk = spawnSync(process.execPath, [join(here, 'release-notes.mjs'), '--publish'], { encoding: 'utf8' });
  t('an unknown argument (there is no --publish) exits 2', () => unk.status === 2 && /unknown argument --publish/.test(unk.stderr));
} finally { rmSync(dir, { recursive: true, force: true }); }

const src = readFileSync(join(here, 'release-notes.mjs'), 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
t('the generator imports no child_process, network or clock API', () => !/child_process|node:https?|fetch\(|Date\.now|new Date\(/.test(src));

console.log(`\nunit-release-notes: ${pass} passed, ${fails.length} failed`);
if (fails.length) process.exit(1);

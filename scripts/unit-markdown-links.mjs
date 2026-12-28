#!/usr/bin/env node
/**
 * Unit tests for 0.234 (§228): scripts/check-markdown-links.mjs on in-memory
 * fixture files. Offline: no network, no repository read.
 *
 *   node scripts/unit-markdown-links.mjs
 */
import assert from 'node:assert/strict';
import {
  anchorsOf, applyAllowlist, allowlistProblems, checkLinks, headingText, isExternal, linksOf, maskCode, slugger,
} from './check-markdown-links.mjs';

let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${String(e.message).split('\n').join('\n      ')}`); }
};

/** Check `files` (an object of path → text) with every path, plus `extra`, tracked. */
const run = (files, extra = []) => {
  const map = new Map(Object.entries(files));
  const tracked = new Set([...map.keys(), ...extra]);
  return checkLinks({ files: map, tracked, read: (p) => map.get(p) ?? null });
};
const brokenLinks = (r) => r.broken.map((b) => b.link).sort();

console.log('files');
t('a link to a tracked file resolves against the linking file\'s directory', () => {
  const r = run({ 'docs/a.md': 'See [b](b.md), [up](../README.md), [root](/docs/b.md) and [dir](sub/).\n', 'docs/b.md': '# B\n', 'README.md': '# R\n' }, ['docs/sub/x.png']);
  assert.deepEqual(r.broken, []);
  assert.equal(r.checked, 4);
});
t('a link to a missing file is broken, with its line', () => {
  const r = run({ 'docs/a.md': '# A\n\nline\n[gone](missing.md)\n' });
  assert.deepEqual(r.broken.map(({ line, link }) => ({ line, link })), [{ line: 4, link: 'missing.md' }]);
  assert.match(r.broken[0].why, /no tracked file or directory docs\/missing\.md/);
});
t('a target outside the repository is broken; a percent-encoded name is decoded', () => {
  const r = run({ 'a.md': '[x](../outside.md) [y](my%20file.md)\n' }, ['my file.md']);
  assert.deepEqual(brokenLinks(r), ['../outside.md']);
});
t('an image link is checked like any other', () => {
  const r = run({ 'docs/a.md': '![ok](shots/a.png)\n![missing](shots/b.png)\n<img src="shots/c.png" alt="c">\n' }, ['docs/shots/a.png']);
  assert.deepEqual(brokenLinks(r), ['shots/b.png', 'shots/c.png']);
});

console.log('anchors');
t('a good and a bad anchor in the same file', () => {
  const r = run({ 'a.md': '# Title\n\n## Getting started\n\n[ok](#getting-started) [bad](#getting-startd)\n' });
  assert.deepEqual(brokenLinks(r), ['#getting-startd']);
  assert.match(r.broken[0].why, /no heading or id "getting-startd" in a\.md/);
});
t('a good and a bad anchor in another file', () => {
  const r = run({ 'docs/a.md': '[ok](b.md#what-the-launcher-reports-0200) [old](b.md#what-the-launcher-reports-0199)\n', 'docs/b.md': '### What the launcher reports (0.200)\n' });
  assert.deepEqual(brokenLinks(r), ['b.md#what-the-launcher-reports-0199']);
});
t('duplicate headings take -1, -2, and a heading that already slugs to -1 moves on (github-slugger)', () => {
  const md = '# Setup\n## Setup\n## Setup\n## Setup 1\n';
  assert.deepEqual([...anchorsOf(md)].sort(), ['setup', 'setup-1', 'setup-1-1', 'setup-2']);
  const r = run({ 'a.md': `${md}\n[a](#setup-1) [b](#setup-2) [c](#setup-3)\n` });
  assert.deepEqual(brokenLinks(r), ['#setup-3']);
});
t('slugs follow GitHub: punctuation stripped, each space a hyphen, inline markup reduced to its text', () => {
  const s = slugger();
  assert.equal(s(headingText('Managed installer — Rem0te → Devices → Add device')), 'managed-installer--rem0te--devices--add-device');
  assert.equal(s(headingText('`check-versions.mjs` and CI')), 'check-versionsmjs-and-ci');
  // A tag split by another tag does not survive one pass (CodeQL js/incomplete-multi-character-sanitization).
  assert.equal(headingText('Setup <a<b>> guide'), 'Setup  guide');
  assert.equal(headingText('Setup <a id="x"></a>guide'), 'Setup guide');
  assert.equal(s(headingText('Set up *(start here)*')), 'set-up-start-here');
  assert.equal(s(headingText('snake_case and __bold__ [link](x.md)')), 'snake_case-and-bold-link');
  assert.equal(s(headingText('Closing hashes ##')), 'closing-hashes');
  assert.equal(s(headingText('Ünïcode & <em>HTML</em>')), 'ünïcode--html');
});
t('setext headings and explicit HTML ids are anchors; headings inside code fences are not', () => {
  const md = 'Big title\n=========\n\nSmall title\n-----------\n\n<a id="pinned"></a>\n\n```\n# not a heading\n```\n';
  assert.deepEqual([...anchorsOf(md)].sort(), ['big-title', 'pinned', 'small-title']);
});
t('a fragment on a non-markdown target is not checked; an empty fragment is the top of the page', () => {
  const r = run({ 'a.md': '[src](lib/x.ts#L10) [top](#)\n' }, ['lib/x.ts']);
  assert.deepEqual(r.broken, []);
});

console.log('reference-style links');
t('a reference definition\'s target and anchor are checked, and its label is case-insensitive', () => {
  const r = run({ 'a.md': '# Here\n\nSee [the page][Doc] and [this][here] and [gone][].\n\n[doc]: b.md\n[here]: #nowhere\n[gone]: missing.md "Title"\n', 'b.md': '# B\n' });
  assert.deepEqual(brokenLinks(r), ['#nowhere', 'missing.md']);
});
t('a full reference whose label has no definition is broken; a shortcut [x] or a task box is plain text', () => {
  const r = run({ 'a.md': 'Use [this][undefined-label].\n\n- [x] done\n- [ ] not\n\n[plain] text.\n' });
  assert.deepEqual(r.broken.map((b) => b.why), ['reference label has no definition']);
  assert.equal(r.broken[0].link, '[undefined-label]');
});

console.log('skipped');
t('a link inside a code fence, inline code or an HTML comment is ignored', () => {
  const md = '```md\n[x](missing-1.md)\n```\n\n~~~\n[y](missing-2.md)\n~~~\n\nInline `[z](missing-3.md)` and ``[w](missing-4.md)``.\n\n<!-- [v](missing-5.md) -->\n';
  assert.deepEqual(run({ 'a.md': md }).broken, []);
  assert.equal(linksOf(md).length, 0);
  assert.equal(maskCode('a `b` c'), 'a     c');
  // 0.234.0: HTML comments are masked by a scan (Semgrep could not parse the regex that did it).
  assert.equal(maskCode('a <!-- [x](gone.md) --> b'), `a ${' '.repeat('<!-- [x](gone.md) -->'.length)} b`, 'a comment is masked, its length kept');
  assert.equal(maskCode('a\n<!-- open\n[x](gone.md)'), `a\n${' '.repeat('<!-- open'.length)}\n${' '.repeat('[x](gone.md)'.length)}`, 'an unclosed comment runs to the end, newlines kept');
  assert.equal(maskCode('<!-- a --> [x](y.md) <!-- b -->'), '           [x](y.md)           ', 'text between two comments is kept');
});
t('an external link is ignored, whatever its scheme, and nothing is fetched', () => {
  const r = run({ 'a.md': '[a](https://example.com/x.md#nope) [b](http://example.com) [c](mailto:x@example.com) [d](//cdn.example.com/x) <https://example.com>\n' });
  assert.deepEqual(r.broken, []);
  assert.equal(r.checked, 0);
  assert.equal(r.skipped, 4);
  for (const u of ['https://a', 'HTTP://a', 'mailto:a', 'tel:1', '//a']) assert.ok(isExternal(u), u);
  for (const u of ['a.md', '/docs/a.md', '#x', 'a:b.md'.replace(':', '')]) assert.ok(!isExternal(u), u);
});
t('a destination with parentheses, angle brackets or a title is read whole', () => {
  const r = run({ 'a.md': '[a](<my file.md>) [b](x(1).md "T") [c](b.md \'t\')\n', 'b.md': '' }, ['my file.md', 'x(1).md']);
  assert.deepEqual(r.broken, []);
  assert.equal(r.checked, 3);
});

console.log('allowlist');
t('an entry excuses one exact link in one file; an entry that excuses nothing is reported', () => {
  const broken = [{ file: 'a.md', link: '/admin/sso' }, { file: 'b.md', link: '/admin/sso' }];
  const { remaining, allowed, stale } = applyAllowlist(broken, [
    { file: 'a.md', link: '/admin/sso', reason: 'a console route in the in-app docs' },
    { file: 'a.md', link: '/admin/old', reason: 'a console route that no longer exists' },
  ]);
  assert.deepEqual(allowed.map((b) => b.file), ['a.md']);
  assert.deepEqual(remaining.map((b) => b.file), ['b.md']);
  assert.deepEqual(stale.map((e) => e.link), ['/admin/old']);
});
t('an entry needs an exact file, an exact link and a reason; no wildcards', () => {
  assert.deepEqual(allowlistProblems([{ file: 'a.md', link: '/x', reason: 'a reason that is long enough' }]), []);
  assert.equal(allowlistProblems([{ file: 'a.md', link: '/x' }]).length, 1);
  assert.equal(allowlistProblems([{ file: 'docs/*.md', link: '/x', reason: 'a reason that is long enough' }]).length, 1);
  assert.equal(allowlistProblems([{ file: '', link: '', reason: 'short' }]).length, 2);
  assert.equal(allowlistProblems({}).length, 1);
});

console.log(`\nunit-markdown-links: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

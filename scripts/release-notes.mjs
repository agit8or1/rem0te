#!/usr/bin/env node
/**
 * Release notes for a version range, from CHANGELOG.md (0.322, §341,
 * rel.release-notes-range; docs/release-publishing.md).
 *
 *   node scripts/release-notes.mjs --to 0.322.0 --from 0.191.2
 *        [--changelog FILE]             default CHANGELOG.md in this checkout
 *        [--published-through VERSION]  the newest version already published as a
 *                                       GitHub release; every version above it in
 *                                       the range is labelled unreleased
 *        [--include-unreleased]         also print the CHANGELOG's [Unreleased]
 *                                       section, labelled as not part of the release
 *        [--headings-only]              list every version's heading instead of its
 *                                       full section (security fixes and upgrade
 *                                       notes are still in full). A GitHub release
 *                                       body holds at most 125,000 characters, and a
 *                                       long range is far over that
 *        [--out FILE]                   write there instead of standard output
 *
 * The range is (from, to]: `--from` is the release the notes start after
 * (usually the last published one), `--to` the release being prepared. Both
 * must have a `## [x.y.z]` section.
 *
 * The notes put security fixes first: every `### Security` subsection, and
 * every paragraph or bullet naming a GHSA or CVE identifier or starting
 * "**Security", by version, newest first. Upgrade notes come next (`### Upgrade
 * notes`, `### Upgrade / Deploy`, paragraphs starting "**Upgrad"). Then every
 * version's section in full, so nothing is lost by the grouping.
 *
 * What it never does: reach the network, call gh or git, read the clock, or
 * write anywhere but --out. The same CHANGELOG gives the same bytes. It does
 * not publish, tag or draft a release; that is the owner's
 * (docs/release-publishing.md).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION_RE = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;
const HEAD_RE = /^## \[(Unreleased|\d+\.\d+\.\d+)\]([^\n]*)$/gm;
const SECURITY_RE = /\b(?:GHSA(?:-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,})\b|^\s*(?:[-*]\s+)?\*\*Security\b/im;
const UPGRADE_RE = /^\s*(?:[-*]\s+)?\*\*Upgrad/i;
const SEC_SUB_RE = /^### Security\b/i;
const UPG_SUB_RE = /^### Upgrade(?: notes| \/ Deploy)\b/i;

/** Compare two x.y.z versions numerically. */
export function cmpVersion(a, b) {
  const pa = a.split('.').map(Number), pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

/** Every `## [...]` section, in file order: { version (null for Unreleased), heading, date, codename, body }. */
export function parseChangelog(text) {
  const src = text.replace(/\r\n/g, '\n');
  const heads = [...src.matchAll(HEAD_RE)];
  return heads.map((h, i) => {
    const end = i + 1 < heads.length ? heads[i + 1].index : src.length;
    const rest = h[2];
    const date = (rest.match(/(\d{4}-\d{2}-\d{2})/) ?? [])[1] ?? null;
    const codename = (rest.match(/\*([^*]+)\*/) ?? [])[1] ?? null;
    const body = src.slice(h.index + h[0].length, end).replace(/\n---\s*$/, '').trim();
    return { version: h[1] === 'Unreleased' ? null : h[1], heading: h[0].slice(3), date, codename, body };
  });
}

/** Blocks of a section body: paragraphs and list items, each with the `###` subsection it sits in. */
export function blocks(body) {
  const out = [];
  let sub = null;
  let cur = [];
  const flush = () => { if (cur.length) out.push({ sub, text: cur.join('\n').trim() }); cur = []; };
  let fence = false;
  for (const line of body.split('\n')) {
    if (/^```/.test(line)) fence = !fence;
    if (!fence && /^### /.test(line)) { flush(); sub = line.trim(); continue; }
    if (!fence && line.trim() === '') { flush(); continue; }
    // A new top-level list item starts a block of its own.
    if (!fence && /^[-*] /.test(line) && cur.length) flush();
    cur.push(line);
  }
  flush();
  return out.filter((b) => b.text);
}

/** Split one section into its security blocks, upgrade blocks, and the whole. */
export function classify(section) {
  const security = [], upgrade = [];
  for (const b of blocks(section.body)) {
    // The Roadmap: line is bookkeeping, whatever subsection it ends up under.
    if (/^Roadmap:/.test(b.text)) continue;
    if ((b.sub && SEC_SUB_RE.test(b.sub)) || SECURITY_RE.test(b.text)) security.push(b.text);
    else if ((b.sub && UPG_SUB_RE.test(b.sub)) || UPGRADE_RE.test(b.text)) upgrade.push(b.text);
  }
  return { security, upgrade };
}

/** The sections in (from, to], newest first. Throws when either end has no section. */
export function selectRange(sections, from, to) {
  for (const [n, v] of [['--from', from], ['--to', to]]) {
    if (!VERSION_RE.test(v ?? '')) throw new Error(`${n} must be a version x.y.z, got ${JSON.stringify(v)}`);
    if (!sections.some((s) => s.version === v)) throw new Error(`${n} ${v}: no "## [${v}]" section in the changelog`);
  }
  if (cmpVersion(from, to) >= 0) throw new Error(`--from ${from} must be older than --to ${to}`);
  return sections.filter((s) => s.version && cmpVersion(s.version, from) > 0 && cmpVersion(s.version, to) <= 0)
    .sort((a, b) => cmpVersion(b.version, a.version));
}

/** The notes, as markdown. */
export function render(text, { from, to, publishedThrough = null, includeUnreleased = false, headingsOnly = false }) {
  if (publishedThrough !== null && !VERSION_RE.test(publishedThrough)) throw new Error(`--published-through must be a version x.y.z, got ${JSON.stringify(publishedThrough)}`);
  const all = parseChangelog(text);
  const range = selectRange(all, from, to);
  const unreleased = (v) => publishedThrough !== null && cmpVersion(v, publishedThrough) > 0;
  const tag = (s) => `${s.version}${unreleased(s.version) ? ' (unreleased)' : ''}`;
  const L = [];
  L.push(`# Rem0te ${to} — release notes`, '');
  L.push(`Changes after ${from}, up to and including ${to}: ${range.length} version${range.length === 1 ? '' : 's'}, from CHANGELOG.md.`);
  if (publishedThrough !== null) {
    const n = range.filter((s) => unreleased(s.version)).length;
    L.push(`The newest published release named here is ${publishedThrough}. ${n} version${n === 1 ? '' : 's'} in this range ${n === 1 ? 'is' : 'are'} marked *(unreleased)*: not published as a GitHub release when these notes were made.`);
  }
  L.push('');

  const cls = range.map((s) => ({ s, ...classify(s) }));
  L.push('## Security fixes', '');
  const sec = cls.filter((c) => c.security.length);
  if (!sec.length) L.push('None recorded as security fixes in this range (no `### Security` subsection, GHSA or CVE identifier, or **Security** paragraph).', '');
  for (const c of sec) { L.push(`### ${tag(c.s)}`, ''); for (const t of c.security) L.push(t, ''); }

  const upg = cls.filter((c) => c.upgrade.length);
  if (upg.length) {
    L.push('## Upgrade notes', '');
    for (const c of upg) { L.push(`### ${tag(c.s)}`, ''); for (const t of c.upgrade) L.push(t, ''); }
  }

  if (headingsOnly) {
    L.push('## Every version', '', 'Each version\'s full entry is in CHANGELOG.md under its heading.', '');
    for (const s of range) L.push(`- ${s.heading}${unreleased(s.version) ? ' — unreleased' : ''}`);
    L.push('');
  } else L.push('## Every version in full', '');
  for (const s of headingsOnly ? [] : range) {
    L.push(`### ${s.heading}${unreleased(s.version) ? ' — unreleased' : ''}`, '');
    // Demote the section's own headings one level so they sit under it.
    L.push(s.body.replace(/^(#{3,5}) /gm, '#$1 '), '');
  }

  const un = all.find((s) => s.version === null);
  if (includeUnreleased && un && un.body) {
    L.push('## Unreleased — not part of this release', '');
    L.push('The changelog\'s [Unreleased] section: work merged after these versions, not in any release.', '');
    L.push(un.body.replace(/^(#{3,5}) /gm, '#$1 '), '');
  }
  return `${L.join('\n').replace(/\n{3,}/g, '\n\n').trim()}\n`;
}

function args(argv) {
  const o = { changelog: join(ROOT, 'CHANGELOG.md'), from: null, to: null, publishedThrough: null, includeUnreleased: false, headingsOnly: false, out: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { const v = argv[++i]; if (v === undefined) throw new Error(`${a} needs a value`); return v; };
    if (a === '--changelog') o.changelog = val();
    else if (a === '--from') o.from = val().replace(/^v/, '');
    else if (a === '--to') o.to = val().replace(/^v/, '');
    else if (a === '--published-through') o.publishedThrough = val().replace(/^v/, '');
    else if (a === '--include-unreleased') o.includeUnreleased = true;
    else if (a === '--headings-only') o.headingsOnly = true;
    else if (a === '--out') o.out = val();
    else throw new Error(`unknown argument ${a}`);
  }
  if (!o.from || !o.to) throw new Error('usage: release-notes.mjs --from <version> --to <version> [--published-through <version>] [--include-unreleased] [--headings-only] [--changelog FILE] [--out FILE]');
  return o;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const o = args(process.argv.slice(2));
    const md = render(readFileSync(o.changelog, 'utf8'), o);
    if (o.out) writeFileSync(o.out, md); else process.stdout.write(md);
  } catch (e) {
    console.error(`release-notes: ${e.message}`);
    process.exit(2);
  }
}

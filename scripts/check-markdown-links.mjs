#!/usr/bin/env node
/**
 * Every relative link and every #anchor in the repository's tracked markdown
 * resolves (0.234, §228, roadmap `docs.markdown-link-check`).
 *
 *   node scripts/check-markdown-links.mjs            check `git ls-files '*.md'`
 *   node scripts/check-markdown-links.mjs a.md b.md  check only these files
 *
 * Until 0.234 nothing checked a markdown link. 0.231's pages were checked once
 * by a throwaway script, and a renamed page or heading broke its links
 * silently: GitHub renders a dead relative link as a link that 404s, and a
 * dead anchor as a link that goes nowhere.
 *
 * What is checked, in every tracked `*.md` file:
 *   - inline links and images, `[text](dest)` and `![alt](dest)`;
 *   - reference-style links: each definition's destination, and each
 *     `[text][label]` / `[label][]` whose label has no definition;
 *   - `href` and `src` in raw HTML (`<a>`, `<img>`), which GitHub also
 *     resolves against the file;
 *   - a file target, resolved against the linking file's directory (or the
 *     repository root for a leading `/`, as GitHub does), must be a tracked
 *     file or a directory holding one: an untracked or gitignored file is a
 *     404 on GitHub;
 *   - a `#fragment` on a markdown target (or on the file itself) must be a
 *     heading slug by GitHub's rules (github-slugger: lowercase, punctuation
 *     stripped, each space a hyphen, `-1`, `-2` for repeats) or an explicit
 *     `id` / `name` in the file's HTML. Fragments on other files (`#L10` on
 *     source) are not checked.
 *
 * What is skipped: anything with a URI scheme (`http:`, `https:`, `mailto:`
 * and every other), protocol-relative `//host` links, and everything inside
 * fenced code, inline code and HTML comments. Nothing is fetched: this makes
 * no network call.
 *
 * A link that is unresolvable on purpose is listed, by file and exact link
 * string with its reason, in scripts/markdown-links-allowlist.json. An entry
 * that no longer matches a broken link fails the run, so the list cannot
 * outlive what it excuses.
 */
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const ALLOWLIST = 'scripts/markdown-links-allowlist.json';

// ── Masking: code and comments become spaces, offsets and newlines kept ─────

const blank = (s) => s.replace(/[^\n]/g, ' ');

/** Fenced code blocks, HTML comments and inline code spans are blanked out. */
export function maskCode(text) {
  const lines = text.split('\n');
  let fence = null; // { ch, len }
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (fence) {
      const close = line.match(/^ {0,3}(`{3,}|~{3,})\s*$/);
      if (close && close[1][0] === fence.ch && close[1].length >= fence.len) fence = null;
      lines[i] = blank(line);
      continue;
    }
    const open = line.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
    if (open && !(open[1][0] === '`' && open[2].includes('`'))) {
      fence = { ch: open[1][0], len: open[1].length };
      lines[i] = blank(line);
    }
  }
  let out = lines.join('\n');
  return maskInlineCode(maskHtmlComments(out));
}

/**
 * HTML comments, from an opening marker to the next closing one or the end of
 * the text. A scan with plain string literals rather than a regex: a regex
 * literal holding the markers reads as legacy HTML-comment syntax to
 * Semgrep's JavaScript parser, which then could not scan this file.
 */
function maskHtmlComments(text) {
  const OPEN = '<!-' + '-';
  const CLOSE = '-' + '->';
  let out = '';
  let i = 0;
  for (;;) {
    const a = text.indexOf(OPEN, i);
    if (a < 0) return out + text.slice(i);
    const b = text.indexOf(CLOSE, a + OPEN.length);
    const end = b < 0 ? text.length : b + CLOSE.length;
    out += text.slice(i, a) + blank(text.slice(a, end));
    i = end;
  }
}

/**
 * Inline code: a run of N backticks up to the next run of exactly N in the
 * same paragraph. A linear scan, not a regex: an unmatched backtick in a
 * 2 MB changelog must not cost a scan to the end of the file each time.
 */
function maskInlineCode(text) {
  const parts = [];
  let i = 0; let last = 0;
  while (i < text.length) {
    if (text[i] === '\\') { i += 2; continue; }
    if (text[i] !== '`') { i++; continue; }
    let n = 0; while (text[i + n] === '`') n++;
    let paraEnd = text.indexOf('\n\n', i); if (paraEnd < 0) paraEnd = text.length;
    let j = i + n; let close = -1;
    while (j < paraEnd) {
      const k = text.indexOf('`', j);
      if (k < 0 || k >= paraEnd) break;
      let m = 0; while (text[k + m] === '`') m++;
      if (m === n) { close = k; break; }
      j = k + m;
    }
    if (close < 0) { i += n; continue; }
    parts.push(text.slice(last, i), blank(text.slice(i, close + n)));
    last = i = close + n;
  }
  parts.push(text.slice(last));
  return parts.join('');
}

// ── Headings and anchors ────────────────────────────────────────────────────

/** github-slugger's base slug: lowercase, drop punctuation, each space a hyphen. */
export function slugBase(text) {
  return text.toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, '').replace(/ /g, '-');
}

/** A slugger with github-slugger's repeat rule. */
export function slugger() {
  const seen = new Map();
  return (text) => {
    const orig = slugBase(text);
    let s = orig;
    while (seen.has(s)) { seen.set(orig, seen.get(orig) + 1); s = `${orig}-${seen.get(orig)}`; }
    seen.set(s, 0);
    return s;
  };
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

/** The text a heading renders as, which is what GitHub slugs. */
export function headingText(raw) {
  let t = raw.replace(/\s+#+\s*$/, '').replace(/^#+\s*$/, '').trim();
  const codes = [];
  t = t.replace(/(`+)([\s\S]*?[^`]|[^`])\1(?!`)/g, (_, _b, c) => { codes.push(c.trim()); return `\u0000${codes.length - 1}\u0000`; });
  // HTML tags: removed until none is left, so a tag split by another
  // (`<a<b>>`) cannot survive one pass. GitHub's slug drops them too.
  for (let prev = null; prev !== t;) { prev = t; t = t.replace(/<[^<>]*>/g, ''); }
  t = t.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\[[^\]]*\]/g, '$1')
    .replace(/&(#\d+|#x[0-9a-f]+|[a-z]+);/gi, (m, e) => {
      if (e[0] === '#') return String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
      return ENTITIES[e.toLowerCase()] ?? m;
    })
    .replace(/(^|[^\p{L}\p{N}*_])[*_]+|[*_]+(?=[^\p{L}\p{N}*_]|$)/gu, '$1')
    .replace(/\\(.)/g, '$1');
  return t.replace(/\u0000(\d+)\u0000/g, (_, i) => codes[Number(i)]);
}

/** Every anchor a markdown file offers: heading slugs and explicit HTML ids. */
export function anchorsOf(text) {
  const masked = maskCode(text);
  const lines = text.split('\n');
  const mlines = masked.split('\n');
  const slug = slugger();
  const anchors = new Set();
  let start = 0;
  if (/^---\s*$/.test(lines[0] ?? '')) { // YAML front matter
    const end = lines.findIndex((l, i) => i > 0 && /^(---|\.\.\.)\s*$/.test(l));
    if (end > 0) start = end + 1;
  }
  for (let i = start; i < lines.length; i++) {
    const m = mlines[i];
    if (/^ {0,3}#{1,6}(\s|$)/.test(m)) {
      anchors.add(slug(headingText(lines[i].replace(/^ {0,3}#{1,6}/, ''))));
      continue;
    }
    const under = mlines[i + 1];
    if (under !== undefined && /^ {0,3}(=+|-+)\s*$/.test(under) && m.trim() !== ''
        && !/^ {0,3}([-*+]|\d+[.)])\s|^ {0,3}>|^\s*\||^ {4}/.test(m) && !/^ {0,3}([-*_]\s*){3,}$/.test(m)
        && (i === start || mlines[i - 1].trim() === '' || /^ {0,3}#/.test(mlines[i - 1]))) {
      anchors.add(slug(headingText(lines[i])));
      i++;
    }
  }
  for (const m of masked.matchAll(/<[a-z][^>]*?\s(?:id|name)\s*=\s*["']([^"']+)["']/gi)) anchors.add(m[1]);
  return anchors;
}

// ── Links ───────────────────────────────────────────────────────────────────

/** Line number of an offset; all masking keeps offsets, so one index serves every pass. */
function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return (offset) => { let lo = 0; let hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= offset) lo = mid; else hi = mid - 1; } return lo + 1; };
}

/** Parse a destination out of `(...)`, honouring <...> and balanced parens. */
function readDest(s, i) {
  // s[i] is just after '('
  while (s[i] === ' ' || s[i] === '\t' || s[i] === '\n') i++;
  if (s[i] === '<') {
    const end = s.indexOf('>', i);
    if (end < 0) return null;
    const rest = s.slice(end + 1).match(/^\s*(?:"[^"]*"|'[^']*'|\([^)]*\))?\s*\)/);
    return rest ? { dest: s.slice(i + 1, end), end: end + 1 + rest[0].length } : null;
  }
  let depth = 0; let j = i;
  for (; j < s.length; j++) {
    const c = s[j];
    if (c === '\\') { j++; continue; }
    if (c === '(') depth++;
    else if (c === ')') { if (depth === 0) break; depth--; }
    else if (/\s/.test(c)) break;
  }
  const dest = s.slice(i, j);
  const rest = s.slice(j).match(/^\s*(?:"[^"]*"|'[^']*'|\([^)]*\))?\s*\)/);
  return rest ? { dest, end: j + rest[0].length } : null;
}

const normLabel = (l) => l.trim().replace(/\s+/g, ' ').toLowerCase();

/** Every link in a markdown file: { dest, line, kind } and undefined references. */
export function linksOf(text) {
  const masked = maskCode(text);
  const at = lineIndex(masked);
  const lineAt = (_t, offset) => at(offset);
  const out = [];
  const defs = new Map();
  // Reference definitions (blanked afterwards so they are not read as links).
  let body = masked.replace(/^ {0,3}\[((?:[^\]\\]|\\.)+)\]:[ \t]*(?:\n[ \t]*)?(<[^>\n]*>|\S+)(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*$/gm,
    (m, label, dest, offset) => {
      const d = dest.startsWith('<') ? dest.slice(1, -1) : dest;
      if (!defs.has(normLabel(label))) defs.set(normLabel(label), d);
      out.push({ dest: d, line: lineAt(masked, offset), kind: 'reference' });
      return blank(m);
    });
  // Inline links and images.
  for (let i = body.indexOf(']('); i >= 0; i = body.indexOf('](', i + 1)) {
    // find the matching '[' backwards (balanced, single paragraph)
    let depth = 0; let k = i - 1; let ok = false;
    for (; k >= 0; k--) {
      const c = body[k];
      if (c === ']' && body[k - 1] !== '\\') depth++;
      else if (c === '[' && body[k - 1] !== '\\') { if (depth === 0) { ok = true; break; } depth--; }
      else if (c === '\n' && body[k - 1] === '\n') break;
    }
    if (!ok) continue;
    const r = readDest(body, i + 2);
    if (!r) continue;
    out.push({ dest: r.dest, line: lineAt(body, i), kind: body[k - 1] === '!' ? 'image' : 'inline' });
  }
  // Full and collapsed references: [text][label], [label][].
  const noInline = body.replace(/\]\((?:[^()\n]|\([^()\n]*\))*\)/g, (m) => blank(m));
  for (const m of noInline.matchAll(/\[((?:[^\][\\]|\\.|\[[^\][]*\])*)\]\[((?:[^\][\\]|\\.)*)\]/g)) {
    const label = normLabel(m[2] === '' ? m[1] : m[2]);
    if (label === '' || /^[xX ]$/.test(label)) continue;
    if (!defs.has(label)) out.push({ dest: null, label: m[2] === '' ? m[1] : m[2], line: lineAt(noInline, m.index), kind: 'undefined-reference' });
  }
  // Raw HTML href / src.
  for (const m of body.matchAll(/<(?:a|img|source|link)\b[^>]*?\s(href|src|srcset)\s*=\s*["']([^"']*)["']/gi)) {
    const dest = m[1].toLowerCase() === 'srcset' ? m[2].split(',')[0].trim().split(/\s+/)[0] : m[2];
    out.push({ dest, line: lineAt(body, m.index), kind: 'html' });
  }
  return out;
}

const SCHEME = /^[a-z][a-z0-9+.-]*:/i;

/** External (any URI scheme, or protocol-relative) links are not checked. */
export const isExternal = (dest) => SCHEME.test(dest) || dest.startsWith('//');

/**
 * Check a set of markdown files.
 *   files:   Map<repo-relative path, text>  the files whose links are checked
 *   tracked: Set<repo-relative path>        every tracked file (targets)
 *   read:    (path) => text | null          reads a markdown target's text
 * Returns { checked, skipped, broken: [{ file, line, link, why }] }.
 */
export function checkLinks({ files, tracked, read }) {
  const dirs = new Set();
  for (const f of tracked) { let d = posix.dirname(f); while (d !== '.' && !dirs.has(d)) { dirs.add(d); d = posix.dirname(d); } }
  const anchorCache = new Map();
  const anchorsFor = (path) => {
    if (!anchorCache.has(path)) { const t = files.get(path) ?? read(path); anchorCache.set(path, t == null ? null : anchorsOf(t)); }
    return anchorCache.get(path);
  };
  const broken = []; let checked = 0; let skipped = 0;
  for (const [file, text] of files) {
    for (const l of linksOf(text)) {
      if (l.kind === 'undefined-reference') { checked++; broken.push({ file, line: l.line, link: `[${l.label}]`, why: 'reference label has no definition' }); continue; }
      const dest = l.dest.trim();
      if (dest === '' || isExternal(dest)) { skipped++; continue; }
      checked++;
      const hash = dest.indexOf('#');
      let path = hash < 0 ? dest : dest.slice(0, hash);
      const frag = hash < 0 ? null : dest.slice(hash + 1);
      path = path.replace(/\?.*$/, '');
      let target;
      if (path === '') target = file;
      else {
        let decoded;
        try { decoded = decodeURIComponent(path); } catch { broken.push({ file, line: l.line, link: dest, why: 'malformed percent-encoding' }); continue; }
        target = posix.normalize(decoded.startsWith('/') ? decoded.slice(1) : posix.join(posix.dirname(file), decoded)).replace(/\/$/, '');
        if (target === '' || target === '.') target = '.';
        if (target.startsWith('../') || target === '..') { broken.push({ file, line: l.line, link: dest, why: 'points outside the repository' }); continue; }
        if (target !== '.' && !tracked.has(target) && !dirs.has(target)) { broken.push({ file, line: l.line, link: dest, why: `no tracked file or directory ${target}` }); continue; }
      }
      if (frag === null || frag === '' || !/\.md$/i.test(target)) continue;
      let want;
      try { want = decodeURIComponent(frag); } catch { want = frag; }
      const anchors = anchorsFor(target);
      if (!anchors) { broken.push({ file, line: l.line, link: dest, why: `cannot read ${target}` }); continue; }
      if (!anchors.has(want) && !anchors.has(want.replace(/^user-content-/, ''))) broken.push({ file, line: l.line, link: dest, why: `no heading or id "${want}" in ${target}` });
    }
  }
  return { checked, skipped, broken };
}

/** Split broken links into allowlisted and not; report entries that excuse nothing. */
export function applyAllowlist(broken, entries) {
  const used = new Set();
  const remaining = [];
  const allowed = [];
  for (const b of broken) {
    const i = entries.findIndex((e) => e.file === b.file && e.link === b.link);
    if (i >= 0) { used.add(i); allowed.push(b); } else remaining.push(b);
  }
  const stale = entries.filter((_, i) => !used.has(i));
  return { remaining, allowed, stale };
}

/** An allowlist entry is one file, one exact link string, and a reason. */
export function allowlistProblems(entries) {
  if (!Array.isArray(entries)) return ['the allowlist must be a JSON array'];
  const p = [];
  entries.forEach((e, i) => {
    if (typeof e?.file !== 'string' || typeof e?.link !== 'string' || e.file === '' || e.link === '') p.push(`entry ${i}: needs an exact "file" and "link"`);
    if (typeof e?.reason !== 'string' || e.reason.trim().length < 20) p.push(`entry ${i}: needs a "reason" of at least 20 characters`);
    if (/[*?]/.test(e?.file ?? '') || /[*?]/.test(e?.link ?? '')) p.push(`entry ${i}: no wildcards; one exact link per entry`);
  });
  return p;
}

function main(argv) {
  const tracked = new Set(execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean));
  const mdFiles = argv.length ? argv : [...tracked].filter((f) => /\.md$/i.test(f)).sort();
  const read = (p) => { const abs = join(ROOT, p); return existsSync(abs) ? readFileSync(abs, 'utf8') : null; };
  const files = new Map(mdFiles.map((f) => [f, read(f) ?? '']));
  const entries = existsSync(join(ROOT, ALLOWLIST)) ? JSON.parse(readFileSync(join(ROOT, ALLOWLIST), 'utf8')) : [];
  const problems = allowlistProblems(entries);
  const { checked, skipped, broken } = checkLinks({ files, tracked, read });
  const { remaining, allowed, stale } = applyAllowlist(broken, entries);
  console.log(`  ${files.size} markdown files, ${checked} links checked, ${skipped} external skipped, ${allowed.length} allowlisted (${ALLOWLIST})`);
  for (const b of remaining) console.error(`  ✗ ${b.file}:${b.line}  ${b.link}  — ${b.why}`);
  if (!argv.length) for (const s of stale) problems.push(`allowlist entry no longer matches a broken link: ${s.file} ${s.link}`);
  for (const p of problems) console.error(`  ✗ ${p}`);
  if (remaining.length || problems.length) {
    console.error(`\n✗ ${remaining.length} broken markdown link(s)${problems.length ? `, ${problems.length} allowlist problem(s)` : ''}. Fix the link, or list it with its reason in ${ALLOWLIST}.`);
    return 1;
  }
  console.log('✓ Every relative markdown link and anchor resolves');
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) process.exitCode = main(process.argv.slice(2));

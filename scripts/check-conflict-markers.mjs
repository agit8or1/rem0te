#!/usr/bin/env node
/**
 * No tracked text file carries a merge-conflict marker line (0.248.2, §249,
 * roadmap `docs.changelog-stray-merge-markers`).
 *
 *   node scripts/check-conflict-markers.mjs            check `git ls-files`
 *   node scripts/check-conflict-markers.mjs a.md b.ts  check only these files
 *   node scripts/check-conflict-markers.mjs --self-test
 *
 * Until 0.248.2 nothing looked for them. Stacked release branches were
 * resolved with diff3 conflicts, and the resolution kept the
 * "||||||| parent of <sha> (vX …)" line of each one: twenty such lines
 * reached CHANGELOG.md (nine of them on main), between release sections, and
 * shipped in the in-app changelog. check-versions.mjs and
 * check-markdown-links.mjs read the file and passed, because a marker line
 * is neither a version heading nor a link.
 *
 * A marker is a line that starts with exactly seven of <, |, = or > and then
 * ends or continues with a space: what git writes (`<<<<<<< HEAD`,
 * `||||||| base`, `=======`, `>>>>>>> branch`). Seven `=` alone is also a
 * setext heading underline in Markdown, so a bare `=======` counts only when
 * a `<<<<<<<` or `>>>>>>>` line is in the same file; the other three always
 * count. Binary files (a NUL byte in the first 8 KB) are skipped.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Marker lines in `text`, as { line, text }; a bare ======= only beside <<<<<<< or >>>>>>>. */
export function findMarkers(text) {
  const lines = text.split('\n');
  const strong = /^(<{7}|\|{7}|>{7})(?: |$)/;
  const sep = /^={7}$/;
  const hasOpenClose = lines.some((l) => /^(<{7}|>{7})(?: |$)/.test(l.replace(/\r$/, '')));
  const out = [];
  lines.forEach((raw, i) => {
    const l = raw.replace(/\r$/, '');
    if (strong.test(l) || (hasOpenClose && sep.test(l))) out.push({ line: i + 1, text: l.slice(0, 100) });
  });
  return out;
}

function isBinary(buf) {
  return buf.subarray(0, 8192).includes(0);
}

function selfTest() {
  const cases = [
    ['clean\ntext\n', 0],
    ['a\n||||||| parent of abc (v1)\nb\n', 1],
    ['<<<<<<< HEAD\nx\n=======\ny\n>>>>>>> branch\n', 3],
    ['Title\n=======\n\nbody\n', 0],
    ['<<<<<<<\n', 1],
    ['<<<<<<<< eight\n', 0],
    ['  <<<<<<< indented\n', 0],
    ['x\r\n>>>>>>> b\r\n', 1],
  ];
  let bad = 0;
  for (const [t, n] of cases) {
    const got = findMarkers(t).length;
    if (got !== n) { bad++; console.error(`self-test: expected ${n}, got ${got} for ${JSON.stringify(t)}`); }
  }
  return bad;
}

function main(argv) {
  if (argv.includes('--self-test')) {
    const bad = selfTest();
    console.log(bad ? `check-conflict-markers self-test: ${bad} failed` : 'check-conflict-markers self-test: 8 passed');
    process.exit(bad ? 1 : 0);
  }
  if (selfTest()) { console.error('check-conflict-markers: self-test failed'); process.exit(1); }
  const files = argv.length ? argv : execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean);
  const found = [];
  for (const f of files) {
    let buf;
    try { buf = readFileSync(join(ROOT, f)); } catch { continue; }
    if (isBinary(buf)) continue;
    for (const m of findMarkers(buf.toString('utf8'))) found.push(`${f}:${m.line}: ${m.text}`);
  }
  if (found.length) {
    console.error(`check-conflict-markers: ${found.length} merge-conflict marker line(s) in tracked files:\n`);
    for (const l of found) console.error(`  ${l}`);
    console.error('\nResolve the conflict: keep the intended text and delete every marker line.');
    process.exit(1);
  }
  console.log(`✓ No merge-conflict marker in ${files.length} tracked file(s)`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));

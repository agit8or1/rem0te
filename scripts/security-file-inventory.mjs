#!/usr/bin/env node
// File inventory (0.324, §347): every tracked file, classified.
//
//   node scripts/security-file-inventory.mjs            write security/file-inventory.json
//   node scripts/security-file-inventory.mjs --check    fail on drift or on a tracked file no category takes (CI)
//   node scripts/security-file-inventory.mjs --list <category>   print that category's paths (local use; never written)
//
// Rules: security/file-inventory-rules.json (first matching category wins).
// Profiles: security/stack-profiles.json (`covers`, and for the shell profile
// the shebang-detected files of scripts/shell-files.mjs). The files are what
// git tracks (`git ls-files`: in CI, exactly HEAD's tree).
//
// The output holds counts, checked counts per stack profile and a SHA-256 of
// each category's sorted path list, never the paths: a path can itself be
// sensitive, and the digest is enough to detect drift. Deterministic.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { classify } from './lib/security-matrix.mjs';
import { trackedShellFiles } from './shell-files.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const OUT = 'security/file-inventory.json';

export function trackedFiles(root = ROOT) {
  return execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 }).split('\0').filter(Boolean).sort();
}

export const sha256 = (s) => createHash('sha256').update(s).digest('hex');

/** Builds the inventory document from files, rules and profiles. */
export function buildInventory(files, rules, profilesDoc, { shellFiles = [] } = {}) {
  const profiles = profilesDoc.profiles ?? [];
  const r = classify(files, rules, profiles, { extraCover: { 'posix-sh': new Set(shellFiles) } });
  const errs = [...r.errs];
  if (r.unclassified.length) errs.push(`${r.unclassified.length} tracked file(s) in no category; add a rule to security/file-inventory-rules.json:\n    ${r.unclassified.slice(0, 20).join('\n    ')}`);
  const categories = r.categories.map((c) => ({ ...c, pathsSha256: sha256(r.byCategory.get(c.id).files.join('\n')) }));
  const byKind = {};
  for (const c of categories) {
    const k = (byKind[c.kind] ??= { files: 0, checked: 0 });
    k.files += c.files; k.checked += c.checked;
  }
  const byProfile = {};
  for (const p of profiles) byProfile[p.id] = categories.reduce((n, c) => n + (c.profiles[p.id] ?? 0), 0);
  const total = files.length;
  const checked = categories.reduce((n, c) => n + c.checked, 0);
  return {
    errs,
    unclassified: r.unclassified,
    byCategory: r.byCategory,
    doc: {
      schema: 1,
      generatedBy: 'scripts/security-file-inventory.mjs',
      rules: 'security/file-inventory-rules.json',
      profiles: 'security/stack-profiles.json',
      note: 'Counts of tracked files by category, and how many a stack profile checks. Paths are not listed; pathsSha256 is the SHA-256 of the category\'s sorted path list, joined by newlines. Repository-wide scanners (Gitleaks, Trivy, Semgrep less .semgrepignore) read files beyond these counts and are not counted as a profile.',
      totals: { files: total, classified: total - r.unclassified.length, unclassified: r.unclassified.length, checkedByAStackProfile: checked, notCheckedByAStackProfile: total - r.unclassified.length - checked },
      byKind,
      byProfile,
      pathsSha256: sha256(files.join('\n')),
      categories,
    },
  };
}

function load(root = ROOT) {
  const json = (p) => JSON.parse(readFileSync(path.join(root, p), 'utf8'));
  const files = trackedFiles(root);
  // Only files that are tracked and present (a deleted-but-staged path is not inventoried).
  const present = files.filter((f) => existsSync(path.join(root, f)));
  return buildInventory(present, json('security/file-inventory-rules.json'), json('security/stack-profiles.json'), { shellFiles: trackedShellFiles(root) });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  const r = load();
  if (args.includes('--list')) {
    const id = args[args.indexOf('--list') + 1];
    const e = r.byCategory.get(id);
    if (!e) { console.error(`✗ no category ${id}`); process.exit(1); }
    console.log(e.files.join('\n'));
    process.exit(0);
  }
  if (r.errs.length) { for (const e of r.errs) console.error(`✗ ${e}`); process.exit(1); }
  const text = JSON.stringify(r.doc, null, 2) + '\n';
  if (args.includes('--check')) {
    const cur = existsSync(path.join(ROOT, OUT)) ? readFileSync(path.join(ROOT, OUT), 'utf8') : null;
    if (cur !== text) {
      let why = 'missing';
      if (cur) {
        const old = JSON.parse(cur);
        const changed = r.doc.categories.filter((c) => { const o = old.categories?.find((x) => x.id === c.id); return !o || o.pathsSha256 !== c.pathsSha256 || o.checked !== c.checked; }).map((c) => c.id);
        why = changed.length ? `categories changed: ${changed.join(', ')}` : 'content differs';
      }
      console.error(`✗ ${OUT} is not what the tracked files and rules give (${why}): run node scripts/security-file-inventory.mjs and commit it`);
      process.exit(1);
    }
    const t = r.doc.totals;
    console.log(`✓ file inventory current: ${t.files} tracked files in ${r.doc.categories.length} categories, none unclassified; ${t.checkedByAStackProfile} read by a stack profile`);
    process.exit(0);
  }
  writeFileSync(path.join(ROOT, OUT), text);
  console.log(`✓ wrote ${OUT} (${r.doc.totals.files} files, ${r.doc.categories.length} categories)`);
}

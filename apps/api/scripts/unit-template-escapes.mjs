#!/usr/bin/env node
// No backslash in an API template literal is silently dropped (0.196.3).
//
// In a JS template literal `\s`, `\R` or `\L` is not an escape: JavaScript
// drops the backslash and keeps the letter. Generated PowerShell is written in
// template literals, so a single backslash there changes the script that
// ships, and nothing throws. From 0.24 to 0.196.2 the Windows installer's
// Get-SvcPwLine read "$svcDirRustDesk.toml" (an undefined variable) with the
// pattern '^s*passwords*=', so its confirmation of the RustDesk password never
// matched (CodeQL js/useless-regexp-character-escape, alert #271).
//
// This walks every untagged template literal under apps/api/src with the
// TypeScript parser and fails on a backslash followed by anything that is not
// a JavaScript escape. Write `\\` for a literal backslash. A tagged template
// (String.raw and the like) keeps its backslashes and is skipped.
//
//   node apps/api/scripts/unit-template-escapes.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const API = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ts = createRequire(path.join(API, 'package.json'))('typescript');

// What a backslash may precede in a template literal and still mean something:
// \\ \` \$ \{ \} \' \" and the character escapes, plus a line continuation.
const MEANINGFUL = new Set(['\\', '`', '$', '{', '}', "'", '"', 'n', 'r', 't', 'b', 'f', 'v', '0', 'u', 'x', '\n', '\r']);

const files = [];
(function walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.tsx?$/.test(e.name) && !e.name.endsWith('.d.ts')) files.push(p);
  }
})(path.join(API, 'src'));

const found = [];
for (const file of files) {
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
  const visit = (n) => {
    if (ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) {
      let t = n.parent;
      while (t && ts.isTemplateSpan(t)) t = t.parent;
      if (t && ts.isTemplateExpression(t)) t = t.parent;
      const tagged = (t && ts.isTaggedTemplateExpression(t)) || ts.isTaggedTemplateExpression(n.parent);
      if (!tagged) {
        for (const m of (n.rawText ?? '').matchAll(/\\([\s\S])/g)) {
          if (MEANINGFUL.has(m[1])) continue;
          const { line } = sf.getLineAndCharacterOfPosition(n.getStart() + 1 + m.index);
          found.push(`${path.relative(API, file)}:${line + 1}: \\${m[1]} — ${sf.text.split('\n')[line].trim().slice(0, 100)}`);
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
}

if (found.length) {
  console.error(`✗ ${found.length} backslash(es) in template literals that JavaScript drops (write \\\\ for a backslash):`);
  for (const f of found) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ no dropped backslash in the template literals of ${files.length} files`);

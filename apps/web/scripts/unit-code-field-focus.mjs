#!/usr/bin/env node
// Every two-factor code field has the cursor when it appears (0.233.5,
// ux.mfa-code-autofocus).
//
//   node apps/web/scripts/unit-code-field-focus.mjs
//
// Signing in, setting up an authenticator at sign-in, accepting an invitation
// and setting one up on the account page each show a six-digit code field
// that is the only thing to fill in. Each needed a click before typing. This
// reads every page and component and fails on an input marked
// autoComplete="one-time-code" (the browser's own hint for these fields)
// without autoFocus, so a new one cannot come back without it. The
// recovery-code field is deliberately not focused: it sits behind a tab, and
// focus jumping into a panel as its tab is chosen pulls keyboard users off
// the tab list.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0, failed = 0;
const check = (ok, name, detail) => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`); }
};

function* walk(dir) {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (p.endsWith('.tsx')) yield p;
  }
}

// One JSX element: from `<Input` or `<input` to the `/>` that closes it.
// Inputs are always self-closing, and an arrow (`=>`) inside an attribute is
// not a `/>`, so the first one ends the element.
const ELEMENT = /<(?:Input|input)\b(.*?)\/>/gs;
const fields = [];
for (const root of ['app', 'components']) {
  for (const file of walk(join(WEB, root))) {
    const src = readFileSync(file, 'utf8');
    for (const m of src.matchAll(ELEMENT)) {
      if (!/one-time-code/.test(m[1])) continue;
      const id = /\bid="([^"]+)"/.exec(m[1])?.[1] ?? '(no id)';
      fields.push({ file: relative(WEB, file), id, focused: /\bautoFocus\b/.test(m[1]) });
    }
  }
}

const ids = fields.map((f) => f.id).sort();
for (const want of ['code', 'enrol-code', 'accept-code', 'acct-verification-code', 'stepup-value']) {
  check(ids.includes(want), `the scan finds the ${want} field`, ids.join(', '));
}
for (const f of fields) {
  check(f.focused, `${f.file} #${f.id} has the cursor when it appears (autoFocus)`);
}
// Focus lands on the field before a screen reader has read the set-up
// instructions (scan the QR code…), so each set-up field names them.
const SETUP = { 'enrol-code': 'enrol-help', 'accept-code': 'accept-enrol-help', 'acct-verification-code': 'acct-setup-help' };
for (const [id, help] of Object.entries(SETUP)) {
  const f = fields.find((x) => x.id === id);
  const src = f ? readFileSync(join(WEB, f.file), 'utf8') : '';
  const el = [...src.matchAll(ELEMENT)].find((m) => m[1].includes(`id="${id}"`))?.[1] ?? '';
  check(new RegExp(`aria-describedby=[^\\n]*${help}`).test(el) && src.includes(`id="${help}"`),
    `#${id} is described by its set-up instructions (#${help}), so focusing it skips nothing`);
}

const recovery = readFileSync(join(WEB, 'app/(auth)/mfa/page.tsx'), 'utf8');
const rec = /<Input\s+id="recovery"(.*?)\/>/s.exec(recovery);
check(rec && !/autoFocus/.test(rec[1]), 'the recovery-code field, behind its tab, is not focused');

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

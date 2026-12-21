#!/usr/bin/env node
// The confirmation dialog's reason field (0.249, ux.patching-reason-prompts, §250):
//
//   node --experimental-strip-types --no-warnings apps/web/scripts/unit-reason-field.mjs
//
// 1. lib/reason-field.ts is pure, and reasonState accepts exactly what the
//    API's ReasonDto accepts: for every input below, "ok" agrees with zod's
//    z.string().trim().min(3).max(300) built from the numbers read out of the
//    three services, and the value sent is zod's trimmed output.
//    PATCHING_REASON_BOUNDS is those numbers, never looser.
// 2. Optional fields: empty is allowed and sends ''; a short one is not.
// 3. The hint names the bounds and the count.
// 4. From the source: the dialog disables its confirm button until the reason
//    fits; the provider checks it again before answering, and answers null
//    on cancel; the five patching actions ask through it with the bounds,
//    destructive exactly where the action cannot be undone; no window.prompt.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const API = join(WEB, '..', 'api');
const { z } = createRequire(join(API, 'package.json'))('zod');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const read = (p) => readFileSync(p, 'utf8');

const libSrc = read(join(WEB, 'lib', 'reason-field.ts'));
check('lib/reason-field.ts is pure (no import, no clock, no request)', !/^import /m.test(libSrc) && !/Date\.now|new Date|fetch\(/.test(libSrc));
const R = await import(pathToFileURL(join(WEB, 'lib', 'reason-field.ts')).href);

// ── 1. The API's bounds ─────────────────────────────────────────────────────
const DTO = /const ReasonDto = z\.object\(\{ reason: z\.string\(\)\.trim\(\)\.min\((\d+)\)\.max\((\d+)\) \}\)\.strict\(\);/;
const services = [
  ['policies.service.ts', /async revoke\(actor: ActorContext, id: string, raw: unknown, now = new Date\(\)\) \{\s*const dto = ReasonDto\.safeParse\(raw \?\? \{\}\);/],
  ['patching.service.ts', /async setStatus\(actor: ActorContext, id: string, to: 'pause' \| 'resume' \| 'cancel', raw: unknown\) \{\s*const dto = ReasonDto\.safeParse\(raw \?\? \{\}\);/],
  ['series.service.ts', /async retire\(actor: ActorContext, id: string, raw: unknown\) \{\s*const dto = ReasonDto\.safeParse\(raw \?\? \{\}\);/],
];
const bounds = [];
for (const [file, uses] of services) {
  const src = read(join(API, 'src', 'patching', file));
  const m = DTO.exec(src);
  check(`${file}: ReasonDto is trim().min(n).max(m)`, !!m);
  check(`${file}: the route the console asks for parses ReasonDto`, uses.test(src));
  if (m) bounds.push([Number(m[1]), Number(m[2])]);
}
const B = R.PATCHING_REASON_BOUNDS;
check('PATCHING_REASON_BOUNDS is required, 3 to 300', B.required === true && B.minLength === 3 && B.maxLength === 300, JSON.stringify(B));
check('every service has the same bounds as PATCHING_REASON_BOUNDS', bounds.length === 3 && bounds.every(([a, b]) => a === B.minLength && b === B.maxLength), JSON.stringify(bounds));

const server = z.object({ reason: z.string().trim().min(bounds[0]?.[0] ?? 3).max(bounds[0]?.[1] ?? 300) }).strict();
const x = (n, c = 'a') => c.repeat(n);
const inputs = ['', ' ', '   ', 'a', 'ab', ' ab ', '\tab\n', 'abc', ' abc ', '\n\nabc\t', 'a b', 'é😀', 'é😀x', '😀😀', '😀😀😀', 'e\u0301x', `${x(298)}😀😀`, `${x(299)}😀😀`, x(299), x(300), ` ${x(300)} `, `\n${x(300)}\n\n`, x(301), ` ${x(301)}`, `${x(150)}   ${x(147)}`, `${x(150)}   ${x(148)}`, ' abc ', ' ab '];
for (const v of inputs) {
  const s = R.reasonState(v, B);
  const z1 = server.safeParse({ reason: v });
  check(`reasonState(${JSON.stringify(v.length > 20 ? `${v.slice(0, 8)}…(${v.length})` : v)}) agrees with the API`, s.ok === z1.success && (!s.ok || s.value === z1.data.reason),
    `console ${s.ok} "${s.value.slice(0, 20)}", API ${z1.success}`);
}
check('an empty required reason says it is required', R.reasonState('   ', B).problem === 'A reason is required.');
check('a short one says the minimum', R.reasonState('ab', B).problem === 'At least 3 characters.');
check('a long one says the maximum', R.reasonState(x(301), B).problem === 'At most 300 characters.');
check('a good one has no problem and counts trimmed characters', R.reasonState('  why  ', B).problem === '' && R.reasonState('  why  ', B).used === 3);

// ── 2. Optional ─────────────────────────────────────────────────────────────
const opt = { required: false, minLength: 3, maxLength: 50 };
check('optional: empty is allowed and sends nothing', R.reasonState('  ', opt).ok && R.reasonState('  ', opt).value === '');
check('optional: a short reason is still refused', !R.reasonState('ab', opt).ok);
check('optional: a long one is refused', !R.reasonState(x(51), opt).ok && R.reasonState(x(50), opt).ok);
check('required with minLength 0 still needs one character', !R.reasonState(' ', { required: true, minLength: 0, maxLength: 10 }).ok && R.reasonState('a', { required: true, minLength: 0, maxLength: 10 }).ok);

// ── 3. The hint ─────────────────────────────────────────────────────────────
check('the hint names the bounds and the count', R.reasonHintText(' abcd ', B) === 'Required, 3 to 300 characters · 4/300', R.reasonHintText(' abcd ', B));
check('an optional hint says optional', R.reasonHintText('', opt) === 'Optional, up to 50 characters · 0/50', R.reasonHintText('', opt));

// ── 4. The dialog, the provider and the five actions ────────────────────────
const dialog = read(join(WEB, 'components', 'common', 'confirm-dialog.tsx'));
check('the dialog labels the field (Label htmlFor the textarea id)', /<Label htmlFor=\{`\$\{id\}-reason`\}>/.test(dialog) && /id=\{`\$\{id\}-reason`\}/.test(dialog));
check('the field refuses typing past maxLength and is marked required', /maxLength=\{reason\.field\.maxLength\}/.test(dialog) && /aria-required=\{reason\.field\.required\}/.test(dialog));
check('the hint and problem are the field\'s description', /aria-describedby=\{`\$\{id\}-reason-hint/.test(dialog));
check('the confirm button is disabled until the reason fits', /const blocked = loading \|\| \(state !== null && !state\.ok\);/.test(dialog) && /disabled=\{blocked\}/.test(dialog));
check('destructive is the destructive button variant', /variant=\{destructive \? 'destructive' : 'default'\}/.test(dialog));

const provider = read(join(WEB, 'components', 'providers', 'confirm-provider.tsx'));
check('the provider checks the reason again before answering, and answers null otherwise',
  /const s = opts\?\.reason \? reasonState\(reasonText, opts\.reason\) : null;\s*r\.resolve\(ok && s\?\.ok \? s\.value : null\);/.test(provider));
check('a new question answers an open reason question null, a plain one false', /prev\.resolve\(prev\.withReason \? null : false\)/.test(provider));
check('the reason is cleared for each question', /setReasonText\(''\); setOpts\(o\);/.test(provider));

const sites = {
  revoke: read(join(WEB, 'app', '(app)', 'patching', 'policies', '[id]', 'page.tsx')),
  deployment: read(join(WEB, 'app', '(app)', 'patching', '[id]', 'page.tsx')),
  retire: read(join(WEB, 'components', 'patching', 'company-policies.tsx')),
};
check('Revoke asks through useConfirm with the bounds, destructive', /confirmLabel: 'Revoke policy', destructive: true,\s*reason: \{ label: 'Why revoke it\?'[^}]*\.\.\.PATCHING_REASON_BOUNDS \}/.test(sites.revoke) && /if \(why !== null\) revoke\.mutate\(why\);/.test(sites.revoke));
check('Retire asks through useConfirm with the bounds, destructive', /confirmLabel: 'Retire policy', destructive: true,\s*reason: \{ label: 'Why retire it\?'[^}]*\.\.\.PATCHING_REASON_BOUNDS \}/.test(sites.retire) && /if \(reason !== null\) retire\.mutate\(\{ id: s\.id, reason \}\);/.test(sites.retire));
check('pause, resume and cancel ask through useConfirm with the bounds',
  /const why = await confirmAsk\(\{ \.\.\.STATUS_ASK\[to\], reason: \{ \.\.\.STATUS_ASK\[to\]\.reason, \.\.\.PATCHING_REASON_BOUNDS \} \}\);\s*if \(why !== null\) setStatus\.mutate\(\{ to, why \}\);/.test(sites.deployment));
const flag = (k) => new RegExp(`${k}: \\{ title: '[^']+', description: '[^']+', confirmLabel: '[^']+', destructive: (true|false),`).exec(sites.deployment)?.[1];
check('only cancel is destructive (pause and resume undo each other)', flag('pause') === 'false' && flag('resume') === 'false' && flag('cancel') === 'true', JSON.stringify([flag('pause'), flag('resume'), flag('cancel')]));
const PROMPT = /(?<![\w.$])(?:window\.|globalThis\.|self\.)?prompt\(/;
for (const [k, src] of Object.entries(sites)) check(`${k}: no window.prompt`, !PROMPT.test(src));

console.log(`unit-reason-field: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

#!/usr/bin/env node
// The accept-invite page and the permission gate (0.166, §157,
// in.invite-accept-flow, ux.security-center-refusal-flash).
//
//   node apps/web/scripts/unit-invite-page.mjs
//
// lib/invite-accept.ts and lib/permission-gate.ts are pure, so they are
// transpiled with the workspace's TypeScript and run as they are. Covered:
// the token shape and password floor agree with the API's pure module; the
// step after an answer is decided only from the API's outcome; a refusal is
// the API's own words; a page refuses only once the permission read has
// settled; every page that draws the 403 Refused box decides through
// permissionGate; and, from the sources, the page posts only to the three
// /auth/invite routes, takes the token out of the address bar, asks with
// useConfirm, labels its fields, and is public by an exact match.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const load = (rel) => {
  const src = readFileSync(join(WEB, rel), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return { mod: mod.exports, src };
};
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;
const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');

// ── lib/invite-accept.ts ────────────────────────────────────────────────────
const { mod: L, src: lsrc } = load('lib/invite-accept.ts');
check(!/^import\b/m.test(lsrc) && !/Date\.now|new Date\(|fetch\(|window\./.test(code(lsrc)), 'invite-accept.ts imports nothing and reads no clock, fetch or window');
const api = read('apps/api/src/auth/invite-accept.ts');
check(api.includes(`export const INVITE_TOKEN_RE = ${L.INVITE_TOKEN_RE.toString()};`), 'the token shape is the API\'s', L.INVITE_TOKEN_RE.toString());
check(api.includes(`export const PASSWORD_MIN = ${L.PASSWORD_MIN};`) && api.includes(`export const PASSWORD_MAX = ${L.PASSWORD_MAX};`), 'the password floor and ceiling are the API\'s');
check(L.stepAfterAccept({ outcome: 'password_set', mfaEnrolment: false }) === 'signin', 'password_set → sign in');
check(L.stepAfterAccept({ outcome: 'password_set', mfaEnrolment: true }) === 'enrol', 'password_set with mfaEnrolment → enrolment');
check(L.stepAfterAccept({ outcome: 'password_set', mfaEnrolment: 'yes' }) === 'signin', 'only mfaEnrolment === true enrols');
check(L.stepAfterAccept({ outcome: 'existing_account', mfaEnrolment: true }) === 'existing', 'existing_account → existing, never enrolment');
check(L.stepAfterAccept({ outcome: 'other' }) === null && L.stepAfterAccept(null) === null, 'anything else is no step');
check(L.acceptError({ code: 'X', message: 'Server words.' }) === 'Server words.', 'a refusal is the API\'s own message');
check(/not valid/.test(L.acceptError({ code: 'INVITE_NOT_VALID' })) && /could not be accepted/.test(L.acceptError(undefined)), 'with no message, words of its own');
check(L.passwordFormProblem('x'.repeat(11), 'x'.repeat(11)) !== null && L.passwordFormProblem('x'.repeat(12), 'x'.repeat(12)) === null
  && L.passwordFormProblem('x'.repeat(12), 'y'.repeat(12)) !== null && L.passwordFormProblem('x'.repeat(257), 'x'.repeat(257)) !== null, 'the form checks length and that both fields agree');

// ── lib/permission-gate.ts ──────────────────────────────────────────────────
const { mod: G, src: gsrc } = load('lib/permission-gate.ts');
check(!/^import\b/m.test(gsrc), 'permission-gate.ts imports nothing');
check(G.permissionGate(true, false) === 'checking' && G.permissionGate(false, false) === 'refused' && G.permissionGate(true, true) === 'allowed' && G.permissionGate(false, true) === 'allowed',
  'checking while the read is out, refused only once it settled, allowed as soon as it allows');
const refusing = execFileSync('grep', ['-rl', 'Refused error={{ response: { status: 403', 'app', 'components'], { cwd: WEB, encoding: 'utf8' }).split('\n').filter(Boolean);
const ungated = refusing.filter((f) => {
  const s = readFileSync(join(WEB, f), 'utf8');
  return !/const \{ can, isLoading: permsLoading[,} ]/.test(s) || !/const gate = permissionGate\(permsLoading, allowed\);/.test(s)
    || !s.includes("{gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : ") || /\{!allowed \? /.test(s);
});
check(refusing.length >= 14 && ungated.length === 0, `every page that draws the 403 Refused box decides through permissionGate (${refusing.length})`, ungated.join(', '));
const autos = ['app/(app)/automation/schedules/page.tsx', 'app/(app)/automation/tasks/page.tsx', 'app/(app)/automation/schedules/new/page.tsx'];
check(autos.every((f) => readFileSync(join(WEB, f), 'utf8').includes("if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className=\"p-6\"><PermissionChecking /></div> : ")),
  'the automation pages that refuse without View devices wait for the read too');
check(/export function PermissionChecking\(\) \{\s*return \(\s*<p role="status" data-testid="permission-checking"/.test(read('apps/web/components/reports/report-kit.tsx')), 'PermissionChecking is a status');

// ── The page ────────────────────────────────────────────────────────────────
const page = read('apps/web/app/(auth)/accept-invite/page.tsx');
const pc = code(page);
const posts = [...pc.matchAll(/bare\.(post|get|put|patch|delete)\('([^']+)'/g)].map((m) => `${m[1]} ${m[2]}`);
check(J(posts) === J(['post /auth/invite/mfa/setup', 'post /auth/invite/accept', 'post /auth/invite/mfa/confirm']) && !/\bfetch\(|authApi|mfaApi/.test(pc), 'the page posts only to the three /auth/invite routes', J(posts));
check(/window\.history\.replaceState\(null, '', window\.location\.pathname\)/.test(pc), 'the token is taken out of the address bar once read');
check(!/window\.confirm|confirm\(\s*['"`]/.test(pc) && /useConfirm\(\)/.test(pc), 'it asks with useConfirm, never window.confirm');
check(/<ScrollRegion label="Recovery codes"/.test(pc) && (pc.match(/<StatusBadge tone="[a-z]+" label="[^"]+" \/>/g) ?? []).length === 4, 'recovery codes in a ScrollRegion; every state is a StatusBadge with a word');
const ids = [...pc.matchAll(/<Input\s+id="([^"]+)"/g)].map((m) => m[1]);
check(ids.length === 3 && ids.every((id) => pc.includes(`<Label htmlFor="${id}">`)), 'every field has its label', J(ids));
check(!/#[0-9a-fA-F]{3,8}\b/.test(pc) && !/\b(amber|yellow|orange|emerald)-/.test(pc) && !/text-\[(?:[0-9]|1[01])px\]/.test(pc), 'no hex colour, no forbidden status colour, no text under 12 px');
check(/useEffect\(\(\) => \{\s*if \(step !== 'enrol' \|\| setup\) return;/.test(pc) && /async function submit\(e: FormEvent\)/.test(pc) && !/useEffect\([^)]*accept/.test(pc), 'opening the page posts nothing: only the button accepts');
const mw = read('apps/web/middleware.ts');
check(/const PUBLIC_EXACT = \['\/quick', '\/download', '\/verify-email', '\/accept-invite'\];/.test(mw) && !/PUBLIC_PREFIXES = \[[^\]]*accept-invite/.test(mw), '/accept-invite is public by an exact match, never a prefix');

console.log(`${failures.length ? '\x1b[31m' : '\x1b[32m'}${passed} passed, ${failures.length} failed\x1b[0m`);
if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }

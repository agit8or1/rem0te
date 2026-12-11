#!/usr/bin/env node
// Guided setup (0.96, UX P1-10a; directive §18):
// apps/api/src/setup/setup-steps.ts (the server's judge) and
// apps/web/lib/setup-guide.ts (the wording), both pure, transpiled here.
//
//   node apps/web/scripts/unit-guided-setup.mjs
//
// The eighteen steps in the directive's order; a step is done only from a
// fact, and nothing the server could not read is done; a required step is
// never skipped and done beats skipped; setup completes with every optional
// step skipped (S-5: no PSA, AI or other peer needed); 0107's CHECK names
// exactly the optional steps; the page and the service change nothing but the
// skip list.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const API = join(ROOT, 'apps', 'api');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const read = (...p) => readFileSync(join(...p), 'utf8');

function load(path, name) {
  const js = ts.transpileModule(read(path), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  if (/\brequire\s*\(/.test(js)) throw new Error(`${name} imports a module: it must stay pure`);
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return mod.exports;
}
const S = load(join(API, 'src', 'setup', 'setup-steps.ts'), 'setup-steps.ts');
const G = load(join(WEB, 'lib', 'setup-guide.ts'), 'setup-guide.ts');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── The catalog ────────────────────────────────────────────────────────────
const DIRECTIVE = ['identity', 'branding', 'address', 'rustdesk', 'rustdesk_reach', 'admin', 'mfa', 'signer', 'signed_updates',
  'customer', 'technicians', 'monitoring', 'notifications', 'psa', 'ai', 'backup', 'security_review', 'health'];
check('eighteen steps in the directive order', eq(S.SETUP_STEP_IDS, DIRECTIVE));
check('the catalog follows the ids', eq(S.SETUP_STEPS.map((s) => s.id), DIRECTIVE));
check('OPTIONAL_STEPS is exactly the optional steps, in order', eq(S.OPTIONAL_STEPS, S.SETUP_STEPS.filter((s) => s.optional).map((s) => s.id)));
for (const peer of ['psa', 'ai']) check(`${peer} is optional (S-5)`, S.SETUP_STEPS.find((s) => s.id === peer).optional === true);
for (const s of S.SETUP_STEPS) {
  check(`${s.id}: links to a console page`, /^\/[a-z0-9/-]*$/.test(s.link) && !s.link.startsWith('//'));
  check(`${s.id}: says what it makes available`, s.unlocks.length > 10 && s.linkLabel.length > 2);
  check(`${s.id}: has a track`, s.track === 'basic' || s.track === 'advanced');
}
const pages = (p) => { try { read(WEB, 'app', '(app)', ...p.split('/').filter(Boolean), 'page.tsx'); return true; } catch { return false; } };
for (const s of S.SETUP_STEPS) {
  if (s.link.startsWith('/docs/')) {
    const slug = s.link.slice('/docs/'.length);
    check(`${s.id}: its doc page exists`, (() => { try { read(ROOT, 'docs', `${slug}.md`); return true; } catch { return false; } })());
  } else check(`${s.id}: its page exists (${s.link})`, pages(s.link));
}

// 0107's CHECK names exactly OPTIONAL_STEPS, in order.
const mig = read(API, 'prisma', 'migrations', '0107_setup_skipped', 'migration.sql');
const arr = mig.match(/<@ ARRAY\[([^\]]+)\]/);
check('0107 CHECK names exactly OPTIONAL_STEPS', arr && eq(arr[1].split(',').map((x) => x.trim().replace(/'/g, '')), [...S.OPTIONAL_STEPS]), arr?.[1]);
check('0107 adds the two audit actions', /ADD VALUE IF NOT EXISTS 'SETUP_STEP_SKIPPED'/.test(mig) && /ADD VALUE IF NOT EXISTS 'SETUP_STEP_RESUMED'/.test(mig));
const schema = read(API, 'prisma', 'schema.prisma');
check('schema has setupSkipped', /setupSkipped String\[\] @default\(\[\]\)/.test(schema));

// ── Judging ────────────────────────────────────────────────────────────────
const unread = {
  tenantName: null, branding: null, address: null, tls: null, rustdesk: null, relay: null, devicesWithRustdeskId: 0, rustdeskKnown: { sampled: 0, known: null },
  admins: { count: 0, withMfa: 0, passkeys: 0 }, findings: null, posture: null, signerConfigured: false, updateTrust: null,
  customers: 0, technicianAssignments: 0, monitoring: { recommended: 6, present: 0 }, email: null, psa: { connectors: 0, enabled: 0 },
  ai: null, services: null, skipped: [],
};
const blank = S.setupSteps(unread);
check('nothing unread or absent is done', blank.every((s) => s.state !== 'done'), blank.filter((s) => s.state === 'done').map((s) => s.id).join());
for (const id of ['identity', 'branding', 'address', 'rustdesk', 'rustdesk_reach', 'notifications', 'ai', 'security_review', 'health'])
  check(`${id}: unread is unknown`, blank.find((s) => s.id === id).state === 'unknown');
check('empty setup is not complete', S.setupSummary(blank).complete === false);
check('resumes at the first unfinished step', S.setupSummary(blank).next === 'identity');

const good = {
  tenantName: 'Acme IT', branding: { logo: true, accentCustom: false }, address: { effective: 'https://remote.example.com', source: 'setting' },
  tls: [{ id: 'web.tls', status: 'pass', evidence: 'ok' }], rustdesk: { relayHost: 'remote.example.com', publicKey: true },
  relay: { hbbs: 'active', hbbr: 'active' }, devicesWithRustdeskId: 3, rustdeskKnown: { sampled: 3, known: 3 }, relayHostForCheck: 'remote.example.com', admins: { count: 2, withMfa: 2, passkeys: 1 },
  findings: { 'portal.approval_signer': { id: 'portal.approval_signer', status: 'pass', evidence: 'answers' } },
  posture: { grade: 'A', failingCritical: 0, failingHigh: 0, unknown: 0 }, signerConfigured: true,
  updateTrust: { configured: true, reason: null, warnings: 0 }, customers: 4, technicianAssignments: 2, monitoring: { recommended: 6, present: 6 },
  email: { enabled: true, lastTest: 'sent', confirmedRecipients: 1 }, psa: { connectors: 1, enabled: 1 }, ai: { enabled: true, lastTest: 'ok' },
  services: [{ name: 'API', status: 'active' }], skipped: [],
};
const all = S.setupSteps(good);
const state = (steps, id) => steps.find((s) => s.id === id).state;
check('a fully set-up server is complete', S.setupSummary(all).complete && S.setupSummary(all).next === null);
check('connectivity is never done: Rem0te cannot test from outside', state(all, 'rustdesk_reach') === 'partial');
check('backups are always checked by hand', state(all, 'backup') === 'manual');
for (const id of DIRECTIVE.filter((x) => !['rustdesk_reach', 'backup'].includes(x))) check(`${id}: done on good facts`, state(all, id) === 'done', state(all, id));

const v = (over, id) => S.judgeStep(id, { ...good, ...over });
check('a default address is to do', v({ address: { effective: 'http://localhost:3000', source: 'default' } }, 'address').state === 'todo');
check('an http address needs attention', v({ address: { effective: 'http://remote.example.com', source: 'setting' } }, 'address').state === 'attention');
check('a failing certificate needs attention', v({ tls: [{ id: 'web.tls', status: 'fail', evidence: 'expired', fix: 'renew' }] }, 'address').state === 'attention');
check('an unread certificate is only partial', v({ tls: null }, 'address').state === 'partial');
check('an accepted certificate finding does not block', v({ tls: [{ id: 'web.tls', status: 'fail', evidence: 'x', accepted: true }] }, 'address').state === 'done');
check('no public key needs attention', v({ rustdesk: { relayHost: 'r', publicKey: false } }, 'rustdesk').state === 'attention');
check('no enrolled device known to the ID server needs attention',
  v({ rustdeskKnown: { sampled: 4, known: 0 } }, 'rustdesk_reach').state === 'attention' && /21116/.test(v({ rustdeskKnown: { sampled: 4, known: 0 } }, 'rustdesk_reach').fix));
check('known devices are evidence, still only partial', v({}, 'rustdesk_reach').state === 'partial' && /3 enrolled devices reached the ID server/.test(v({}, 'rustdesk_reach').summary));
check('the summary gives the external check command', v({}, 'rustdesk_reach').summary.includes(S.externalCheckCommand('remote.example.com')) && S.externalCheckCommand('h') === 'python3 rem0te-external-check.py --hbbs h:21116');
check('an unreadable peer table is not a failure', v({ rustdeskKnown: { sampled: 4, known: null } }, 'rustdesk_reach').state === 'partial');
check('the external check script exists', (() => { try { read(ROOT, 'deploy', 'scripts', 'rem0te-external-check.py'); return true; } catch { return false; } })());
check('a stopped hbbr needs attention', v({ relay: { hbbs: 'active', hbbr: 'failed' } }, 'rustdesk_reach').state === 'attention');
check('an admin without MFA is to do', v({ admins: { count: 2, withMfa: 1, passkeys: 1 } }, 'mfa').state === 'todo');
check('MFA without a passkey is partial', v({ admins: { count: 1, withMfa: 1, passkeys: 0 } }, 'mfa').state === 'partial');
check('a configured signer with no reading is unknown', v({ findings: {} }, 'signer').state === 'unknown');
check('a signer that does not answer needs attention', v({ findings: { 'portal.approval_signer': { id: 'x', status: 'fail', evidence: 'refused' } } }, 'signer').state === 'attention');
check('no signer is to do', v({ signerConfigured: false }, 'signer').state === 'todo');
check('email never tested needs attention', v({ email: { enabled: true, lastTest: null, confirmedRecipients: 1 } }, 'notifications').state === 'attention');
check('email with no confirmed recipient is partial', v({ email: { enabled: true, lastTest: 'sent', confirmedRecipients: 0 } }, 'notifications').state === 'partial');
check('AI whose test failed needs attention', v({ ai: { enabled: true, lastTest: 'unauthorized' } }, 'ai').state === 'attention');
check('a disabled PSA connector is not done', v({ psa: { connectors: 1, enabled: 0 } }, 'psa').state === 'todo');
check('a high finding needs attention', v({ posture: { grade: 'C', failingCritical: 0, failingHigh: 1, unknown: 0 } }, 'security_review').state === 'attention');
check('unread checks are only partial', v({ posture: { grade: 'A', failingCritical: 0, failingHigh: 0, unknown: 2 } }, 'security_review').state === 'partial');
check('a stopped service needs attention', v({ services: [{ name: 'PostgreSQL', status: 'inactive' }] }, 'health').state === 'attention');
check('some recommended monitors is partial', v({ monitoring: { recommended: 6, present: 3 } }, 'monitoring').state === 'partial');

// ── Skipping ───────────────────────────────────────────────────────────────
const minimal = { ...good, branding: { logo: false, accentCustom: false }, signerConfigured: false, updateTrust: { configured: false, reason: 'not set', warnings: 0 },
  technicianAssignments: 0, monitoring: { recommended: 6, present: 0 }, email: { enabled: false, lastTest: null, confirmedRecipients: 0 },
  psa: { connectors: 0, enabled: 0 }, ai: { enabled: false, lastTest: null } };
check('open optional steps never block completion', S.setupSummary(S.setupSteps(minimal)).complete === true && S.setupSummary(S.setupSteps(minimal)).optionalLeft > 0);
const skippedAll = S.setupSteps({ ...minimal, skipped: [...S.OPTIONAL_STEPS] });
check('S-5: every optional step skipped, setup is complete', S.setupSummary(skippedAll).complete && S.setupSummary(skippedAll).optionalLeft === 0);
check('skipped optional steps show skipped', ['branding', 'signer', 'psa', 'ai'].every((id) => state(skippedAll, id) === 'skipped'));
const req = S.setupSteps({ ...unread, skipped: ['identity', 'mfa', 'health'] });
check('a required step is never skipped', ['identity', 'mfa', 'health'].every((id) => state(req, id) !== 'skipped'));
check('done beats skipped', state(S.setupSteps({ ...good, skipped: ['psa'] }), 'psa') === 'done');
check('isOptionalStep refuses a required or unknown step', !S.isOptionalStep('mfa') && !S.isOptionalStep('nope') && S.isOptionalStep('psa'));

// ── The web wording ────────────────────────────────────────────────────────
const STATES = ['done', 'partial', 'attention', 'todo', 'skipped', 'unknown', 'manual'];
check('every state is worded', eq(Object.keys(G.STATE_LABEL), STATES));
check('only done is labelled Done', Object.entries(G.STATE_LABEL).every(([k, v]) => (v.label === 'Done') === (k === 'done')));
check('the web and API agree on finished', eq([...G.FINISHED_STATES], [...S.FINISHED]));
const views = S.setupSteps(unread);
check('the basic track leaves out the advanced steps', G.stepsFor(views, 'basic').every((s) => s.track === 'basic') && G.stepsFor(views, 'basic').length < 18);
check('the advanced track shows every step', G.stepsFor(views, 'advanced').length === 18);
check('resume honours the step asked for', G.resumeAt(views, 'mfa') === 'mfa');
check('resume ignores a step the track hides', G.resumeAt(G.stepsFor(views, 'basic'), 'psa') === 'identity');
check('progress counts required left', G.progress(S.setupSteps(good)).complete && !G.progress(views).complete);

// ── In-place checks (0.97) ──────────────────────────────────────────────────
check('three checks, each on its own step', eq(S.SETUP_CHECKS, ['address', 'email', 'ai'])
  && eq(S.SETUP_STEPS.filter((x) => x.check).map((x) => [x.id, x.check]), [['address', 'address'], ['notifications', 'email'], ['ai', 'ai']]));
check('the web names the same checks', eq(Object.keys(G.CHECKS), [...S.SETUP_CHECKS]));
check('each check is an existing route of its page', eq(Object.values(G.CHECKS).map((c) => c.route), ['/admin/public-address/check', '/email/settings/test', '/ai/settings/test']));
const routeIn = (file, re) => re.test(read(API, 'src', ...file.split('/')));
check('those routes exist, unchanged, without a new route',
  routeIn('platform/public-url.controller.ts', /@Controller\('admin\/public-address'\)[\s\S]*@Post\('check'\)/)
  && routeIn('email/email.controller.ts', /@Controller\('email\/settings'\)[\s\S]*@Post\('test'\)/)
  && routeIn('ai/ai.controller.ts', /@Post\('test'\)/));
check('the address check takes the address in use', S.setupSteps(good).find((x) => x.id === 'address').checkInput === 'https://remote.example.com'
  && S.setupSteps(unread).find((x) => x.id === 'address').checkInput === undefined);
check('an address check passes only when it reached this server', G.checkResultText('address', { reachable: true, sameServer: true, detail: 'x' }).ok
  && !G.checkResultText('address', { reachable: true, sameServer: false, detail: 'y' }).ok);
check('a mail test passes only when sent', G.checkResultText('email', { ok: true, to: 'a***@x' }).ok && !G.checkResultText('email', { ok: false, status: 'email_off' }).ok
  && /email_off/.test(G.checkResultText('email', { ok: false, status: 'email_off' }).text));
check('an unknown answer is not a pass', !G.checkResultText('ai', null).ok && !G.checkResultText('address', undefined).ok);

// ── What may change ────────────────────────────────────────────────────────
const svc = read(API, 'src', 'setup', 'setup.service.ts');
const ctl = read(API, 'src', 'setup', 'setup.controller.ts');
const page = read(WEB, 'app', '(app)', 'setup', 'page.tsx');
const writes = [...svc.matchAll(/\.(create|createMany|update|updateMany|upsert|delete|deleteMany|\$executeRaw\w*)\(/g)].map((m) => m[1]);
check('the service writes only the skip list', eq(writes, ['updateMany']), writes.join());
check('that write names only setupSkipped', /updateMany\(\{ where: \{ id: 'singleton', setupSkipped: \{ equals: row\.setupSkipped \} \}, data: \{ setupSkipped: next \} \}\)/.test(svc));
check('the skip is refused for a required step before any write', svc.indexOf('isOptionalStep(step)') > 0 && svc.indexOf('isOptionalStep(step)') < svc.indexOf('$transaction'));
check('the controller is Platform Admin only', /@UseGuards\(PlatformAdminGuard\)/.test(ctl));
check('the controller has one GET and one PUT', (ctl.match(/@(Get|Post|Put|Patch|Delete)\(/g) ?? []).join() === '@Get(,@Put(');
check('the page reads status, writes only the skip, and runs only the three page checks', eq([...page.matchAll(/api\.(get|post|put|patch|delete)\(\s*[`'"]([^`'"]+)/g)].map((m) => `${m[1]} ${m[2]}`),
  ['get /setup/status', 'put /setup/steps/${id}/skip', 'post /admin/public-address/check', 'post /email/settings/test', 'post /ai/settings/test']));
check('the page keeps no browser storage', !/localStorage|sessionStorage|indexedDB/.test(page));
for (const [name, src] of [['setup-guide.ts', read(WEB, 'lib', 'setup-guide.ts')], ['setup page', page], ['setup-steps.ts', read(API, 'src', 'setup', 'setup-steps.ts')]]) {
  check(`${name}: no hex colour`, !/#[0-9a-fA-F]{3,8}\b/.test(src.replace(/'#3B82F6'/g, '')));
  check(`${name}: no yellow/orange/emerald/amber`, !/\b(yellow|orange|emerald|amber)-/.test(src));
  check(`${name}: no text under 12px`, !/text-\[(?:[0-9]|1[01])px\]|text-\[0?\.\d+rem\]/.test(src));
  check(`${name}: no window.confirm`, !/window\.confirm|\bconfirm\(/.test(src));
}
check('setup-steps.ts reads no clock', !/Date\.now|new Date/.test(read(API, 'src', 'setup', 'setup-steps.ts')));
check('the nav names the page for Platform Admins', /href: '\/setup', label: 'Guided setup'[^\n]*c\.isPlatformAdmin/.test(read(WEB, 'components', 'layout', 'nav-model.ts')));

console.log(`unit-guided-setup: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

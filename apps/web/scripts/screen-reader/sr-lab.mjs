#!/usr/bin/env node
/**
 * The screen-reader lab (0.159, ux.screen-reader-run, §151): the real
 * console, driven by a real screen reader on a GitHub-hosted runner, with
 * what it said recorded and judged.
 *
 *   node apps/web/scripts/screen-reader/sr-lab.mjs --reader nvda|voiceover --part <dir> [--in-place]
 *       The real run (lab-screen-reader.yml): NVDA on windows-latest,
 *       VoiceOver on macos-latest, through Guidepup (@guidepup/playwright).
 *       Starts the API (apps/api/dist) and the web standalone build against
 *       DATABASE_URL, seeds its own fixtures, runs sr.spec.mjs under
 *       Playwright, then writes to <dir>: steps.jsonl (every step: what was
 *       announced and what the page held), phrases.txt (the spoken phrase
 *       log), result.json (the judgement) and summary.md. Exits 1 on a
 *       defect (judge.mjs) or a broken lab (a scenario that did not run).
 *       Refuses anywhere but a GitHub-hosted runner.
 *   node …/sr-lab.mjs --stack-check
 *       The same stack and fixtures on this host, walked with headless
 *       Chromium and no screen reader: every scenario's page, selector and
 *       keyboard step runs, and the page half of the judge (focus lost to
 *       the document, an unnamed dialog or region, a focused control with no
 *       name) is applied. What a screen reader says is not tested here.
 *   node …/sr-lab.mjs --dry-run
 *       No database, no browser: the refusals, the scenarios against the
 *       console's routes and the spec, the judge against recorded phrases
 *       of both readers (each defect kind found, clean phrases passed), the
 *       summary and the workflow's wiring. CI runs it.
 *   node …/sr-lab.mjs --merge <parts dir> <out dir>
 *       The two readers' parts into one evidence file and one summary;
 *       exits 1 when a part is missing or says the lab broke.
 *
 * Refuses (guards.mjs, before anything starts or connects): ports 3000, 3001,
 * 443, 4000 and 4001, a database whose name lacks "test" or "scratch", and
 * a build whose baked-in API destination is not this lab's own API. Its API
 * runs with every background sweep the API reads switched off, found from the
 * source as e2e-ui.mjs's are.
 */
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { refusal, origins, realRunRefusal, FORBIDDEN_PORTS, DEFAULT_API_PORT, DEFAULT_WEB_PORT } from './guards.mjs';
import { SCENARIOS, STEP_KINDS, fixturePath, fixtureValue } from './scenarios.mjs';
import { ensureBrowseMode, needsBrowseProbe } from './browse.mjs';
import { judgeRun, judgeStep, summaryMarkdown, unlabelledPhrase, unnamedContainerPhrase, parseSnapshotHead, snapshotHead } from './judge.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(HERE, '../..');
const ROOT = path.resolve(WEB_DIR, '../..');
const API_DIR = path.join(ROOT, 'apps/api');
const READERS = { nvda: { name: 'NVDA', platform: 'win32' }, voiceover: { name: 'VoiceOver', platform: 'darwin' } };

const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };

let pass = 0, fail = 0;
const failures = [];
const check = (c, m, d = '') => {
  if (c) { pass++; console.log(`  ok   ${m}`); } else { fail++; failures.push(m); console.log(`  FAIL ${m}${d ? `\n       ${String(d).slice(0, 1200)}` : ''}`); }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── Dry run ────────────────────────────────────────────────────────────────
if (flag('--dry-run')) {
  console.log('Screen-reader lab, dry run (no database, no browser, no screen reader)\n');
  // The refusals.
  const db = 'postgresql://u:p@127.0.0.1:5432/rem0te_sr_scratch';
  check(refusal({ webPort: DEFAULT_WEB_PORT, apiPort: DEFAULT_API_PORT, databaseUrl: db }) === null, 'the default ports and a scratch database are accepted');
  for (const p of FORBIDDEN_PORTS) {
    check(/Refusing port/.test(refusal({ webPort: p, apiPort: DEFAULT_API_PORT, databaseUrl: db }) ?? ''), `web port ${p} is refused`);
    check(/Refusing port/.test(refusal({ webPort: DEFAULT_WEB_PORT, apiPort: p, databaseUrl: db }) ?? ''), `API port ${p} is refused`);
  }
  for (const name of ['reboot_remote', 'reboot_remote_docs', 'rem0te_prod']) {
    check(/not a test or scratch database/.test(refusal({ webPort: DEFAULT_WEB_PORT, apiPort: DEFAULT_API_PORT, databaseUrl: `postgresql://u:p@127.0.0.1:5432/${name}` }) ?? ''), `database ${name} is refused`);
  }
  check(/not a PostgreSQL address/.test(refusal({ webPort: DEFAULT_WEB_PORT, apiPort: DEFAULT_API_PORT, databaseUrl: '' }) ?? ''), 'no DATABASE_URL is refused');
  check(Object.values(origins({ webPort: 3511, apiPort: 3512 })).every((o) => /^http:\/\/127\.0\.0\.1:\d+$/.test(o)), 'the lab\'s origins are loopback http');
  check(realRunRefusal({}) !== null && realRunRefusal({ GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted' }) !== null
    && realRunRefusal({ GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' }) === null, 'a real screen reader runs only on a GitHub-hosted runner');

  // The scenarios: every page is a console page, every step kind is one the spec runs.
  const spec = readFileSync(path.join(HERE, 'sr.spec.mjs'), 'utf8');
  const fx = { main: 'cmain00000000000000000000', alert: 'calert0000000000000000000', business: 'cbiz000000000000000000000', email: 'a@test.invalid', password: 'x', wrongPassword: 'y' };
  for (const sc of SCENARIOS) {
    const p = new URL(fixturePath(sc.path, fx), 'http://x').pathname;
    const segs = p.split('/').filter(Boolean).map((s) => (/^c[a-z0-9]{20,}$/.test(s) ? '[id]' : s));
    const found = ['(app)', '(auth)'].some((g) => existsSync(path.join(WEB_DIR, 'app', g, ...segs, 'page.tsx')));
    check(found, `scenario ${sc.id}: ${sc.path} is a console page`, segs.join('/'));
    check(sc.steps.every((s) => STEP_KINDS.includes(s.kind) && spec.includes(`s.kind === '${s.kind}'`)), `scenario ${sc.id}: every step is one the spec runs`);
    check(sc.steps.every((s) => !s.value || typeof fixtureValue(s.value, fx) === 'string'), `scenario ${sc.id}: every value it types names a fixture field`);
  }
  check(['sign-in', 'device-list', 'device-page', 'patch-policy-form', 'alert', 'security-tab'].every((id) => SCENARIOS.some((s) => s.id === id)),
    'the walk covers sign-in, the device list, a device page, a patch policy form, an alert and the Security tab');
  const securitySteps = SCENARIOS.find((s) => s.id === 'security-tab')?.steps ?? [];
  const anchored = (i) => i > 0 && securitySteps[i - 1].kind === 'focus'
    && securitySteps[i - 1].selector === '[data-testid="skip-link"]' && securitySteps[i - 1].expectFocus;
  const headings = securitySteps.findIndex((s) => s.kind === 'heading' && s.times >= 6);
  const sweep = securitySteps.findIndex((s) => s.kind === 'tab' && s.times >= 14);
  check(anchored(headings) && securitySteps[headings + 1]?.kind === 'tab'
    && securitySteps[headings + 1].expectHeard === 'security policies'
    && sweep > headings + 1 && anchored(sweep),
  'Security tab walks the headings and policy link, then starts the full Tab sequence inside the page');
  for (const [name, replies, expected] of [
    ['browse mode', [false], 'probe'],
    ['focus mode', [true, false], 'probe toggle probe'],
    ['persistent passthrough', [true, true], 'probe toggle probe refused'],
  ]) {
    const calls = [];
    try {
      await ensureBrowseMode(
        async () => { calls.push('probe'); return replies.shift(); },
        async () => { calls.push('toggle'); },
      );
    } catch (err) {
      if (!err.message.includes('still passed the heading shortcut')) throw err;
      calls.push('refused');
    }
    check(calls.join(' ') === expected && !replies.length, 'NVDA mode probe: ' + name);
  }
  const probed = SCENARIOS.filter((sc) => sc.steps.some((step) => needsBrowseProbe(sc.steps, step)));
  check(probed.map((sc) => sc.id).sort().join(' ') === 'alert device-list device-page security-tab'
    && spec.includes('needsBrowseProbe(sc.steps, s)'), 'NVDA: probe only anchored walks, never the sign-in form');
  check(spawnSync(process.execPath, ['--check', path.join(HERE, 'sr.spec.mjs')]).status === 0, 'sr.spec.mjs parses');
  check(!/\bfixtureValue\(s\.value[^)]*\)[^;]*appendFileSync|phrases:[^,]*password/i.test(spec) && /never recorded/.test(spec), 'the spec types through the page and never records what it typed');

  // The judge, against phrases each reader really speaks for these cases.
  const nv = (phrases, extra = {}) => judgeStep({ scenario: 's', step: '1', action: 'Tab', phrases, ...extra }, 'nvda').map((d) => d.kind);
  const vo = (phrases, extra = {}) => judgeStep({ scenario: 's', step: '1', action: 'Tab', phrases, ...extra }, 'voiceover').map((d) => d.kind);
  const search = { body: false, snapshot: '- searchbox "Find a page"' };
  const heading = { action: 'next heading 1', focus: search, mustSpeak: true };
  check(nv(['h. 32 pages found'], heading).includes('shortcut_typed')
    && nv(['h'], heading).includes('shortcut_typed')
    && nv(['d'], { ...heading, action: 'next landmark 1' }).includes('shortcut_typed'),
  'NVDA: typed heading and landmark keys in search are not navigation');
  check(nv(['Devices, heading, level 1'], heading).length === 0 && nv([''], heading).includes('silent'),
    'NVDA: real heading speech passes and silence still fails');
  for (const id of ['device-list', 'device-page', 'alert', 'security-tab']) {
    const walk = SCENARIOS.find((sc) => sc.id === id).steps;
    const before = walk[walk.findIndex((step) => step.kind === 'heading') - 1];
    check(before?.kind === 'focus' && before.expectFocus && before.selector === '[data-testid="skip-link"]',
      id + ': begin browse navigation outside search');
  }
  check(nv(['Email  edit  has auto complete  required  blank']).length === 0, 'NVDA: a named edit passes ("Email edit has auto complete required blank")');
  check(nv(['Sign in  button']).length === 0 && nv(['Devices  heading  level 1']).length === 0, 'NVDA: a named button and a heading pass');
  check(JSON.stringify(nv(['edit  blank'])) === '["unlabelled"]', 'NVDA: "edit blank" is an unlabelled control');
  check(JSON.stringify(nv(['button'])) === '["unlabelled"]' && JSON.stringify(nv(['combo box  collapsed'])) === '["unlabelled"]', 'NVDA: "button" and "combo box collapsed" are unlabelled controls');
  check(JSON.stringify(nv(['spin button  24'])) === '[]', 'NVDA: a spin button that reads its value is not judged unlabelled by the phrase alone');
  check(JSON.stringify(nv(['dialog'])) === '["unnamed_dialog"]' && JSON.stringify(nv(['Report false positive  dialog'])) === '[]', 'NVDA: "dialog" alone is an unnamed dialog, a named one passes');
  check(JSON.stringify(nv(['region'])) === '["unnamed_region"]', 'NVDA: "region" alone is an unnamed region');
  check(nv(['Password  edit  protected  blank']).length === 0 && nv(['Menu  button']).length === 0 && nv(['On  toggle button  not pressed']).length === 0,
    'NVDA: a control named like a state word ("Password", "Menu", "On") passes');
  check(vo(['You are currently on a button. To click this button, press Control-Option-Space.']).length === 0, 'VoiceOver: a usage hint is never judged');
  check(vo(['Email, edit text']).length === 0 && JSON.stringify(vo(['edit text'])) === '["unlabelled"]', 'VoiceOver: "Email, edit text" passes, "edit text" alone is unlabelled');
  check(JSON.stringify(vo(['button'])) === '["unlabelled"]' && vo(['New policy, button']).length === 0, 'VoiceOver: "button" alone is unlabelled, "New policy, button" passes');
  check(JSON.stringify(vo(['web dialog'])) === '["unnamed_dialog"]', 'VoiceOver: "web dialog" alone is an unnamed dialog');
  check(JSON.stringify(nv([], { expectFocus: true, focus: { body: true } })) === '["focus_lost"]', 'focus on the document after a keyboard step is focus lost');
  check(JSON.stringify(nv([], { focus: { body: false, snapshot: '- button' } })) === '["unlabelled"]' && nv([], { focus: { body: false, snapshot: '- button "Sign in"' } }).length === 0, 'a focused button with no accessible name is unlabelled; a named one passes');
  check(JSON.stringify(nv([], { dialogs: ['- dialog:'] })) === '["unnamed_dialog"]' && nv([], { dialogs: ['- dialog "Report false positive":'] }).length === 0, 'an open dialog with no name is found from the page');
  check(JSON.stringify(nv([], { regions: ['- region:'] })) === '["unnamed_region"]' && nv([], { regions: ['- region "Devices table":'] }).length === 0, 'a region with no name is found from the page');
  check(JSON.stringify(nv([], { mustSpeak: true })) === '["silent"]', 'a step that must speak and said nothing is silent');
  check(unlabelledPhrase('Ring for WS-01  combo box  collapsed', 'nvda') === false && unnamedContainerPhrase('New patch policy  grouping') === null, 'names beside roles always pass');
  check(parseSnapshotHead('- textbox "Email"')?.name === 'Email' && parseSnapshotHead('- region')?.name === '', 'accessibility snapshot heads parse');
  const run = judgeRun([
    { scenario: 'sign-in', step: '01', action: 'Tab', phrases: ['Password  edit  protected  blank'], expectHeard: 'password', expectFocus: true, focus: { body: false } },
    { scenario: 'sign-in', step: '02', action: 'Enter', phrases: ['Invalid credentials'], expectHeard: 'invalid', expectFocus: true, focus: { body: true } },
  ], 'nvda');
  check(run.defects.length === 1 && run.defects[0].kind === 'focus_lost' && run.observations.every((o) => o.heard), 'a walk is judged: the defect found, expected phrases observed');
  const md = summaryMarkdown(run, [{ scenario: 'sign-in', step: '01', action: 'Tab', phrases: ['a | b'] }], { readerName: 'NVDA' });
  check(/## Screen-reader lab: NVDA/.test(md) && /a \\\| b/.test(md) && /### Defects/.test(md), 'the summary renders, escaping table cells');
  const md2 = summaryMarkdown(run, [{ scenario: 'sign-in', step: '03 Tab 1', action: 'Tab 1', phrases: [], delivery: 'page' }, { scenario: 'sign-in', step: '04 Tab 2', action: 'Tab 2', phrases: [], delivery: 'reader' }], { readerName: 'VoiceOver' });
  check(/1 key did not reach the browser from the screen reader and was pressed in the page instead: sign-in 03 Tab 1\./.test(md2) && !/did not reach/.test(md), 'the summary names every key pressed in the page instead of through the reader (0.190)');
  const spec190 = readFileSync(path.join(HERE, 'sr.spec.mjs'), 'utf8');
  check(!/sr\.press\('Tab'\)/.test(spec190) && (spec190.match(/pressKey\(page, sr, /g) ?? []).length === 3 && /await sr\.press\(key\);[\s\S]*macOSActivateId[\s\S]*await sr\.press\(key\);[\s\S]*page\.keyboard\.press\(key\);\s*return 'page';/.test(spec190),
    'every Tab and key goes through the reader first, again after refocusing the browser, and only then the page, which the step records (0.190)');

  // The workflow.
  const wf = readFileSync(path.join(ROOT, '.github/workflows/lab-screen-reader.yml'), 'utf8');
  check(/pull_request:/.test(wf) && /runs-on: windows-latest/.test(wf) && /runs-on: macos-latest/.test(wf)
    && /sr-lab\.mjs --reader nvda/.test(wf) && /sr-lab\.mjs --reader voiceover/.test(wf) && /sr-lab\.mjs --merge/.test(wf)
    && /permissions:\s*\n\s*contents: read/.test(wf) && !/secrets\./.test(wf), 'lab-screen-reader.yml runs NVDA on Windows and VoiceOver on macOS on pull requests, read-only, with no secret');
  check(/DATABASE_URL: postgresql:\/\/[^\s]*_sr_scratch/.test(wf) && /SR_WEB_PORT: '3511'/.test(wf) && /SR_API_PORT: '3512'/.test(wf) && /INTERNAL_API_URL: http:\/\/127\.0\.0\.1:3512/.test(wf),
    'the workflow names a scratch database, the lab\'s own ports and bakes its own API into the build');
  const pkg = JSON.parse(readFileSync(path.join(WEB_DIR, 'package.json'), 'utf8'));
  check(pkg.devDependencies?.['@guidepup/guidepup'] && pkg.devDependencies?.['@guidepup/playwright'] && !pkg.dependencies?.['@guidepup/guidepup'] && !pkg.dependencies?.['@guidepup/playwright'],
    'Guidepup is a development dependency only');
  finish('dry run');
}

// ── Merge ──────────────────────────────────────────────────────────────────
if (flag('--merge')) {
  const i = argv.indexOf('--merge');
  const [partsDir, outDir] = [argv[i + 1], argv[i + 2]];
  if (!partsDir || !outDir) { console.error('usage: sr-lab.mjs --merge <parts dir> <out dir>'); process.exit(2); }
  mkdirSync(outDir, { recursive: true });
  const walk = (d) => (existsSync(d) ? readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)])) : []);
  const files = walk(partsDir);
  const parts = {};
  const problems = [];
  for (const r of Object.keys(READERS)) {
    const f = files.find((p) => p.endsWith(`${path.sep}result.json`) && JSON.parse(readFileSync(p, 'utf8')).reader === r);
    if (!f) { problems.push(`${READERS[r].name}: no result (the job did not finish)`); continue; }
    parts[r] = JSON.parse(readFileSync(f, 'utf8'));
    if (parts[r].broken) problems.push(`${READERS[r].name}: ${parts[r].broken}`);
    const s = path.join(path.dirname(f), 'summary.md');
    if (existsSync(s)) parts[r].summary = readFileSync(s, 'utf8');
  }
  const evidence = { lab: 'screen-reader', item: 'ux.screen-reader-run', readers: Object.fromEntries(Object.entries(parts).map(([k, v]) => [k, { ...v, summary: undefined }])), problems };
  writeFileSync(path.join(outDir, 'sr-evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  const L = ['# Screen-reader lab', '', '| Reader | Runner | Steps | Phrases | Defects | State |', '|---|---|---|---|---|---|'];
  for (const r of Object.keys(READERS)) {
    const p = parts[r];
    L.push(p ? `| ${READERS[r].name} ${p.version ?? ''} | ${p.os ?? ''} | ${p.steps} | ${p.spoken} | ${p.defects?.length ?? 0} | ${p.broken ? `broken: ${p.broken}` : 'ran'} |` : `| ${READERS[r].name} | — | — | — | — | missing |`);
  }
  L.push('');
  if (problems.length) L.push('**Problems:**', '', ...problems.map((x) => `- ${x}`), '');
  for (const r of Object.keys(READERS)) if (parts[r]?.summary) L.push(parts[r].summary, '');
  writeFileSync(path.join(outDir, 'summary.md'), L.join('\n'));
  console.log(L.slice(0, 8).join('\n'));
  process.exit(problems.length ? 1 : 0);
}

// ── The stack (the real run and --stack-check) ─────────────────────────────
const STACK_CHECK = flag('--stack-check');
const READER = opt('--reader');
if (!STACK_CHECK && !READERS[READER]) {
  console.error('usage: sr-lab.mjs --dry-run | --stack-check | --reader nvda|voiceover --part <dir> [--in-place] | --merge <parts> <out>');
  process.exit(2);
}
const WEB_PORT = Number(process.env.SR_WEB_PORT ?? DEFAULT_WEB_PORT);
const API_PORT = Number(process.env.SR_API_PORT ?? DEFAULT_API_PORT);
const DB = process.env.DATABASE_URL ?? '';
{
  const why = refusal({ webPort: WEB_PORT, apiPort: API_PORT, databaseUrl: DB }) ?? (STACK_CHECK ? null : realRunRefusal(process.env));
  if (why) { console.error(why); process.exit(2); }
  if (!STACK_CHECK && process.platform !== READERS[READER].platform) { console.error(`Refusing: ${READERS[READER].name} runs on ${READERS[READER].platform}, this is ${process.platform}`); process.exit(2); }
}
const { web: WEB, api: API_ORIGIN } = origins({ webPort: WEB_PORT, apiPort: API_PORT });
const PART = path.resolve(opt('--part') ?? mkdtempSync(path.join(tmpdir(), 'rem0te-sr-')));
mkdirSync(PART, { recursive: true });

const apiRequire = createRequire(path.join(API_DIR, 'package.json'));
const webRequire = createRequire(path.join(WEB_DIR, 'package.json'));
const { PrismaClient } = apiRequire('@prisma/client');
const argon2 = apiRequire('argon2');
const prisma = new PrismaClient({ datasources: { db: { url: DB } } });

const procs = [];
function start(name, args, opts) {
  const p = spawn(process.execPath, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; const keep = (d) => { p.log = (p.log + d).slice(-100_000); };
  p.stdout.on('data', keep); p.stderr.on('data', keep);
  p.label = name; procs.push(p);
  return p;
}
async function stopAll() {
  for (const p of procs) {
    if (p.exitCode !== null || p.signalCode) continue;
    await new Promise((r) => { const t = setTimeout(() => { p.kill('SIGKILL'); r(); }, 8000); p.once('exit', () => { clearTimeout(t); r(); }); p.kill('SIGTERM'); });
  }
}
async function waitHttp(url, p, tries = 300) {
  for (let i = 0; i < tries; i++) {
    if (p.exitCode !== null) throw new Error(`${p.label} exited (${p.exitCode}):\n${p.log.slice(-3000)}`);
    try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ }
    await sleep(500);
  }
  throw new Error(`${p.label} did not come up at ${url}:\n${p.log.slice(-3000)}`);
}

function prisma_(args, extraEnv = {}) {
  const cli = apiRequire.resolve('prisma/build/index.js');
  // `db seed` runs package.json's `ts-node prisma/seed.ts` through a shell, which
  // finds ts-node only on PATH: put the API's own .bin first (Windows has no
  // other copy).
  const bin = path.join(API_DIR, 'node_modules', '.bin');
  const pathKey = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
  const env = { ...process.env, DATABASE_URL: DB, ...extraEnv, [pathKey]: `${bin}${path.delimiter}${process.env[pathKey] ?? ''}` };
  const r = spawnSync(process.execPath, [cli, ...args], { cwd: API_DIR, encoding: 'utf8', env });
  if (r.status !== 0) throw new Error(`prisma ${args.join(' ')} failed:\n${r.stdout}\n${r.stderr}`);
}

/** Every background off switch the API reads (the §44 pattern), off. */
function offSwitches() {
  const names = new Set();
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (/\.ts$/.test(e.name)) for (const m of readFileSync(p, 'utf8').matchAll(/\b([A-Z][A-Z_]*(?:SWEEP|SEALER))\s*[!=]==\s*'off'/g)) names.add(m[1]); } };
  walk(path.join(API_DIR, 'src'));
  return Object.fromEntries([...names].sort().map((n) => [n, 'off']));
}

async function startApi() {
  const { writeCityMmdb } = await import(pathToFileURL(path.join(API_DIR, 'scripts/lib/mmdb-fixture.mjs')).href);
  const geo = mkdtempSync(path.join(tmpdir(), 'rem0te-sr-geo-'));
  TEMP_DIRS.push(geo);
  const GEOIP = writeCityMmdb(path.join(geo, 'fixture-city.mmdb'), [{ cidr: '192.0.2.0/24', ip: '192.0.2.10', city: 'Fixture Town', lat: 47.6, lon: -122.3, region: 'Fixture', regionCode: 'FX', country: 'US', countryName: 'United States' }]);
  const env = {
    ...process.env, NODE_ENV: 'test', PORT: String(API_PORT), DATABASE_URL: DB,
    JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
    ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
    HBBS_PRESENCE_HOST: '127.0.0.2', I_KNOW_THIS_IS_NOT_PRODUCTION: '1',
    ...offSwitches(), AGENT_AUTO_UPDATE: 'off', MSA_GRANTS: 'off',
    FRONTEND_URL: WEB, PUBLIC_API_URL: WEB, VERSION_FILE: path.join(ROOT, 'version.json'),
    GEOIP_DB_PATH: GEOIP, SECURITY_HOST_FIXTURE: path.join(API_DIR, 'scripts', 'fixtures', 'host-security.json'), UPDATE_REPO_DIR: '',
  };
  delete env.INTEGRATION_PEERS_FILE;
  const p = start('api', [path.join(API_DIR, 'dist', 'main.js')], { cwd: API_DIR, env });
  await waitHttp(`${API_ORIGIN}/api/v1/health`, p);
  return p;
}

/**
 * The web build, served on the lab's port. A standalone build bakes its API
 * destination in (CLAUDE.md). With --in-place (the runner, which built it with
 * INTERNAL_API_URL set to this lab's API) the build is used where it is; it is
 * refused unless its destination is this lab's API. Otherwise a temporary copy
 * is served, patched to this lab's API as e2e-ui.mjs patches its copy, and the
 * build itself is never written.
 */
function prepareWeb() {
  const next = path.join(WEB_DIR, '.next');
  const standalone = path.join(next, 'standalone');
  if (!existsSync(path.join(standalone, 'apps/web/server.js'))) throw new Error(`no standalone build at ${standalone}: build the web app first (INTERNAL_API_URL=${API_ORIGIN})`);
  const destOf = (dir) => {
    const m = JSON.parse(readFileSync(path.join(dir, 'apps/web/.next/routes-manifest.json'), 'utf8'));
    const r = [m.rewrites].flat().concat(Object.values(m.rewrites ?? {}).flat()).filter((x) => x && x.source === '/api/:path*');
    return r[0]?.destination?.replace(/\/api\/:path\*$/, '');
  };
  let dir;
  if (flag('--in-place')) {
    if (destOf(standalone) !== API_ORIGIN) throw new Error(`Refusing --in-place: the build's API destination is ${destOf(standalone)}, not ${API_ORIGIN}`);
    dir = standalone;
  } else {
    dir = mkdtempSync(path.join(tmpdir(), 'rem0te-sr-web-'));
    TEMP_DIRS.push(dir);
    cpSync(standalone, dir, { recursive: true, verbatimSymlinks: true });
    const origin = destOf(dir);
    if (!origin || !/^https?:\/\/[^/]+$/.test(origin)) throw new Error(`no /api rewrite in the build (${origin})`);
    if (origin !== API_ORIGIN) {
      // 0.168: Next 16.5 carries the destination only in routes-manifest.json
      // (e2e-ui.mjs's prepareWeb says why), so only the files carrying it are
      // patched and checked; routes-manifest.json always is.
      const files = ['apps/web/server.js', 'apps/web/.next/routes-manifest.json', 'apps/web/.next/required-server-files.json'].map((f) => path.join(dir, f))
        .filter((f) => f.endsWith('routes-manifest.json') || readFileSync(f, 'utf8').includes(`${origin}/api/`));
      for (const f of files) writeFileSync(f, readFileSync(f, 'utf8').split(`${origin}/api/`).join(`${API_ORIGIN}/api/`));
      for (const f of files) {
        const after = readFileSync(f, 'utf8');
        if (after.includes(`${origin}/api/`) || !after.includes(`${API_ORIGIN}/api/`)) throw new Error(`patching ${f} failed: the build's rewrite to ${origin} is still there`);
      }
    }
  }
  if (destOf(dir) !== API_ORIGIN) throw new Error(`Refusing to serve a build whose API destination is ${destOf(dir)}`);
  cpSync(path.join(next, 'static'), path.join(dir, 'apps/web/.next/static'), { recursive: true });
  if (existsSync(path.join(WEB_DIR, 'public'))) cpSync(path.join(WEB_DIR, 'public'), path.join(dir, 'apps/web/public'), { recursive: true });
  console.log(`  web build from ${new Date(statSync(path.join(standalone, 'apps/web/server.js')).mtimeMs).toISOString()}, served from ${dir} with /api → ${API_ORIGIN}`);
  return dir;
}

async function startWeb(dir) {
  const p = start('web', ['server.js'], { cwd: path.join(dir, 'apps/web'), env: { ...process.env, PORT: String(WEB_PORT), HOSTNAME: '127.0.0.1', NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' } });
  await waitHttp(`${WEB}/login`, p);
  return p;
}

// ── Fixtures ───────────────────────────────────────────────────────────────
const TAG = `SR${randomBytes(3).toString('hex')}`;
const PW = `sr-lab-${randomBytes(9).toString('hex')}`;
const WRONG = `wrong-${randomBytes(6).toString('hex')}`;
const created = { customers: [], users: [] };

async function seed() {
  prisma_(['migrate', 'deploy']);
  if (!(await prisma.tenant.count())) {
    prisma_(['db', 'seed'], { SEED_ADMIN_EMAIL: `sr-seed-${randomBytes(3).toString('hex')}@test.invalid`, SEED_ADMIN_PASSWORD: randomBytes(18).toString('base64') });
  }
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  created.customers.push(A.id);
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} HQ` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin = await prisma.user.create({ data: { email: `sr-admin-${TAG.toLowerCase()}@test.invalid`, passwordHash: hash, firstName: 'Screen', lastName: 'Reader', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  const now = Date.now();
  const ep = (name, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: A.id, siteId: site.id, name, hostname: `${name.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 60_000), deviceClass: 'WORKSTATION',
    agentVersion: '0.140.0', ipAddress: '10.20.0.5', ...extra,
  } });
  const main = await ep(`${TAG}-WS-01`, { description: 'Front desk workstation' });
  await ep(`${TAG}-WS-02`, { isOnline: false, lastSeenAt: new Date(now - 3 * 86_400_000) });
  await prisma.endpointInventory.create({ data: {
    endpointId: main.id, manufacturer: 'Contoso', model: 'Workstation 9000', serialNumber: `SN${TAG}`, osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100',
    osArch: '64-bit', cpuModel: 'Intel(R) Core(TM) i7-1365U', cpuCores: 10, cpuThreads: 12,
  } });
  // An event alert, as e2e-ui.mjs's DS-HOME1 (the classifier's own decision).
  const cl = apiRequire(path.join(API_DIR, 'dist/monitoring/classify.js'));
  const eng = apiRequire(path.join(API_DIR, 'dist/monitoring/engine.js'));
  const rule = await prisma.monitorRule.create({ data: { scopeKey: `e:${main.id}`, customerId: A.id, endpointId: main.id, key: 'disk-errors', kind: 'EVENT_MATCH', name: 'Disk errors in the System log', severity: 'CRITICAL', params: eng.DISK_ERRORS_PARAMS, createdById: admin.id } });
  const sample = { eventId: 11, level: 4, provider: 'Microsoft-Windows-Kernel-General', message: 'TxR init phase for hive \\??\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy59\\Windows\\System32\\config\\DRIVERS finished with result=0xC00000A2 (Internal code=7).' };
  const decision = cl.classifyEvents({ severity: 'CRITICAL', params: eng.DISK_ERRORS_PARAMS }, { count: 2, samples: [sample] });
  const alert = await prisma.monitorAlert.create({ data: {
    tenantId: tenant.id, customerId: A.id, endpointId: main.id, ruleId: rule.id, ruleKey: 'disk-errors', kind: 'EVENT_MATCH', dedupKey: `disk-errors:${main.id}`,
    severity: decision.severity, title: `${TAG}-WS-01: 2 matching events in System`, detail: { log: 'System', count: 2, sample, samples: [sample], newestAt: new Date().toISOString(), threshold: 1 },
    classification: decision, classifierVersion: decision.v, fingerprint: decision.fingerprint,
    events: { create: [{ type: 'raised', detail: { rule: 'disk-errors' } }] },
  } });
  // The Security tab: two findings and today's score row, as e2e-ui.mjs seeds them.
  const day = new Date(Math.floor(now / 86_400_000) * 86_400_000);
  await prisma.endpointScoreDaily.create({ data: { endpointId: main.id, day, tenantId: tenant.id, customerId: A.id, scoresVersion: 1,
    postureScore: 85, postureBand: 'good', postureCoverage: 0.9, postureConfidence: 'high', healthScore: null, healthBand: null, healthCoverage: 0.4, healthConfidence: 'low', computedAt: new Date() } });
  const finding = (controlId, category, severity, status, ageMs) => {
    const at = new Date(now - ageMs);
    return { endpointId: main.id, tenantId: tenant.id, customerId: A.id, controlId, category, severity, status, evidence: `Lab fixture: ${controlId}`, basis: { fixture: true }, fingerprint: 'f'.repeat(64), method: 'palette_v1', checkedAt: at, statusSince: at };
  };
  await prisma.endpointSecurityFinding.createMany({ data: [finding('win.bitlocker.os_volume', 'encryption', 'critical', 'fail', 3_600_000), finding('win.defender.tamper', 'endpoint_protection', 'medium', 'pass', 86_400_000)] });
  return { web: WEB, email: admin.email, password: PW, wrongPassword: WRONG, business: A.id, main: main.id, alert: alert.id, reader: READER ?? 'none', part: PART };
}

async function cleanup() {
  const ids = created.customers;
  const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } }).catch(() => [])).map((e) => e.id);
  const steps = [
    ['alerts', () => prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } })],
    ['monitors', () => prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } })],
    ['findings', () => prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: eps } } })],
    ['scores', () => prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: eps } } })],
    ['inventory', () => prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } })],
    ['endpoints', () => prisma.endpoint.deleteMany({ where: { id: { in: eps } } })],
    ['sites', () => prisma.site.deleteMany({ where: { customerId: { in: ids } } })],
    ['saved views', () => prisma.savedView.deleteMany({ where: { userId: { in: created.users } } })],
    ['memberships', () => prisma.membership.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { userId: { in: created.users } }] } })],
    ['customers', () => prisma.customer.deleteMany({ where: { id: { in: ids } } })],
    ['users', () => prisma.user.deleteMany({ where: { id: { in: created.users } } })],
  ];
  for (const [what, fn] of steps) {
    try { await fn(); } catch (e) { console.error(`  cleanup (${what}): ${String(e.message).split('\n').filter(Boolean).pop()}`); }
  }
}

// ── Without a screen reader: every page, selector and keyboard step ────────
async function stackCheck(fx) {
  const { chromium } = webRequire('playwright');
  const browser = await chromium.launch();
  const steps = [];
  const ip = () => `198.18.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
  try {
    for (const sc of SCENARIOS) {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
      const page = await ctx.newPage();
      const settled = async () => {
        await page.waitForLoadState('networkidle', { timeout: 20_000 }).catch(() => {});
        await page.waitForFunction(() => document.documentElement.dataset.hydrated === '1', null, { timeout: 30_000 }).catch(() => {});
        await page.waitForFunction(() => !/Loading…|Loading\.\.\./.test(document.querySelector('main')?.innerText ?? document.body.innerText), null, { timeout: 20_000 }).catch(() => {});
      };
      if (!sc.signedOut) {
        await page.goto(`${WEB}/login`, { waitUntil: 'domcontentloaded' });
        await page.locator('#username').fill(fx.email);
        await page.locator('#password').fill(fx.password);
        await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 60_000 }), page.locator('button[type="submit"]').click()]);
      }
      await page.goto(`${WEB}${fixturePath(sc.path, fx)}`, { waitUntil: 'domcontentloaded' });
      await settled();
      let n = 0;
      const state = async () => {
        const focus = await page.evaluate(() => { const a = document.activeElement; return { body: !a || a === document.body || a === document.documentElement }; });
        if (!focus.body) focus.snapshot = await page.locator(':focus').first().ariaSnapshot({ timeout: 3000 }).then(snapshotHead).catch(() => null);
        const heads = async (sel) => { const out = []; for (const l of (await page.locator(sel).all()).slice(0, 30)) { if (!(await l.isVisible().catch(() => false))) continue; const s = await l.ariaSnapshot({ timeout: 3000 }).catch(() => null); if (s) out.push(snapshotHead(s)); } return out; };
        return { focus, dialogs: await heads('[role="dialog"], [role="alertdialog"], dialog[open]'), regions: await heads('[role="region"]') };
      };
      const record = async (s, action, run) => {
        await run();
        await sleep(150);
        n += 1;
        steps.push({ scenario: sc.id, step: `${String(n).padStart(2, '0')} ${action}`, action, phrases: [], expectFocus: s.expectFocus === true || s.kind === 'tab', url: new URL(page.url()).pathname, ...(await state()) });
      };
      try {
        for (const s of sc.steps) {
          const times = s.times ?? 1;
          if (['heading', 'landmark', 'next'].includes(s.kind)) continue; // the reader's own commands: nothing to drive without one
          if (s.kind === 'tab') for (let i = 0; i < times; i++) await record(s, `Tab ${i + 1}`, () => page.keyboard.press('Tab'));
          else if (s.kind === 'key') await record(s, s.label ?? s.key, async () => {
            await page.keyboard.press(s.key);
            if (s.settle) await page.locator(s.settle).first().waitFor({ state: 'visible', timeout: 30_000 });
            if (s.settleUrlAway) await page.waitForURL((u) => !u.pathname.startsWith(s.settleUrlAway), { timeout: 60_000 });
            await settled();
          });
          else if (s.kind === 'focus') await record(s, `focus ${s.selector}`, () => page.locator(s.selector).first().focus());
          else if (s.kind === 'type') { if (s.replace) await page.locator(':focus').fill(''); await page.keyboard.type(fixtureValue(s.value, fx)); }
          else if (s.kind === 'select') { await page.locator(s.selector).first().selectOption(fixtureValue(s.value, fx)); await settled(); }
          else if (s.kind === 'wait') await page.locator(s.selector).first().waitFor({ state: 'visible', timeout: 30_000 });
        }
        check(true, `${sc.id}: every step ran (${n} recorded)`);
      } catch (e) {
        check(false, `${sc.id}: every step ran`, e.message);
      }
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
  const result = judgeRun(steps, 'nvda');
  writeFileSync(path.join(PART, 'stack-check-steps.jsonl'), steps.map((s) => JSON.stringify(s)).join('\n') + '\n');
  check(result.defects.length === 0, `the page half of the judge finds no defect over ${steps.length} keyboard steps`, result.defects.map((d) => `${d.scenario} ${d.step}: ${d.kind} — ${d.detail}`).join('\n       '));
  check(steps.some((s) => s.scenario === 'sign-in' && /wrong/.test(s.action) && !s.focus.body), 'a refused sign-in leaves focus on a control (the password field)');
  check(steps.some((s) => s.scenario === 'patch-policy-form' && /New policy/.test(s.action) && !s.focus.body), 'opening the patch policy form keeps focus (the form takes it)');
  check(steps.some((s) => s.scenario === 'alert' && /Escape/.test(s.action) && /false positive/i.test(s.focus.snapshot ?? '')), 'Escape out of the false-positive dialog gives focus back to its button', JSON.stringify(steps.filter((s) => /Escape/.test(s.action)).map((s) => s.focus)));
}

// ── With the screen reader ─────────────────────────────────────────────────
async function realRun(fx) {
  const fxFile = path.join(PART, 'fixture.json');
  writeFileSync(fxFile, JSON.stringify(fx));
  rmSync(path.join(PART, 'steps.jsonl'), { force: true });
  const cli = webRequire.resolve('@playwright/test/cli');
  const r = spawnSync(process.execPath, [cli, 'test', '-c', path.join(HERE, 'playwright.config.mjs')], {
    cwd: WEB_DIR, stdio: 'inherit', env: { ...process.env, SR_FIXTURE: fxFile },
  });
  rmSync(fxFile, { force: true }); // it names the lab's password
  const redact = (s) => String(s).split(PW).join('[password]').split(WRONG).join('[wrong password]');
  const lines = existsSync(path.join(PART, 'steps.jsonl')) ? readFileSync(path.join(PART, 'steps.jsonl'), 'utf8').split('\n').filter(Boolean) : [];
  const steps = lines.map((l) => JSON.parse(redact(l)));
  writeFileSync(path.join(PART, 'steps.jsonl'), steps.map((s) => JSON.stringify(s)).join('\n') + (steps.length ? '\n' : ''));
  writeFileSync(path.join(PART, 'phrases.txt'), steps.map((s) => `## ${s.scenario} ${s.step}\n${(s.phrases ?? []).join('\n')}`).join('\n\n') + '\n');
  const result = judgeRun(steps, READER);
  const ran = new Set(steps.map((s) => s.scenario));
  const missing = SCENARIOS.filter((s) => !ran.has(s.id)).map((s) => s.id);
  const broken = r.status !== 0 ? `Playwright exited ${r.status}${missing.length ? `; scenarios with no record: ${missing.join(', ')}` : ''}` : missing.length ? `scenarios with no record: ${missing.join(', ')}` : null;
  const os = `${process.platform} ${process.env.ImageOS ?? ''} ${process.env.ImageVersion ?? ''}`.trim();
  const out = { ...result, readerName: READERS[READER].name, version: guidepupVersion(), os, browser: process.env.SR_BROWSER ?? 'chromium', broken, at: new Date().toISOString() };
  writeFileSync(path.join(PART, 'result.json'), `${JSON.stringify(out, null, 2)}\n`);
  const md = (broken ? `> **Broken lab:** ${broken}\n\n` : '') + summaryMarkdown(result, steps, { readerName: READERS[READER].name, os, browser: out.browser });
  writeFileSync(path.join(PART, 'summary.md'), md);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${md}\n`);
  check(!broken, `${READERS[READER].name}: every scenario ran`, broken ?? '');
  check(steps.length > 0 && result.spoken > 0, `${READERS[READER].name} said something (${result.spoken} phrases over ${steps.length} steps)`);
  check(result.defects.length === 0, `${READERS[READER].name}: no defect`, result.defects.map((d) => `${d.scenario} ${d.step}: ${d.kind} — ${d.detail}`).join('\n       '));
}

function guidepupVersion() {
  try { return `Guidepup ${JSON.parse(readFileSync(webRequire.resolve('@guidepup/guidepup/package.json'), 'utf8')).version}`; } catch { return null; }
}

/** Temporary directories the lab made (the GeoIP fixture, a patched copy of the build); removed after the run. */
const TEMP_DIRS = [];
let api, web;
try {
  console.log(`Screen-reader lab: ${STACK_CHECK ? 'stack check (headless Chromium, no screen reader)' : READERS[READER].name} — web ${WEB}, API ${API_ORIGIN}, evidence ${PART}`);
  const fx = await seed();
  api = await startApi();
  web = await startWeb(prepareWeb());
  if (STACK_CHECK) await stackCheck(fx); else await realRun(fx);
} catch (e) {
  check(false, 'the lab ran', e.stack ?? e.message);
  if (!STACK_CHECK) writeFileSync(path.join(PART, 'result.json'), `${JSON.stringify({ reader: READER, broken: String(e.message).split('\n')[0], steps: 0, spoken: 0, defects: [] }, null, 2)}\n`);
} finally {
  await stopAll();
  await cleanup();
  await prisma.$disconnect();
  for (const d of TEMP_DIRS) rmSync(d, { recursive: true, force: true });
  void api; void web;
}
finish(STACK_CHECK ? 'stack check' : READERS[READER].name);

function finish(what) {
  console.log(`\n${what}: ${pass} passed, ${fail} failed`);
  if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
  process.exit(0);
}

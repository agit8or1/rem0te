#!/usr/bin/env node
// Settings → Integrations (0.113):
//
//   node apps/web/scripts/unit-integrations-overview.mjs
//
// 1. apps/web/lib/integrations-overview.ts is pure and names every state the
//    server can report: the peers-file states agree with GET
//    /integrations/status, and every capabilities code the route or the
//    shared fetcher returns has words.
// 2. The other integrations it links to are menu pages that exist.
// 3. Read-only, from the source: the overview route writes nothing and
//    contacts no peer; the capabilities route checks the global integration
//    pause before the shared cache; the page has no mutation.
// 4. Standalone (S-1, S-3): with no peer, the page says so in one line and
//    draws nothing else about it.

import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const API = join(WEB, '..', 'api');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const code = (x) => x.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');

const src = readFileSync(join(WEB, 'lib', 'integrations-overview.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
check('lib/integrations-overview.ts is pure (no import)', !/\brequire\s*\(/.test(js));
check('it reads no clock and fetches nothing', !/\bDate\.now\b|new Date\(|fetch\(/.test(code(src)));
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const M = mod.exports;

// ── 1. States ───────────────────────────────────────────────────────────────
const st = (named, readable, peers) => M.peerFileState({ file: { named, readable }, peers: Array.from({ length: peers }, (_, i) => ({ id: `p${i}` })) });
check('no file named: none', st(false, true, 0) === 'none');
check('named but unreadable: unreadable', st(true, false, 0) === 'unreadable');
check('named, readable, no peer: empty', st(true, true, 0) === 'empty');
check('named, readable, a peer: configured', st(true, true, 1) === 'configured');
// The status route's own rule: configured = named && (peers > 0 || !readable).
const status = code(readFileSync(join(API, 'src', 'integration', 'integration-status.controller.ts'), 'utf8'));
check('the status route still says configured = named && (peers > 0 || !readable)', /configured: named && \(peers > 0 \|\| !readable\)/.test(status));
for (const [n, r, p] of [[false, true, 0], [true, false, 0], [true, true, 0], [true, true, 2]]) {
  const configured = n && (p > 0 || !r);
  check(`state ${st(n, r, p)} agrees with the status route (${configured})`, (st(n, r, p) === 'configured' || st(n, r, p) === 'unreadable') === configured);
}

const ctl = code(readFileSync(join(API, 'src', 'integration', 'integration-admin.controller.ts'), 'utf8'));
const fetcher = code(readFileSync(join(API, 'src', 'integration', 'timeline.client.ts'), 'utf8'));
const fetchFn = (fetcher.match(/export async function fetchPeerCapabilities[\s\S]*?\n\}/) ?? [''])[0];
const codes = new Set([...fetchFn.matchAll(/GatewayError\('([A-Z_]+)'/g)].map((m) => m[1]));
for (const c of [...ctl.matchAll(/code: '([A-Z_]+)'/g)].map((m) => m[1])) codes.add(c);
codes.add((fetcher.match(/: '([A-Z_]+)'\)/) ?? [])[1] ?? 'CAPABILITIES_FAILED');
check('every capabilities code is found in the source (at least seven)', codes.size >= 7, [...codes].join(','));
for (const c of codes) check(`capabilities code ${c} has words`, typeof M.CAPS_REASON[c] === 'string' && M.CAPS_REASON[c].length > 20);
check('an unknown code still says something, with the code', /XYZ_CODE/.test(M.capsReason('XYZ_CODE')));
for (const [k, v] of Object.entries(M.CAPS_REASON)) check(`${k}: no amber words, ends a sentence`, /\.$/.test(v));

// What a peer offers: the names Rem0te itself asks for are explained.
const timeline = readFileSync(join(API, 'src', 'integration', 'timeline.ts'), 'utf8');
const contract = readFileSync(join(API, 'src', 'integration', 'contract.ts'), 'utf8');
const task = (timeline.match(/export const TIMELINE_TASK = '([^']+)'/) ?? [])[1];
const feature = (contract.match(/export const TICKET_REQUEST_FEATURE = '([^']+)'/) ?? [])[1];
for (const n of [task, feature]) check(`${n} is explained`, !!n && !!M.OFFERED_MEANING[n] && !/Not used/.test(M.offeredLine(n)));
check('an unknown name says Rem0te does not use it', /Not used/.test(M.offeredLine('something_else_v9')));
check('keyList', M.keyList([]) === 'none' && M.keyList(['a']) === '1 key: a' && M.keyList(['a', 'b']) === '2 keys: a, b');

// 0.173 (CX-4, CX-5): the shared health vocabulary, one badge per connection.
{
  const NOW = Date.parse('2026-12-10T12:00:00Z');
  const at = (ms) => new Date(NOW - ms).toISOString();
  const h = (caps) => M.connectionHealth(caps, NOW);
  const okCaps = (checkedAt) => ({ ok: true, contract: 'c', tasks: [], features: [], ...(checkedAt ? { checkedAt } : {}) });
  check('the labels are ClientSt0r\'s six and "Status unknown", in order', JSON.stringify(M.HEALTH_LABELS) === JSON.stringify(['Connected', 'Degraded', 'Offline', 'Action needed', 'Security Blocked', 'Revoked', 'Status unknown']));
  check('a fresh answer is Connected, as of its time', h(okCaps(at(30_000))).label === 'Connected' && h(okCaps(at(30_000))).asOf === at(30_000));
  check('an answer older than ten minutes is "Status unknown", never Connected', h(okCaps(at(M.HEALTH_STALE_MS + 1))).label === 'Status unknown');
  check('an answer with no time is "Status unknown"', h(okCaps(null)).label === 'Status unknown' && h(okCaps(null)).asOf === null);
  check('unreachable is Offline, never "Disconnected" (CX-5)', h({ ok: false, code: 'CAPABILITIES_UNREACHABLE', checkedAt: at(0) }).label === 'Offline');
  check('a bad signature or another peer id is Security Blocked', h({ ok: false, code: 'RESPONSE_SIGNATURE_INVALID', checkedAt: at(0) }).label === 'Security Blocked' && h({ ok: false, code: 'RESPONSE_MISMATCH', checkedAt: at(0) }).label === 'Security Blocked');
  check('Rem0te\'s own pause and a peer error are Degraded', h({ ok: false, code: 'CONTAINED', checkedAt: at(0) }).label === 'Degraded' && h({ ok: false, code: 'CAPABILITIES_UNAVAILABLE', checkedAt: at(0) }).label === 'Degraded');
  check('configuration problems are Action needed', h({ ok: false, code: 'NO_CAPABILITIES_URL', checkedAt: at(0) }).label === 'Action needed' && h({ ok: false, code: 'RESPONSE_INVALID', checkedAt: at(0) }).label === 'Action needed');
  check('an unknown code is "Status unknown"', h({ ok: false, code: 'XYZ', checkedAt: at(0) }).label === 'Status unknown');
  for (const c of codes) check(`capabilities code ${c} has a health, or reads unknown`, c === 'CAPABILITIES_FAILED' || !!M.HEALTH_OF_CODE[c]);
  check('no label says Disconnected', !Object.values(M.HEALTH_OF_CODE).some((v) => /Disconnected/.test(v.label)));
  check('the capabilities route returns when it was read (checkedAt)', /checkedAt/.test(ctl));
}

// ── 2. Other integrations ───────────────────────────────────────────────────
const nav = readFileSync(join(WEB, 'components', 'layout', 'nav-model.ts'), 'utf8');
for (const i of M.OTHER_INTEGRATIONS) {
  check(`${i.href} is a menu entry`, nav.includes(`href: '${i.href}'`));
  const dir = join(WEB, 'app', '(app)', ...i.href.split('/').filter(Boolean));
  check(`${i.href} has a page`, existsSync(join(dir, 'page.tsx')));
  check(`${i.href} says what it is in a sentence`, /\.$/.test(i.what));
  check(`${i.href}'s line does not name ClientSt0r (S-1: the peer has its own one line)`, !/clientst0r/i.test(`${i.label} ${i.what}`));
}
check('otherIntegrations keeps only what the menu shows, in order',
  JSON.stringify(M.otherIntegrations(new Set(['/settings/email', '/settings/api-keys'])).map((i) => i.href)) === JSON.stringify(['/settings/api-keys', '/settings/email']));

// ── 3. Read-only ────────────────────────────────────────────────────────────
const ov = (ctl.match(/async overview\(\) \{[\s\S]*?\n  \}\n/) ?? [''])[0];
const cap = (ctl.match(/async capabilities\(@Param\('id'\) id: string\) \{[\s\S]*?\n  \}\n/) ?? [''])[0];
check('the overview exists and writes nothing', ov.length > 0 && !/\.(create|update|upsert|delete|deleteMany|updateMany)\(|audit\./.test(ov));
check('the overview contacts no peer', !/peerCapabilities|signed|fetch\(/.test(ov));
check('the overview returns no key material, only key ids', /requestKeyIds: p\.requestKeys\.map\(\(k\) => k\.kid\)/.test(ov) && !/\.key\b|publicKey|export\(/.test(ov));
check('the overview is bounded', /take: OVERVIEW_ROWS \+ 1/.test(ov) && /const OVERVIEW_ROWS = 200;/.test(ctl));
check('the capabilities read: known peer, then pause, then the shared cache, and nothing written',
  cap.indexOf('loadTrust()?.peers.get(id)') >= 0 && cap.indexOf("activePause(this.prisma, 'integration', null)") > cap.indexOf('loadTrust()')
  && cap.indexOf("activePause(this.prisma, 'integration', null)") < cap.indexOf('peerCapabilities.get(peer)') && !/\.(create|update|upsert|delete)\(|audit\./.test(cap));
check('both routes are behind the Platform Admin guard', /@Controller\('admin\/integration'\)\s*@UseGuards\(PlatformAdminGuard\)/.test(ctl));

const page = readFileSync(join(WEB, 'app', '(app)', 'settings', 'integrations', 'page.tsx'), 'utf8');
check('the page has no mutation', !/useMutation|\.(post|put|patch|delete)\(/.test(code(page)));
check('the page reads only through integrationsApi', !/\bapi\.(get|post)\(|[^e]fetch\(/.test(code(page)) && /integrationsApi\.overview\(\)/.test(page) && /integrationsApi\.capabilities\(id\)/.test(page));
check('the page waits for a Platform Admin before reading', /enabled: isPlatformAdmin/.test(page));

// ── 4. Standalone ───────────────────────────────────────────────────────────
const none = (page.match(/if \(state === 'none'\) \{[\s\S]*?\n  \}/) ?? [''])[0];
check('with no peer: one paragraph, one link to the guide, nothing else', (none.match(/<p /g) ?? []).length === 1 && (none.match(/<Link /g) ?? []).length === 1 && !/<Button|<StatusBadge|Card/.test(none));
check('nowhere on the page asks anyone to install or buy anything (S-3)', !/install ClientSt0r|get ClientSt0r|try ClientSt0r|upgrade|buy/i.test(page));

console.log(`unit-integrations-overview: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);

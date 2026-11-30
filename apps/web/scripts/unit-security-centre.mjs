#!/usr/bin/env node
/**
 * Unit tests for the security centre (0.105, UX P1-13; §104):
 * lib/security-centre.ts and the page around it. No database, no network.
 *
 * The module is pure, so it is transpiled with the workspace's TypeScript and
 * run here; a `require` in its output means it imported something.
 *
 *   node apps/web/scripts/unit-security-centre.mjs
 */
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'security-centre.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('lib/security-centre.ts imports a module: it must stay pure');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const C = mod.exports;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── Fixtures ────────────────────────────────────────────────────────────────
const f = (id, status, severity = 'high', extra = {}) => ({ id, title: id, status, severity, evidence: `${id} evidence.`, ...extra });
const goodPosture = { findings: [
  f('portal.mfa.admins', 'pass', 'critical'), f('portal.mfa.users', 'pass', 'medium'), f('portal.admins', 'pass', 'medium'), f('portal.lockout', 'pass', 'medium'),
  f('portal.approval_signer', 'pass', 'high'), f('portal.signed_releases', 'pass', 'high'),
  f('web.tls.portal.example.com', 'pass', 'high'), f('web.public_https', 'pass', 'high'), f('web.http_redirect', 'pass', 'medium'),
  f('host.firewall', 'fail', 'high'),
] };
const goodIntegrity = { verify: { at: '2026-11-30T00:00:00Z', ok: true, checked: 42, problems: [] }, export: { configured: ['https sink'], error: null }, checkpoints: { signed: true } };
const goodContainment = { active: [], signer: { configured: true, reachable: true, pauses: [] } };
const goodAgents = { steps: { computers: { counts: { standard: 0, migrating: 0, signed: 3, held: 0, not_eligible: 1 }, signedOnBuild: 3 } } };
const msaOff = { counts: { not_reporting: 2, compatible: 1 }, states: [{ state: 'not_reporting', label: 'Not reporting' }, { state: 'compatible', label: 'Compatible' }], total: 3, truncated: false, managedControls: false };
const all = (over = {}) => ({ posture: { data: goodPosture }, integrity: { data: goodIntegrity }, containment: { data: goodContainment }, agents: { data: goodAgents }, msa: { data: msaOff }, ...over });
const by = (sections) => Object.fromEntries(sections.map((s) => [s.id, s]));
const st = (over) => Object.fromEntries(C.securityCentre(all(over)).map((s) => [s.id, s.state]));

// ── The catalog and the two sides ───────────────────────────────────────────
const good = C.securityCentre(all());
check('nine sections, in catalog order', same(good.map((s) => s.id), [...C.SECTION_IDS]));
check('the portal side is the server\'s protections', same(good.filter((s) => s.enforcedBy === 'portal').map((s) => s.id), ['mfa', 'audit_chain', 'portal_pauses', 'approval_signer', 'certificates']));
check('the device side is what a device enforces itself', same(good.filter((s) => s.enforcedBy === 'endpoint').map((s) => s.id), ['signed_agents', 'signed_releases', 'signed_pauses', 'msa_readiness']));
check('a healthy server: every section OK, except readiness, which is information', good.every((s) => (s.id === 'msa_readiness' ? s.state === 'info' : s.state === 'ok')), JSON.stringify(st({})));
check('a posture finding outside the sections (host firewall) never colours one', !good.some((s) => s.lines.some((l) => /host\.firewall/.test(l))));
for (const s of good) check(`${s.id}: a title, a summary and a console link`, s.title.length > 3 && s.summary.length > 3 && /^\/[a-z]/.test(s.link) && !!s.linkLabel);

// ── Unknown is never OK ─────────────────────────────────────────────────────
const loading = C.securityCentre({ posture: { loading: true }, integrity: { loading: true }, containment: { loading: true }, agents: { loading: true }, msa: { loading: true } });
check('while loading, every section is Checking', loading.every((s) => s.state === 'checking'));
const failed = C.securityCentre({ posture: { error: true }, integrity: { error: true }, containment: { error: true }, agents: { error: true }, msa: { error: true } });
check('a failed read: every section Unknown, and says it is not a pass', failed.every((s) => s.state === 'unknown' && /not a pass/.test(s.summary)));
const postureDown = st({ posture: { error: true } });
check('one read failing leaves only its own sections Unknown', postureDown.mfa === 'unknown' && postureDown.certificates === 'unknown' && postureDown.signed_releases === 'unknown' && postureDown.audit_chain === 'ok' && postureDown.signed_agents === 'ok');
check('an undecided posture check is Unknown, never OK', st({ posture: { data: { findings: [f('portal.mfa.admins', 'unknown', 'critical'), f('portal.mfa.users', 'pass')] } } }).mfa === 'unknown');
check('no matching posture check at all is Unknown', st({ posture: { data: { findings: [] } } }).certificates === 'unknown');
check('a never-verified audit chain is Unknown', st({ integrity: { data: { ...goodIntegrity, verify: { at: null, ok: null, checked: 0, problems: [] } } } }).audit_chain === 'unknown');
check('an unreachable signer: signed pauses Unknown', st({ containment: { data: { active: [], signer: { configured: true, reachable: false, pauses: [] } } } }).signed_pauses === 'unknown');
check('Unknown counts against the headline', C.centreSummary(failed).unknown === 9 && C.centreSummary(failed).ok === 0);

// ── Failures and accepted risks ─────────────────────────────────────────────
check('a critical failure is Failing', st({ posture: { data: { findings: [f('portal.mfa.admins', 'fail', 'critical')] } } }).mfa === 'critical');
check('a medium failure needs attention', st({ posture: { data: { findings: [f('portal.mfa.users', 'fail', 'medium'), f('portal.mfa.admins', 'pass', 'critical')] } } }).mfa === 'attention');
const accepted = by(C.securityCentre(all({ posture: { data: { findings: [f('web.tls.a.example.com', 'fail', 'high', { acceptance: { reason: 'lab host' } })] } } })));
check('an accepted failure stays Failing and says it was accepted', accepted.certificates.state === 'critical' && /1 accepted as a risk/.test(accepted.certificates.summary) && accepted.certificates.lines.some((l) => /Accepted risk: lab host/.test(l)));
check('a tampered audit chain is Failing', st({ integrity: { data: { ...goodIntegrity, verify: { at: 'x', ok: false, checked: 9, problems: [{}, {}] } } } }).audit_chain === 'critical');
check('no off-host export needs attention', st({ integrity: { data: { ...goodIntegrity, export: { configured: [], error: null } } } }).audit_chain === 'attention');
check('a failing export needs attention', st({ integrity: { data: { ...goodIntegrity, export: { configured: ['x'], error: 'HTTP 500' } } } }).audit_chain === 'attention');
check('a pause in force needs attention, and the portal one names its scope', (() => {
  const s = by(C.securityCentre(all({ containment: { data: { active: [{ scope: 'global', businessName: null, kinds: ['remote'] }], signer: { configured: true, reachable: true, pauses: [{}] } } } })));
  return s.portal_pauses.state === 'attention' && /Every customer: remote/.test(s.portal_pauses.lines[0]) && s.signed_pauses.state === 'attention' && /signed agents refuse/.test(s.signed_pauses.summary);
})());
check('an info-only signer check (none configured) is information, not OK', st({ posture: { data: { findings: [f('portal.approval_signer', 'info', 'info')] } } }).approval_signer === 'info');
check('no signer configured: signed pauses are information', st({ containment: { data: { active: [], signer: { configured: false, reachable: null, pauses: [] } } } }).signed_pauses === 'info');

// ── Device coverage and readiness ───────────────────────────────────────────
const agents = (counts, onBuild = 0) => ({ agents: { data: { steps: { computers: { counts: { standard: 0, migrating: 0, signed: 0, held: 0, not_eligible: 0, ...counts }, signedOnBuild: onBuild } } } } });
check('every Windows device signed: OK', st(agents({ signed: 4 }, 4)).signed_agents === 'ok');
check('some not signed: needs attention, counted', (() => { const s = by(C.securityCentre(all(agents({ signed: 2, standard: 1, held: 1 }, 2)))).signed_agents; return s.state === 'attention' && /2 of 4 Windows devices do not run/.test(s.summary); })());
check('only Linux/macOS devices: information, never OK', st(agents({ not_eligible: 5 })).signed_agents === 'info');
check('the device side says only the signed agent enforces', by(good).signed_agents.lines.some((l) => /Only a signed agent checks/.test(l)));
const ms = by(good).msa_readiness;
check('readiness with grants off says nothing is enforced', ms.state === 'info' && ms.lines.some((l) => /nothing is enforced on any device yet/.test(l)) && ms.lines.includes('Not reporting: 2'));
check('readiness is never OK, even with grants on', st({ msa: { data: { ...msaOff, managedControls: true } } }).msa_readiness === 'info');

// ── The posture ids it reads are ones the server writes ─────────────────────
const svc = readFileSync(join(ROOT, 'apps', 'api', 'src', 'admin', 'security.service.ts'), 'utf8');
const ids = [...src.matchAll(/id === '([a-z_.]+)'/g)].map((m) => m[1]);
check('it matches eight posture checks by id (certificates by prefix)', ids.length === 8, String(ids.length));
for (const id of ids) check(`posture check ${id} exists in security.service.ts`, svc.includes(`'${id}'`));
check('certificate checks are the server\'s web.tls.<domain>', /id: `web\.tls\.\$\{/.test(svc) && /startsWith\('web\.tls\.'\)/.test(src));

// ── Links are pages ─────────────────────────────────────────────────────────
for (const s of good) {
  const dir = join(WEB, 'app', '(app)', ...s.link.split('/').filter(Boolean));
  check(`${s.id} links to a page that exists (${s.link})`, existsSync(join(dir, 'page.tsx')));
}

// ── Source rules ────────────────────────────────────────────────────────────
check('security-centre.ts is pure: no import, no clock, no fetch', !/^import /m.test(src) && !/Date\.now|new Date|fetch\(/.test(src));
const page = readFileSync(join(WEB, 'app', '(app)', 'security', 'page.tsx'), 'utf8');
check('the page reads the five existing routes and nothing else', (page.match(/useQuery\(/g) ?? []).length === 5
  && ['securityApi.getPosture()', 'auditIntegrityApi.get()', 'containmentApi.state()', 'agentSigningApi.overview()', 'msaApi.fleet()'].every((c) => page.includes(c)));
check('the page writes nothing', !/useMutation|\.post\(|\.put\(|\.patch\(|\.delete\(|verify\(\)|getPosture\(true\)/.test(page));
check('the page asks only as a Platform Admin (the server still decides)', /const on = !!isPlatformAdmin;/.test(page) && (page.match(/\.\.\.opts \}\)/g) ?? []).length === 5 && /enabled: on/.test(page));
check('each read is its own query, so one failing leaves the rest', (page.match(/asRead\(/g) ?? []).length >= 5);
check('it shares the other pages\' cache keys', ["['security-posture']", "['audit-integrity']", "['containment']", "['agent-signing-overview']", "['msa-readiness-fleet']"].every((k) => page.includes(`queryKey: ${k}`)));
check('every state is drawn with a word', /<StatusBadge tone=\{st\.tone\} label=\{st\.label\}/.test(page) && /unknown: \{ tone: 'unknown', label: 'Unknown' \}/.test(page) && /info: \{ tone: 'info', label: 'For information' \}/.test(page));
check('the two sides are drawn apart', /\(\['portal', 'endpoint'\] as const\)\.map/.test(page) && /data-enforced-by=\{s\.enforcedBy\}/.test(page));
for (const [n, t] of [['lib', src], ['page', page]]) {
  check(`${n}: no hex colour, no amber/yellow/orange/emerald, no text under 12 px, no window.confirm`,
    !/#[0-9a-fA-F]{3,8}\b/.test(t) && !/\b(?:amber|yellow|orange|emerald)-\d/.test(t) && !/text-\[(?:[0-9]|1[01])px\]/.test(t) && !/window\.confirm/.test(t));
}
const nav = readFileSync(join(WEB, 'components', 'layout', 'nav-model.ts'), 'utf8');
check('the menu shows it to Platform Admins, in Security', /href: '\/security', label: 'Security centre', icon: ShieldCheck, show: \(c\) => c\.isPlatformAdmin, tier: S, hub: 'security'/.test(nav));

console.log(`unit-security-centre: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const x of failures) console.log(`  ✗ ${x}`); process.exit(1); }

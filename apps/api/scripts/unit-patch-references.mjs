#!/usr/bin/env node
/**
 * KB and CVE references (0.118, pm.lifecycle, §112): the pure module
 * (patching/references.ts) against the compiled code, its web copy, and the
 * agent's copy of the same rules.
 *
 *   node apps/api/scripts/unit-patch-references.mjs   (after `npx nest build`)
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { URL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const read = (f) => readFileSync(join(root, f), 'utf8');
const R = require(join(here, '..', 'dist', 'patching', 'references.js'));
const { Posture } = require(join(here, '..', 'dist', 'patching', 'posture.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── the two copies ──────────────────────────────────────────────────────────
const api = read('apps/api/src/patching/references.ts');
check('the web copy is byte-identical', api === read('apps/web/lib/patch-references.ts'));
check('the module imports nothing and reads no clock', !/^\s*import\s/m.test(api) && !/\brequire\(|Date\.now|new Date/.test(api));

// ── the agent agrees ────────────────────────────────────────────────────────
const go = read('tools/windows-installer/internal/patch/patch.go');
check('the agent\'s cveRE is CVE_RE, the same source', go.includes(`regexp.MustCompile(\`${R.CVE_RE.source}\`)`));
check('the agent\'s kbRE is KB_RE, the same source', go.includes(`regexp.MustCompile(\`${R.KB_RE.source}\`)`));
check('the agent keeps at most MAX_CVES', new RegExp(`MaxCVEs = ${R.MAX_CVES}\\b`).test(go));
const ps = read('tools/windows-installer/internal/patch/wua.ps1');
check('wua.ps1 checks each CVE with the same pattern and caps it', ps.includes(`'${R.CVE_RE.source}'`) && /\$cves\.Count -ge 20/.test(ps));
check('Eligible does not read the CVE list', !/CVEs/.test(go.slice(go.indexOf('func Eligible'), go.indexOf('}', go.indexOf('return true, ""', go.indexOf('func Eligible'))))));
const hb = read('apps/api/src/public/windows-script.ts');
check('the heartbeat script checks CVEs with the same pattern and caps them', hb.includes(`'^CVE-[0-9]{4}-[0-9]{4,7}\\$'`) && /\\\$cves\.Count -ge 20/.test(hb));

check('posture.ts writes out the same CVE pattern and cap (the signer build loads it, not references.ts)', read('apps/api/src/patching/posture.ts').includes(`cves: z.array(z.string().regex(/${R.CVE_RE.source}/)).max(${R.MAX_CVES}).optional()`));

// ── links ───────────────────────────────────────────────────────────────────
const kl = R.kbLinks('KB5034441');
check('a KB gets the support article and the Update Catalog',
  kl.length === 2 && kl[0].href === 'https://support.microsoft.com/help/5034441' && kl[1].href === 'https://www.catalog.update.microsoft.com/Search.aspx?q=KB5034441');
const cl = R.cveLinks('CVE-2024-21351');
check('a CVE gets MSRC and NVD',
  cl.length === 2 && cl[0].href === 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21351' && cl[1].href === 'https://nvd.nist.gov/vuln/detail/CVE-2024-21351');
for (const bad of ['KB12', 'KB5034441/../x', 'kb5034441', '5034441', ' KB5034441', 'KB5034441?a=b', null, 42, {}])
  check(`no KB link for ${JSON.stringify(bad)}`, R.kbLinks(bad).length === 0);
for (const bad of ['CVE-24-1234', 'cve-2024-21351', 'CVE-2024-21351/../../x', 'CVE-2024-123', 'CVE-2024-12345678', 'CVE-2024-21351\n', null])
  check(`no CVE link for ${JSON.stringify(bad)}`, R.cveLinks(bad).length === 0);
const hosts = new Set(R.REFERENCE_HOSTS);
for (const l of [...kl, ...cl]) {
  const u = new URL(l.href);
  check(`${l.href} is https to a listed host`, u.protocol === 'https:' && hosts.has(u.host));
}
check('every listed host is linked to', [...hosts].every((h) => [...kl, ...cl].some((l) => new URL(l.href).host === h)));

// ── cleaning what a computer reports ────────────────────────────────────────
check('not an array is none', R.cleanCves('CVE-2024-21351').length === 0 && R.cleanCves(null).length === 0);
const many = ['CVE-2024-21351', 'CVE-2024-21351', 'bad', 'CVE-2024-1', 7, 'CVE-2023-123456', ...Array.from({ length: 30 }, (_, i) => `CVE-2025-${String(i).padStart(5, '0')}`)];
const kept = R.cleanCves(many);
check('malformed dropped, duplicates gone, order kept, capped', kept.length === R.MAX_CVES && kept[0] === 'CVE-2024-21351' && kept[1] === 'CVE-2023-123456' && kept[2] === 'CVE-2025-00000', JSON.stringify(kept.slice(0, 3)));
check('a lowercase CVE is dropped, never repaired', R.cleanCves(['cve-2024-21351']).length === 0);

// ── the search query ────────────────────────────────────────────────────────
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
check('KB5034441', eq(R.parseReference('KB5034441'), { kind: 'kb', value: 'KB5034441' }));
check('kb5034441 and a bare number are a KB', eq(R.parseReference(' kb5034441 '), { kind: 'kb', value: 'KB5034441' }) && eq(R.parseReference('5034441'), { kind: 'kb', value: 'KB5034441' }));
check('a CVE in any case', eq(R.parseReference('cve-2024-21351'), { kind: 'cve', value: 'CVE-2024-21351' }));
for (const bad of ['', 'KB', 'KB12', '123', 'CVE-2024', "KB5034441' OR 1=1", 'KB5034441 KB5034442', '%', 'x'.repeat(41), null, ['KB5034441'], { q: 'KB5034441' }])
  check(`search refuses ${JSON.stringify(bad).slice(0, 30)}`, R.parseReference(bad) === null);

// ── the posture schema ──────────────────────────────────────────────────────
const update = { updateId: '11111111-2222-3333-4444-555555555555', revision: 1, kb: 'KB5034441', title: 'x', classification: '', downloaded: false, rebootBehavior: 0, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1 };
const posture = (u) => ({ schema: 'rem0te-patch-posture/1', scannedAt: '2026-12-01T00:00:00.000Z', updates: [u], history: [], reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled' });
check('a posture without cves still parses (an agent before 0.118)', Posture.safeParse(posture(update)).success);
check('a posture with cves parses', Posture.safeParse(posture({ ...update, cves: ['CVE-2024-21351'] })).success);
check('a malformed cve refuses the posture (the agent cleans first)', !Posture.safeParse(posture({ ...update, cves: ['CVE-2024-21351; x'] })).success);
check('more than MAX_CVES refuses it', !Posture.safeParse(posture({ ...update, cves: Array.from({ length: 21 }, (_, i) => `CVE-2025-${String(i).padStart(5, '0')}`) })).success);

// ── the route and the console ───────────────────────────────────────────────
const svc = read('apps/api/src/patching/patching.service.ts');
const m = svc.slice(svc.indexOf('async references('), svc.indexOf('async candidates('));
check('the search asserts computers:view first', /^\s*async references[^\n]*\n\s*this\.acl\.assertCapability\(actor, CAP\.COMPUTERS_VIEW\);/.test(m));
check('the search parses the query before any read', m.indexOf('parseReference') < m.indexOf('this.prisma'));
check('every read is under the visibility where', (m.match(/this\.prisma\.endpoint\.(findMany|count)\(\{\s*where: \{ AND: \[visible/g) ?? []).length === 3 && /endpointVisibilityWhere\(actor/.test(m));
check('the search writes nothing', !/\.(create|update|upsert|delete)(Many)?\(/.test(m) && !/audit\./.test(m));
const web = read('apps/web/components/patching/patch-references.tsx');
check('every console link opens in a new tab without the opener', (web.match(/<a /g) ?? []).length === 1 && /target="_blank" rel="noopener noreferrer"/.test(web));
check('the console builds links only from the shared module', !/https?:\/\//.test(web.replace(/^\s*\*.*$/gm, '')));

console.log(`unit-patch-references: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);

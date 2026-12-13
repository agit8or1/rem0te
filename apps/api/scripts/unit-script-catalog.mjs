#!/usr/bin/env node
// The master catalog (0.111 Catalog), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-script-catalog.mjs
//
// 1. Every starter script passes the library's own rules: its definition
//    (VersionFields), its content, a unique global name the database accepts,
//    and no "danger" static-check finding. With pwsh (on PATH, or PWSH=…) each
//    one is also parsed. pwsh is PowerShell 7, not Windows PowerShell 5.1: a
//    parse here is not a run on Windows.
// 2. Who may enable a script: only L3 and above. The library's access.ts and
//    the script-run module's own copy give the same answer for every actor.
// No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const cat = dist('script-library', 'starter-catalog.js');
const def = dist('script-library', 'definition.js');
const sc = dist('script-library', 'static-checks.js');
const acc = dist('script-library', 'access.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── 1. The starter set ───────────────────────────────────────────────────────
const S = cat.STARTER_SCRIPTS;
check('the starter set is not empty, and at most twenty-six', Array.isArray(S) && S.length >= 1 && S.length <= 26, String(S?.length));
check('names are unique, case-insensitively', new Set(S.map((s) => s.name.toLowerCase())).size === S.length);
check('the starter author is not shaped like a user id (cuid)', !/^c[a-z0-9]{24}$/.test(cat.STARTER_AUTHOR_ID) && cat.STARTER_AUTHOR_ID === 'rem0te-starter-catalog');
for (const s of S) {
  const v = def.VersionFields.safeParse({ description: s.description, risk: s.risk, parameters: s.parameters, content: s.content });
  check(`${s.name}: a valid version definition`, v.success, v.success ? '' : JSON.stringify(v.error.issues.slice(0, 2)));
  check(`${s.name}: name 3–120 characters (0035's CHECK)`, s.name.length >= 3 && s.name.length <= 120);
  check(`${s.name}: content passes the library's content rule`, def.contentProblem(s.content) === null, def.contentProblem(s.content) ?? '');
  check(`${s.name}: LF line endings and a final newline`, !s.content.includes('\r') && s.content.endsWith('\n'));
  const f = sc.staticCheck(s.content, s.risk).findings;
  check(`${s.name}: no "danger" static-check finding`, !f.some((x) => x.severity === 'danger'), f.map((x) => x.rule).join(', '));
  // Nothing in the starter set downloads, restarts, or touches security software or credentials.
  check(`${s.name}: no download, restart, Defender, execution policy or credential`,
    !/Invoke-WebRequest|Invoke-RestMethod|DownloadString|Net\.WebClient|Restart-Computer|Stop-Computer|shutdown|MpPreference|WinDefend|Set-ExecutionPolicy|Get-Credential|Invoke-Expression|\biex\b/i.test(s.content));
  // A declared parameter is the script's own param() block, and nothing else is taken.
  const declared = s.parameters.map((p) => p.name);
  const block = /^param\(([^\n]*)\)$/m.exec(s.content)?.[1] ?? '';
  const inBlock = [...block.matchAll(/\$([A-Za-z][A-Za-z0-9_]*)/g)].map((m) => m[1]).filter((n) => !/^(true|false|null)$/i.test(n));
  check(`${s.name}: param() names exactly the declared parameters`, JSON.stringify(inBlock) === JSON.stringify(declared), `${inBlock} vs ${declared}`);
}

const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh) console.log('  (pwsh not found: the parse of each starter script is skipped)');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-catalog-'));
  try {
    for (const [i, s] of S.entries()) {
      const f = join(dir, `s${i}.ps1`);
      writeFileSync(f, s.content);
      const r = spawnSync(pwsh, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
        `$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile('${f}', [ref]$null, [ref]$e); if ($e.Count) { $e | ForEach-Object { $_.Message }; exit 1 }`], { encoding: 'utf8' });
      check(`${s.name}: parses (pwsh)`, r.status === 0, (r.stdout + r.stderr).trim().slice(0, 300));
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ── 2. Who may enable: L3 and above only ─────────────────────────────────────
const biz = 'cbusinessaaaaaaaaaaaaaaaaa';
const other = 'cbusinessbbbbbbbbbbbbbbbbb';
const G = { scope: 'GLOBAL', customerId: null };
const B = { scope: 'BUSINESS', customerId: biz };
const member = (caps, extra = {}) => ({ isPlatformAdmin: false, businessId: biz, capabilities: caps, platformPermissions: [], ...extra });
const tech = (caps, endpointIds = null) => ({ isPlatformAdmin: false, businessId: biz, capabilities: [], platformPermissions: [], technician: { businessId: biz, sources: [{ endpointIds, capabilities: caps }] } });
const cases = [
  ['Platform Admin: catalog and customer', { isPlatformAdmin: true, platformPermissions: [], capabilities: [] }, true, true],
  ['platform scripts:enable (MSP L3+): catalog only', { isPlatformAdmin: false, businessId: null, capabilities: [], platformPermissions: ['scripts:enable'] }, true, false],
  ['independent reviewer alone: neither (0.111 — reviewing is not enabling)', { isPlatformAdmin: false, businessId: null, capabilities: [], platformPermissions: ['approvals:review'] }, false, false],
  ['member with scripts:enable: customer only', member(['scripts:enable']), false, true],
  ['member with scripts:review only: neither', member(['scripts:review', 'scripts:author']), false, false],
  ['member with scripts:enable in another customer: neither', member(['scripts:enable'], { businessId: other }), false, false],
  ['L3 technician on the whole customer: customer only', tech(['computers:view', 'scripts:enable']), false, true],
  ['technician whose grant names devices: neither', tech(['scripts:enable'], ['cendpointaaaaaaaaaaaaaaaaa']), false, false],
  ['L2 technician: neither', tech(['computers:view', 'computers:event_logs']), false, false],
];
for (const [name, actor, g, b] of cases) {
  check(`mayEnable — ${name}`, acc.mayEnable(actor, G) === g && acc.mayEnable(actor, B) === b, `global ${acc.mayEnable(actor, G)}, customer ${acc.mayEnable(actor, B)}`);
}
check('an enabler sees the master catalog in full (to read what they enable)', acc.viewOf({ isPlatformAdmin: false, capabilities: [], platformPermissions: ['scripts:enable'] }, G) === 'full');
check('a customer enabler sees approved catalog versions only, and their customer in full',
  acc.viewOf(member(['scripts:enable']), G) === 'approved_only' && acc.viewOf(member(['scripts:enable']), B) === 'full');
check('scripts:enable alone opens the library list', acc.anyRight(member(['scripts:enable'])) === true && acc.anyRight(member(['computers:view'])) === false);

if (failures.length) {
  console.error(`\n✗ ${failures.length} failed:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log(`✓ ${passed} master catalog unit checks passed`);

#!/usr/bin/env node
/**
 * 0.237 (§233, pm.os-servicing-visible): a patch policy that finds nothing to
 * install says which computers run Windows that no longer receives security
 * updates, from Diagnostics' end-of-servicing table, so "nothing to install"
 * on an out-of-servicing build no longer reads as healthy.
 *
 * Pure: no database, no API. Needs a built dist (`npx nest build`).
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const dist = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const { servicingEnded, servicingSentence } = require(path.join(dist, 'patching/os-servicing.js'));
const { OS_SUPPORT } = require(path.join(dist, 'diagnostics-catalog/interpret.js'));

let pass = 0, fail = 0; const failures = [];
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; failures.push(m); console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);

const NOW = new Date('2026-12-20T12:00:00Z').getTime();
const at = new Date('2026-12-20T07:00:00Z');
const pc = (hostname, osCaption, osBuild, inventoryAt = at) => ({ endpointId: `id-${hostname}`, hostname, osCaption, osBuild, inventoryAt });
// Synthetic computers shaped like the two that prompted this (2026-12-20).
const W11_21H2 = pc('PC-W11-21H2', 'Microsoft Windows 11 Pro', '22000');
const W10_22H2 = pc('PC-W10-22H2', 'Microsoft Windows 10 Pro', '19045');
const W11_25H2 = pc('PC-W11-25H2', 'Microsoft Windows 11 Pro', '26200');
const W11_21H2_ENT = pc('PC-W11-21H2-ENT', 'Microsoft Windows 11 Enterprise', '22000');
const SERVER_2022 = pc('PC-SRV-2022', 'Microsoft Windows Server 2022 Standard', '20348');

section('Which computers are out of servicing');
{
  const e = servicingEnded([W11_25H2, W11_21H2, W10_22H2, SERVER_2022], NOW);
  check(e.length === 2, 'Windows 11 21H2 Pro and Windows 10 22H2 Pro are out of servicing; 25H2 and Server 2022 are not', JSON.stringify(e.map((x) => x.hostname)));
  check(e[0].hostname === 'PC-W10-22H2' && e[1].hostname === 'PC-W11-21H2', 'sorted by hostname');
  check(e.find((x) => x.hostname === 'PC-W11-21H2')?.endsOn === OS_SUPPORT['22000'].consumer, "21H2 Pro's date is the table's Home and Pro date", JSON.stringify(e));
  check(e.find((x) => x.hostname === 'PC-W10-22H2')?.endsOn === '2025-10-14', 'Windows 10 22H2 ended 2025-10-14');
  check(e.every((x) => /Extended Security Updates/.test(x.detail)), "each detail says Extended Security Updates cannot be seen from here (Diagnostics' own wording)");
  check(servicingEnded([W11_21H2_ENT], NOW).length === 1 && servicingEnded([W11_21H2_ENT], NOW)[0].endsOn === OS_SUPPORT['22000'].enterprise,
    "an Enterprise edition is judged on the Enterprise date, not Home and Pro's");
}

section('Unknown is never reported as ended');
{
  check(servicingEnded([pc('PC-NOINV', null, null, null)], NOW).length === 0, 'no inventory yet: not reported');
  check(servicingEnded([pc('PC-ODD', 'Microsoft Windows 11 Pro', '99999')], NOW).length === 0, 'a build the table does not know: not reported');
  check(servicingEnded([pc('PC-LINUX', 'Ubuntu 24.04 LTS', '6.8.0')], NOW).length === 0, 'not Windows: not reported');
  const later = new Date('2028-01-01T00:00:00Z').getTime();
  check(servicingEnded([W11_21H2], later).length === 0, 'a table older than a year is not trusted to say anything (Unknown), so nothing is claimed');
  const before = new Date('2023-10-01T00:00:00Z').getTime();
  check(servicingEnded([W11_21H2], before).length === 0, 'before its end date a build is not out of servicing');
}

section('The sentence added to "nothing to install"');
{
  check(servicingSentence([], 2) === '', 'nobody out of servicing: nothing is added');
  const one = servicingEnded([W11_21H2, W11_25H2], NOW);
  const s1 = servicingSentence(one, 2);
  check(/^ 1 of them run Windows that no longer receives security updates, so Windows Update offers it none: PC-W11-21H2 \(Windows 11 21H2 \(Home and Pro\) stopped receiving security updates on 2023-10-10/.test(s1), 'one of two: named, with its date', s1);
  check(/Upgrade to a supported Windows release, or enrol in Extended Security Updates where Microsoft offers them\.$/.test(s1), 'and what fixes it', s1);
  check(!s1.includes('PC-W11-25H2'), 'a supported computer is not named');
  const both = servicingEnded([W11_21H2, W10_22H2], NOW);
  check(/^ All 2 run Windows that no longer receives security updates, so Windows Update offers them none: PC-W10-22H2 /.test(servicingSentence(both, 2)), 'all of them: "All 2 run … them"', servicingSentence(both, 2));
  check(/^ It runs Windows that no longer receives security updates, so Windows Update offers it none: /.test(servicingSentence(servicingEnded([W11_21H2], NOW), 1)), 'the canary alone: "It runs … it"');
  check(!/\.\)/.test(s1), "the detail's own full stop is dropped inside the brackets", s1);
}

console.log(`\nunit-os-servicing: ${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  FAIL ${f}`); process.exit(1); }

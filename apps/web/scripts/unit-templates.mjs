#!/usr/bin/env node
// Templates and presets (0.109, UX P1-14): apps/web/lib/templates-catalog.ts,
// the Templates page and the Monitoring profiles card.
//
//   node apps/web/scripts/unit-templates.mjs
//
// The catalog is the directive's seventeen areas in its order and its five
// kinds of organisation; every link is a console page that exists; a step
// that points at an area with no template says so; the module is pure and
// names no capability, role or approval mode; the page makes no request;
// and the profiles card writes only after a confirmation, adds only what
// the preview listed, and undoes only what it added.

import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'templates-catalog.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('lib/templates-catalog.ts imports a module: it must stay pure');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const { CATEGORIES, STARTING_PRESETS, STATUS_LABEL, categoryById } = mod.exports;

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { if (ok) pass++; else { fail++; console.log(`✗ ${name}${detail ? `: ${detail}` : ''}`); } };

// §20's lists, in its order.
const AREAS = ['technician-roles', 'device-groups', 'workstation-monitoring', 'server-monitoring', 'critical-monitoring', 'patch-policies', 'restart-windows', 'maintenance-windows', 'notifications', 'alert-escalation', 'customer-onboarding', 'customer-offboarding', 'software-deployment', 'approved-scripts', 'reports', 'noc-wallboards', 'security-reporting'];
const ORGS = ['solo', 'small-msp', 'medium-msp', 'internal-it', 'large-msp'];
check('the seventeen areas of directive §20, in its order', JSON.stringify(CATEGORIES.map((c) => c.id)) === JSON.stringify(AREAS));
check('the five kinds of organisation, in its order', JSON.stringify(STARTING_PRESETS.map((p) => p.id)) === JSON.stringify(ORGS));
check('three statuses, each with words', JSON.stringify(Object.keys(STATUS_LABEL)) === JSON.stringify(['available', 'not_yet', 'no_feature']) && Object.values(STATUS_LABEL).every((v) => v.length > 5));

// A console page exists for an href: app/(app)/<path>/page.tsx, or a [param] segment, or a docs slug.
const page = (href) => {
  const path = href.split('?')[0].replace(/^\//, '');
  if (path.startsWith('docs/')) return existsSync(join(WEB, '..', '..', 'docs', `${path.slice(5)}.md`));
  return existsSync(join(WEB, 'app', '(app)', path, 'page.tsx'));
};
for (const c of CATEGORIES) {
  check(`${c.id}: a label and an explanation`, c.label.length > 3 && c.text.length > 30);
  check(`${c.id}: a known status`, c.status in STATUS_LABEL);
  if (c.status === 'available') check(`${c.id}: available means it names its page`, !!c.href && !!c.where);
  if (c.href) check(`${c.id}: ${c.href} is a console page`, page(c.href));
}
const monitoring = CATEGORIES.filter((c) => /-monitoring$/.test(c.id));
check('the three monitoring areas are the profiles on Monitoring policies', monitoring.length === 3 && monitoring.every((c) => c.status === 'available' && c.href === '/settings/monitoring'));
for (const p of STARTING_PRESETS) {
  check(`${p.id}: a label, who it is for, at least three steps`, p.label.length > 3 && p.who.length > 20 && p.steps.length >= 3);
  for (const s of p.steps) {
    if (s.href) check(`${p.id}: ${s.href} is a console page`, page(s.href));
    if (s.category) check(`${p.id}: step names a real area (${s.category})`, !!categoryById(s.category));
  }
}

// Pure, and names nothing that grants or skips anything.
check('the catalog is pure: no clock, no request, no storage', !/Date\.now|new Date|fetch\(|localStorage|axios/.test(src));
check('the catalog names no capability, role or approval mode', !/CAP\.|capabilit(y|ies)\s*:|role\s*:|['"]direct['"]|approval\s*:|isPlatformAdmin/.test(src));

const read = (p) => readFileSync(join(WEB, p), 'utf8');
const pg = read('app/(app)/settings/templates/page.tsx');
check('the Templates page makes no request and changes nothing', !/useQuery|useMutation|api-client|fetch\(|\.post\(|\.put\(|\.delete\(/.test(pg));
check('the Templates page draws every status as a StatusBadge with words', /StatusBadge tone=\{TONE\[c\.status\]\} label=\{STATUS_LABEL\[c\.status\]\}/.test(pg));

const card = read('components/monitoring/profiles-card.tsx');
const fn = (name) => (card.match(new RegExp(`const ${name} = async \\(\\) => \\{[\\s\\S]*?\\n  \\};`)) ?? [''])[0];
const ca = fn('confirmAdd'), cu = fn('confirmUndo');
check('adding asks first, then sends exactly the preview\'s keys', /await confirmAsk\(/.test(ca) && ca.indexOf('confirmAsk(') < ca.indexOf('add.mutate(') && /add\.mutate\(\{ t, keys: preview\.keys \}\)/.test(ca));
check('undo asks first (destructive), then removes only what this card added', /await confirmAsk\(/.test(cu) && /destructive: true/.test(cu) && cu.indexOf('confirmAsk(') < cu.indexOf('undo.mutate(') && /undo\.mutate\(applied\.ids\)/.test(cu));
check('add.mutate and undo.mutate are called nowhere else', (card.match(/add\.mutate\(/g) ?? []).length === 1 && (card.match(/undo\.mutate\(/g) ?? []).length === 1);
check('the card writes only through addProfile and deleteRule', [...card.matchAll(/monitoringApi\.(\w+)/g)].every((m) => ['previewProfile', 'addProfile', 'deleteRule'].includes(m[1])));
check('the card never updates a monitor', !/updateRule|createRule/.test(card));
check('no window.confirm', !/window\.confirm/.test(card + pg));

const mon = read('app/(app)/settings/monitoring/page.tsx');
check('Monitoring policies shows the card only to someone who may change the scope', /\{mayHere && \(data\.profiles\?\.length \?\? 0\) > 0 && \(\s*<ProfilesCard/.test(mon));

console.log(`unit-templates: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Form templates (0.114, UX P1-14):
//
//   node apps/web/scripts/unit-form-templates.mjs
//
// 1. apps/web/lib/form-templates.ts is pure, and every template fills only
//    what its kind's *_FIELDS allow and nothing its *_NEVER list names.
// 2. Every value is one the server accepts: a group rule uses the API's rule
//    keys and the device list's own values; a restart window is "if
//    required" only and at least 30 minutes; a maintenance window names real
//    monitor keys within 336 hours; notification levels carry no destination.
// 3. The forms: the picker makes no request, and each form's onApply only
//    sets form state — no mutate, save or create. The notification picker is
//    drawn only for someone who may change the policy.
// 4. Software bundles (0.115): every id is one the API and the index search
//    accept, never RustDesk or Rem0te, within the bulk cap; applying one
//    only reads the index and ticks rows, and "Add N selected" stays the one
//    write.
// 5. The Templates page lists the five areas as available.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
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
const read = (...p) => readFileSync(join(...p), 'utf8');
const load = (file) => {
  const js = ts.transpileModule(read(file), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return { js, M: mod.exports };
};

const src = read(WEB, 'lib', 'form-templates.ts');
const { js, M } = load(join(WEB, 'lib', 'form-templates.ts'));
check('lib/form-templates.ts is pure (no import)', !/\brequire\s*\(/.test(js));
check('it reads no clock and fetches nothing', !/\bDate\.now\b|new Date\(|[^e]fetch\(|axios|localStorage/.test(code(src)));

const META = ['id', 'label', 'why'];
const onlyFields = (kind, t, fields, never) => {
  const keys = Object.keys(t).filter((k) => !META.includes(k));
  check(`${kind} ${t.id}: fills only ${fields.join(', ')}`, keys.every((k) => fields.includes(k)), keys.join(','));
  check(`${kind} ${t.id}: names nothing it must never fill`, keys.every((k) => !never.includes(k)));
  check(`${kind} ${t.id}: a label and a sentence saying why`, t.label.length > 3 && t.why.length > 30 && /\.$/.test(t.why));
};
const unique = (kind, list) => check(`${kind}: ids are unique`, new Set(list.map((t) => t.id)).size === list.length);
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
const mins = (s) => Number(s.slice(0, 2)) * 60 + Number(s.slice(3));

// ── Device groups ───────────────────────────────────────────────────────────
const groupRule = code(read(API, 'src', 'device-views', 'group-rule.ts'));
const apiRuleKeys = JSON.parse(`[${(groupRule.match(/export const RULE_KEYS = \[([\s\S]*?)\]/) ?? ['', ''])[1].replace(/'/g, '"').replace(/,\s*$/, '')}]`);
check('the API rule keys were read', apiRuleKeys.length >= 10, apiRuleKeys.join(','));
check('every group template field is an API rule key', M.GROUP_FIELDS.every((k) => apiRuleKeys.includes(k)));
check('the customer, site, search and "mine" are never template fields', ['businessId', 'siteId', 'search', 'mine', 'groupId', 'status'].every((k) => M.GROUP_NEVER.includes(k) && !M.GROUP_FIELDS.includes(k)));
// The device list's own allowed values, from its URL parser.
const list = read(WEB, 'components', 'endpoints', 'list', 'device-list.tsx');
const allowed = (k) => { const m = list.match(new RegExp(`${k}: pick\\('${k}', \\[([^\\]]*)\\]`)); return m ? [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]) : null; };
unique('group', M.GROUP_TEMPLATES);
check('at least five group templates', M.GROUP_TEMPLATES.length >= 5);
for (const t of M.GROUP_TEMPLATES) {
  onlyFields('group', t, ['name', 'rule'], []);
  const keys = Object.keys(t.rule);
  check(`group ${t.id}: a rule of at least one filter`, keys.length >= 1);
  check(`group ${t.id}: rule keys are template fields`, keys.every((k) => M.GROUP_FIELDS.includes(k)), keys.join(','));
  check(`group ${t.id}: a name of 1–60 characters`, t.name.length > 0 && t.name.length <= 60);
  for (const [k, v] of Object.entries(t.rule)) {
    if (k === 'restartPending') check(`group ${t.id}: restartPending is true`, v === true);
    else if (k === 'notSeenDays') check(`group ${t.id}: notSeenDays is a whole number of days 1–3650`, /^\d+$/.test(v) && +v >= 1 && +v <= 3650);
    else { const ok = allowed(k); check(`group ${t.id}: ${k}=${v} is a value the device list accepts`, !!ok && v !== '' && ok.includes(v), ok?.join(',')); }
  }
  const pv = M.groupPreview(t);
  check(`group ${t.id}: the preview says it never picks the customer`, pv.some((l) => /never picks/.test(l)));
}

// ── Restart windows ─────────────────────────────────────────────────────────
unique('restart', M.RESTART_TEMPLATES);
check('the RustDesk exception and "no automatic restarts" are never template fields', ['ignoreRemoteSession', 'mode', 'priority'].every((k) => M.RESTART_NEVER.includes(k) && !M.RESTART_FIELDS.includes(k)));
const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
for (const t of M.RESTART_TEMPLATES) {
  onlyFields('restart', t, M.RESTART_FIELDS, M.RESTART_NEVER);
  check(`restart ${t.id}: only "if required", never "always"`, t.rule === 'if_required');
  const w = t.window;
  check(`restart ${t.id}: times are HH:MM`, HHMM.test(w.start) && HHMM.test(w.end));
  check(`restart ${t.id}: at least 30 minutes, inside one day`, mins(w.end) - mins(w.start) >= 30);
  if (w.kind === 'weekly') check(`restart ${t.id}: known days, at least one`, w.days.length > 0 && w.days.every((d) => DAYS.includes(d)));
  else check(`restart ${t.id}: a monthly occurrence the editor knows`, ['first', 'second', 'third', 'fourth', 'last'].includes(w.week) && DAYS.includes(w.weekday) && w.offsetDays >= 0 && w.offsetDays <= 7);
  const pv = M.restartPreview(t).join('\n');
  check(`restart ${t.id}: the preview says "only if needed" and that RustDesk sessions are waited for`, /only if Windows says/.test(pv) && /not set \(it waits\)/.test(pv) && !/always/i.test(pv));
}

// ── Maintenance windows ─────────────────────────────────────────────────────
const engine = code(read(API, 'src', 'monitoring', 'engine.ts'));
const monitorKeys = new Set([...engine.matchAll(/\{ key: '([a-z0-9-]+)', kind:/g)].map((m) => m[1]));
check('the monitor keys were read', monitorKeys.size >= 8, [...monitorKeys].join(','));
unique('maintenance', M.MAINTENANCE_TEMPLATES);
check('the start and scope are never template fields', ['startsAt', 'scope', 'businessId'].every((k) => M.MAINTENANCE_NEVER.includes(k) && !M.MAINTENANCE_FIELDS.includes(k)));
for (const t of M.MAINTENANCE_TEMPLATES) {
  onlyFields('maintenance', t, M.MAINTENANCE_FIELDS, M.MAINTENANCE_NEVER);
  check(`maintenance ${t.id}: a reason of 3–300 characters`, t.reason.length >= 3 && t.reason.length <= 300);
  check(`maintenance ${t.id}: 1–336 hours`, Number.isInteger(t.hours) && t.hours >= 1 && t.hours <= 336);
  check(`maintenance ${t.id}: every monitor key is a real one`, t.ruleKeys.every((k) => monitorKeys.has(k)), t.ruleKeys.join(','));
}

// ── Notifications ───────────────────────────────────────────────────────────
unique('notify', M.NOTIFY_TEMPLATES);
check('destinations and tickets are never template fields', M.NOTIFY_NEVER.includes('destinations') && M.NOTIFY_NEVER.includes('ticketing'));
for (const t of M.NOTIFY_TEMPLATES) {
  onlyFields('notify', t, ['levels'], M.NOTIFY_NEVER);
  check(`notify ${t.id}: one to four levels`, t.levels.length >= 1 && t.levels.length <= 4);
  check(`notify ${t.id}: each level is minutes and a severity, nothing else`, t.levels.every((l) => JSON.stringify(Object.keys(l).sort()) === '["afterMinutes","minSeverity"]'));
  check(`notify ${t.id}: severities are the API's`, t.levels.every((l) => ['INFO', 'WARNING', 'CRITICAL'].includes(l.minSeverity)));
  check(`notify ${t.id}: minutes never go backwards`, t.levels.every((l, i) => l.afterMinutes >= 0 && (i === 0 || l.afterMinutes >= t.levels[i - 1].afterMinutes)));
  check(`notify ${t.id}: the preview says destinations are not set`, M.notifyPreview(t).some((l) => /Destinations: not set/.test(l)));
}

// ── Software bundles (0.115) ────────────────────────────────────────────────
const actCatalog = code(read(API, 'src', 'actions', 'catalog.ts'));
const reOf = (s, name) => { const m = s.match(new RegExp(`export const ${name} = (/.*/[a-z]*);`)); return m ? eval(m[1]) : null; };
const PACKAGE_ID_RE = reOf(actCatalog, 'PACKAGE_ID_RE');
const PROTECTED = reOf(actCatalog, 'PROTECTED_PROGRAM_RE');
const SEARCH_RE = reOf(code(read(API, 'src', 'software', 'winget-index.ts')), 'SEARCH_RE');
const apiBulkMax = Number((code(read(API, 'src', 'software', 'definition.ts')).match(/export const BULK_MAX_PACKAGES = (\d+);/) ?? [])[1]);
check('the API\'s package id, protected-program and search rules were read', !!PACKAGE_ID_RE && !!PROTECTED && !!SEARCH_RE);
check('the bundle cap is the API\'s bulk cap', M.SOFTWARE_BUNDLE_MAX === apiBulkMax, String(apiBulkMax));
check('version, hash, installer and catalog are never bundle fields', ['version', 'sha256', 'installerUrl', 'scope', 'businessId'].every((k) => M.SOFTWARE_NEVER.includes(k) && !M.SOFTWARE_FIELDS.includes(k)));
unique('software', M.SOFTWARE_BUNDLES);
check('at least three software bundles', M.SOFTWARE_BUNDLES.length >= 3);
for (const t of M.SOFTWARE_BUNDLES) {
  onlyFields('software', t, M.SOFTWARE_FIELDS, M.SOFTWARE_NEVER);
  check(`software ${t.id}: one to ${apiBulkMax} packages`, t.packageIds.length >= 1 && t.packageIds.length <= apiBulkMax);
  check(`software ${t.id}: no package twice`, new Set(t.packageIds.map((x) => x.toLowerCase())).size === t.packageIds.length);
  for (const id of t.packageIds) {
    check(`software ${t.id}: ${id} is a package id the API accepts`, PACKAGE_ID_RE.test(id) && id.length <= 128);
    check(`software ${t.id}: ${id} can be searched for`, SEARCH_RE.test(id));
    check(`software ${t.id}: ${id} is not RustDesk or Rem0te`, !id.split('.').some((seg) => PROTECTED.test(seg)) && !/rustdesk|rem0te/i.test(id));
  }
  const pv = M.softwarePreview(t).join('\n');
  check(`software ${t.id}: the preview names every package, says hashes come from winget-pkgs and that it never picks the catalog`,
    t.packageIds.every((id) => pv.includes(id)) && /winget-pkgs/.test(pv) && /never picks/.test(pv));
}
{
  const t = { id: 'x', label: 'x', why: '', packageIds: ['A.One', 'B.Two', 'C.Three', 'D.Four'] };
  const o = M.bundleOutcome(t, [
    { packageId: 'a.one', installable: true, there: false },
    { packageId: 'B.Two', installable: true, there: true },
    { packageId: 'C.Three', installable: false, there: false },
  ]);
  check('bundleOutcome: ticks only an installable package not already in the catalog, matched without case',
    JSON.stringify(o) === JSON.stringify({ tick: ['a.one'], there: ['B.Two'], notInstallable: ['C.Three'], missing: ['D.Four'] }), JSON.stringify(o));
  const sum = M.bundleSummary(o);
  check('bundleSummary says what was not ticked and why', /1 ticked/.test(sum) && /Already in the catalog: B\.Two/.test(sum) && /No installable version.*C\.Three/.test(sum) && /Not in this server's copy.*D\.Four/.test(sum));
}
const browser = read(WEB, 'components', 'software', 'winget-browser.tsx');
check('the browser\'s bulk cap is the bundle cap', new RegExp(`const BULK_MAX = ${M.SOFTWARE_BUNDLE_MAX};`).test(browser));
const lookUp = (code(browser).match(/const lookUpBundle = async[\s\S]*?\n  \};\n/) ?? [''])[0];
check('applying a bundle only reads the index', lookUp.length > 0 && /softwareApi\.wingetBrowse\(/.test(lookUp)
  && !/wingetAddMany|mutate|\.post\(|\.put\(|\.delete\(|setRemoving|setTarget/.test(lookUp), lookUp.slice(0, 200));
check('applying a bundle ticks only what bundleOutcome ticks', /bundleOutcome\(/.test(lookUp) && /setSelected\(new Map\(exact\.filter\(\(r\) => tick\.has/.test(lookUp));
check('the bundle picker is drawn only for someone who may add to the target catalog', /\{canWrite && \(\s*<FormTemplatePicker id="software-bundle"/.test(browser));
check('"Add N selected" is still the one bulk write', (code(browser).match(/softwareApi\.wingetAddMany\(/g) ?? []).length === 1);

// ── The forms ───────────────────────────────────────────────────────────────
const picker = read(WEB, 'components', 'common', 'form-template-picker.tsx');
check('the picker makes no request', !/useQuery|useMutation|api-client|[^e]fetch\(|\.post\(|\.put\(|\.delete\(/.test(code(picker)));
check('the picker changes the form only through onApply', (code(picker).match(/onApply\(/g) ?? []).length === 1);

const forms = {
  'restart windows': read(WEB, 'components', 'restart-windows', 'restart-window-card.tsx'),
  monitoring: read(WEB, 'app', '(app)', 'settings', 'monitoring', 'page.tsx'),
  'device groups': read(WEB, 'components', 'endpoints', 'list', 'device-list.tsx'),
  'software bundles': browser,
};
const applies = [];
for (const [name, s] of Object.entries(forms)) {
  for (const m of code(s).matchAll(/<FormTemplatePicker id=\{?"?([^"\s{}]+)"?\}?[\s\S]*?onApply=\{([\s\S]*?)\}\s*after=/g)) applies.push([name, m[1], m[2]]);
}
check('five forms use the picker', applies.length === 5, applies.map((a) => a[1]).join(','));
for (const [name, id, body] of applies) {
  check(`${name} (${id}): applying only sets form state`, !/mutate|mutation|Api\.|save\(|create|onSave|\.post|\.put/.test(body), body.trim());
  check(`${name} (${id}): applying sets something`, /\bset[A-Z]\w*\(/.test(body));
}
const rest = applies.find((a) => a[0] === 'restart windows')?.[2] ?? '';
check('restart: applying never touches the RustDesk exception, priority or mode', !/setIgnore|setPrio|setMode/.test(rest));
const notify = applies.find((a) => a[1] === 'mon-policy')?.[2] ?? '';
check('notifications: every level gets an empty destination, never one from the template', /destinations: \[\{ label: '', url: '' \}\]/.test(notify) && !/t\.destinations|recipientId/.test(notify));
check('notifications: the picker is drawn only for someone who may change the policy', /\{may && \(\s*<FormTemplatePicker id="mon-policy"/.test(forms.monitoring));
const grp = applies.find((a) => a[0] === 'device groups')?.[2] ?? '';
check('device groups: applying keeps the customer and site', !/businessId/.test(grp) && /filter\(\(k\) => k !== 'siteId'\)/.test(grp));

// ── The Templates page ──────────────────────────────────────────────────────
const { M: C } = load(join(WEB, 'lib', 'templates-catalog.ts'));
for (const id of ['device-groups', 'restart-windows', 'maintenance-windows', 'notifications', 'software-deployment']) {
  const c = C.CATEGORIES.find((x) => x.id === id);
  check(`Templates page: ${id} is available`, c?.status === 'available' && !/no template yet|no ready-made/i.test(c.text));
}

console.log(`unit-form-templates: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);

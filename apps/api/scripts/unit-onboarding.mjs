#!/usr/bin/env node
/**
 * Unit tests for the 0.104 customer onboarding checklist (UX P1-11, §103):
 * the pure step rules (onboarding-steps.ts) and the source rules around them.
 * No database, no network.
 *
 *   cd apps/api && npx nest build && node scripts/unit-onboarding.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const O = require(path.join(here, '..', 'dist', 'onboarding', 'onboarding-steps.js'));
const read = (...p) => readFileSync(path.join(here, '..', ...p), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const base = { sites: 0, groups: 0, deploymentKeys: 0, usableKeys: 0, devices: 0, inventoried: 0, enrolmentTokens: 0, signed: 0, monitors: { applying: 0, recommended: 0, recommendedTotal: 4 }, alertsRaised: 0, patch: { active: 0, awaiting: 0, series: 0 }, skipped: [] };
// 0.174: what the first customer needs beyond the 0.104 steps, all at once.
const started = { sites: 1, deploymentKeys: 1, devices: 1, inventoried: 1, signed: 1, monitors: { applying: 4, recommended: 4, recommendedTotal: 4 }, patch: { active: 1, awaiting: 0, series: 0 } };
const st = (f) => Object.fromEntries(O.onboardingSteps({ ...base, ...f }).map((s) => [s.id, s.state]));

// ── The catalog ─────────────────────────────────────────────────────────────
check('nine steps, in the directive\'s order (0.174: signed agent, first alert, pilot patch)', same([...O.ONBOARDING_STEP_IDS], ['customer', 'site', 'groups', 'way_in', 'first_device', 'signed_agent', 'first_inventory', 'first_alert', 'pilot_patch']));
check('only site, groups and the pilot patch policy are optional', same([...O.OPTIONAL_ONBOARDING_STEPS], ['site', 'groups', 'pilot_patch']) && O.onboardingSteps(base).filter((s) => s.optional).map((s) => s.id).join() === 'site,groups,pilot_patch');
check('isOptionalOnboardingStep: exactly the optional ones', O.isOptionalOnboardingStep('site') && O.isOptionalOnboardingStep('groups') && O.isOptionalOnboardingStep('pilot_patch') && !O.isOptionalOnboardingStep('way_in') && !O.isOptionalOnboardingStep('signed_agent') && !O.isOptionalOnboardingStep('first_alert') && !O.isOptionalOnboardingStep('customer') && !O.isOptionalOnboardingStep('__proto__'));
const sql = read('prisma', 'migrations', '0155_saved_report_filters', 'migration.sql');
const sqlList = [...((sql.match(/<@ ARRAY\[([^\]]*)\]/) ?? ['', ''])[1]).matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('0155 re-makes 0109\'s CHECK with the optional steps, in order, at most three', same(sqlList, [...O.OPTIONAL_ONBOARDING_STEPS]) && /cardinality\("onboardingSkipped"\) <= 3/.test(sql) && /DROP CONSTRAINT "Customer_onboardingSkipped_check"/.test(sql));
for (const s of O.onboardingSteps(base)) {
  check(`${s.id}: a title, a reason and a console link`, s.title.length > 3 && s.why.length > 20 && /^\/[a-z]/.test(s.link) && !/:\/\//.test(s.link) && !!s.linkLabel);
}

// ── Done only from a fact ───────────────────────────────────────────────────
check('a new customer: only the customer is done', same(st({}), { customer: 'done', site: 'todo', groups: 'todo', way_in: 'todo', first_device: 'todo', signed_agent: 'todo', first_inventory: 'todo', first_alert: 'todo', pilot_patch: 'todo' }));
check('a site, a group: done', st({ sites: 1 }).site === 'done' && st({ groups: 2 }).groups === 'done');
check('any deployment key ever made is the way in, even one used up or expired', st({ deploymentKeys: 1, usableKeys: 0 }).way_in === 'done');
check('devices that joined without a key are also a way in', st({ devices: 3 }).way_in === 'done');
check('a device with no inventory: the inventory is waiting, never done', st({ devices: 2, inventoried: 0 }).first_inventory === 'waiting' && st({ devices: 2, inventoried: 0 }).first_device === 'done');
check('no device: the inventory is to do, not waiting', st({}).first_inventory === 'todo');
check('one inventoried device makes it done', st({ devices: 2, inventoried: 1 }).first_inventory === 'done');
const hidden = st({ devices: null, inventoried: null });
check('devices not visible: the device steps are unknown, never done or to do', hidden.first_device === 'unknown' && hidden.first_inventory === 'unknown' && hidden.way_in === 'unknown');
check('devices not visible: the signed agent is unknown too', st({ devices: null, inventoried: null, signed: null }).signed_agent === 'unknown');

// ── 0.174 (onb.first-customer): signed enrolment, first alert, pilot patch ──
check('an enrolment token is a way in, as a deployment key is', st({ enrolmentTokens: 1 }).way_in === 'done' && /enrolment token/.test(O.onboardingSteps({ ...base, enrolmentTokens: 2 }).find((s) => s.id === 'way_in').detail));
check('signed agent: done only from a signed device', st({ devices: 3, signed: 1 }).signed_agent === 'done' && st({ devices: 3, signed: 0 }).signed_agent === 'todo' && st({ devices: 0, signed: 0 }).signed_agent === 'todo');
check('first alert: done when a monitor applies, whether or not one has fired', st({ monitors: { applying: 1, recommended: 0, recommendedTotal: 4 }, alertsRaised: 0 }).first_alert === 'done' && st({}).first_alert === 'todo');
check('first alert: monitoring not visible is unknown, never done', st({ monitors: null }).first_alert === 'unknown');
check('first alert: the detail says when no alert was raised yet, and when alerts are not counted for the reader',
  /No alert raised yet/.test(O.onboardingSteps({ ...base, monitors: { applying: 2, recommended: 2, recommendedTotal: 4 }, alertsRaised: 0 }).find((s) => s.id === 'first_alert').detail)
  && /not counted for you/.test(O.onboardingSteps({ ...base, monitors: { applying: 2, recommended: 2, recommendedTotal: 4 }, alertsRaised: null }).find((s) => s.id === 'first_alert').detail));
check('pilot patch: a policy in force or a company-wide policy is done', st({ patch: { active: 1, awaiting: 0, series: 0 } }).pilot_patch === 'done' && st({ patch: { active: 0, awaiting: 0, series: 1 } }).pilot_patch === 'done');
check('pilot patch: one awaiting approval is waiting, never done', st({ patch: { active: 0, awaiting: 2, series: 0 } }).pilot_patch === 'waiting');
check('pilot patch: not visible is unknown, and skippable', st({ patch: null }).pilot_patch === 'unknown' && st({ skipped: ['pilot_patch'] }).pilot_patch === 'skipped');
check('pilot patch links to the policy form for this customer', O.onboardingSteps(base).find((s) => s.id === 'pilot_patch').link === '/patching?businessId={id}');
check('signed agent and first alert link to the existing flows', O.onboardingSteps(base).find((s) => s.id === 'signed_agent').link === '/endpoints/full-agent' && O.onboardingSteps(base).find((s) => s.id === 'first_alert').link === '/settings/monitoring');
check('devices not visible but a key exists: the way in is still done (a key is not a device)', st({ devices: null, inventoried: null, deploymentKeys: 1 }).way_in === 'done');

// ── Skipping ────────────────────────────────────────────────────────────────
check('a skipped optional step shows skipped', st({ skipped: ['site', 'groups'] }).site === 'skipped' && st({ skipped: ['groups'] }).groups === 'skipped');
check('a skipped step that is done shows done', st({ sites: 1, skipped: ['site'] }).site === 'done');
check('a required step in the skipped list is ignored', st({ skipped: ['way_in', 'first_device'] }).way_in === 'todo' && st({ skipped: ['way_in'] }).first_device === 'todo');

// ── Summary ─────────────────────────────────────────────────────────────────
const sum = (f) => O.onboardingSummary(O.onboardingSteps({ ...base, ...f }));
check('summary: done over the steps not skipped, and the next one', same(sum({}), { done: 1, total: 9, complete: false, next: 'site' }) && same(sum({ skipped: ['site'] }), { done: 1, total: 8, complete: false, next: 'groups' }));
check('complete: every step done or skipped', sum({ ...started, skipped: ['groups'] }).complete === true && sum({ ...started, skipped: ['groups'] }).next === null);
check('complete with the pilot patch skipped', sum({ ...started, patch: { active: 0, awaiting: 0, series: 0 }, skipped: ['groups', 'pilot_patch'] }).complete === true);
check('a pilot policy awaiting approval is not complete', sum({ ...started, patch: { active: 0, awaiting: 1, series: 0 }, skipped: ['groups'] }).complete === false);
check('no signed agent is not complete', sum({ ...started, signed: 0, skipped: ['groups'] }).next === 'signed_agent');
check('waiting is not complete', sum({ ...started, groups: 1, inventoried: 0 }).complete === false && sum({ ...started, groups: 1, inventoried: 0 }).next === 'first_inventory');
check('unknown is not complete', sum({ sites: 1, groups: 1, deploymentKeys: 1, devices: null, inventoried: null }).complete === false);

// ── Source rules ────────────────────────────────────────────────────────────
const steps = read('src', 'onboarding', 'onboarding-steps.ts');
check('onboarding-steps.ts is pure: no import, no clock', !/^import /m.test(steps) && !/Date\.now|new Date|process\./.test(steps));
const svc = read('src', 'onboarding', 'onboarding.service.ts');
check('every read and write names the customer through assertBusinessInScope', (svc.match(/assertBusinessInScope\(actor, businessId\)/g) ?? []).length === 2 && /async status[\s\S]*?assertBusinessInScope/.test(svc) && /private async assertChange[\s\S]*?assertBusinessInScope/.test(svc));
check('devices are counted through the device list\'s visibility rule, and only with computers:view', /this\.acl\.endpointVisibilityWhere\(actor\)/.test(svc) && /const seeDevices = this\.acl\.can\(actor, CAP\.COMPUTERS_VIEW\)/.test(svc) && /seeDevices \? this\.prisma\.endpoint\.groupBy/.test(svc));
check('the list reads only listable customers, bounded', /resolveScope\(actor\)/.test(svc) && /isArchived: false/.test(svc) && /take: ONBOARDING_LIST_MAX/.test(svc));
check('changing it is a Platform Admin\'s or the Business Owner\'s', /return actor\.isPlatformAdmin \|\| this\.acl\.isBusinessOwner\(actor\);/.test(svc) && /ONBOARDING_OWNER_ONLY/.test(svc));
check('a required step is refused before anything is read', /if \(!isOptionalOnboardingStep\(step\)\) throw[^\n]*STEP_NOT_OPTIONAL[^\n]*\n\s*await this\.assertChange/.test(svc));
const writes = svc.match(/\.(?:create|update|updateMany|upsert|delete|deleteMany|createMany)\(/g) ?? [];
check('the only writes are three conditional updates of the customer\'s own checklist fields', writes.length === 3 && writes.every((w) => w === '.updateMany(') && (svc.match(/customer\.updateMany\(/g) ?? []).length === 3
  && [...svc.matchAll(/data: \{([^}]*)\}/g)].every((m) => /^\s*(onboardingSkipped|onboardingDismissedAt)/.test(m[1])));
check('every change is audited as ONBOARDING_CHANGED with ids and the op, never text', /action: 'ONBOARDING_CHANGED'/.test(svc) && /meta: Record<string, string \| boolean>/.test(svc) && (svc.match(/this\.record\(actor, businessId, \{ op:/g) ?? []).length === 3);
check('no fresh sign-in: the checklist changes no setting', !/assertFresh/.test(svc));
const ctl = read('src', 'onboarding', 'onboarding.controller.ts');
// 0.176 (§166) declares the controller @AuthorizedInHandler('service'), reviewed in route-access.ts.
check('controller: signed in, rate-limited, five routes', /@Controller\('onboarding'\)\s*(?:@AuthorizedInHandler\('service'\)\s*)?@UseGuards\(JwtAuthGuard\)/.test(ctl) && (ctl.match(/@RateLimit\(/g) ?? []).length === 5 && (ctl.match(/@(Get|Put|Post)\(/g) ?? []).length === 5);
check('flags are only JSON true or false (no implicit conversion of "yes")', /@IsIn\(\[true, false\]\) value!: unknown;/.test(ctl) && !/IsBoolean/.test(ctl));
check('setup\'s skip flag gets the same fix', /@IsIn\(\[true, false\]\) skipped!: unknown;/.test(read('src', 'setup', 'setup.controller.ts')));

// ── The console ─────────────────────────────────────────────────────────────
const web = path.join(here, '..', '..', 'web');
const card = readFileSync(path.join(web, 'components', 'businesses', 'onboarding-card.tsx'), 'utf8');
check('the card draws the server\'s states, each with a word', /onboardingApi\.get\(businessId\)/.test(card) && /<StatusBadge tone=\{st\.tone\} label=\{st\.label\}/.test(card) && /unknown: \{ tone: 'unknown', label: 'Not visible to you'/.test(card));
check('the card offers skip only for an optional step to do, and only to someone who may change it', /s\.optional && may\.change && s\.state === 'todo'/.test(card));
check('the deployment key link only for a Platform Admin; others are told who makes keys', /!s\.adminOnly \|\| may\.deploymentKeys/.test(card) && /A Platform Admin creates deployment keys/.test(card));
check('the card: no hex colour, no amber/yellow/orange/emerald, no text under 12 px, no window.confirm',
  !/#[0-9a-fA-F]{3,8}\b/.test(card) && !/\b(?:amber|yellow|orange|emerald)-\d/.test(card) && !/text-\[(?:[0-9]|1[01])px\]/.test(card) && !/window\.confirm/.test(card));
const page = readFileSync(path.join(web, 'app', '(app)', 'businesses', '[id]', 'page.tsx'), 'utf8');
check('the customer page draws the card first on Overview, and ?tab= opens a known tab only', /<TabsContent value="overview"[^>]*>\s*<OnboardingCard businessId=\{id\} \/>/.test(page) && /\(TABS as readonly string\[\]\)\.includes\(asked/.test(page));

console.log(`unit-onboarding: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

#!/usr/bin/env node
// The header's pending-approvals indicator (0.112, UX P0-4):
//
//   node apps/web/scripts/unit-pending-approvals.mjs
//
// 1. apps/web/lib/pending-approvals.ts is pure, and its kinds and where each
//    is decided agree with the API's (apps/api/src/pending-approvals/model.ts),
//    in order. Every kind has a label, a list page that exists and words.
// 2. Badge and label wording: nothing at zero, "N+" when capped, 99+.
// 3. Read-only, from the source: the controller has one GET and nothing else;
//    the service writes nothing (no create, update, upsert, delete, audit or
//    signer call) and reads each group through its page's own rule.
// 4. The header component approves nothing and draws nothing at zero.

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

const load = (file, what) => {
  const src = readFileSync(file, 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  check(`${what} is pure (no import)`, !/\brequire\s*\(/.test(js));
  check(`${what} reads no clock`, !/\bDate\.now\b|new Date\(/.test(src));
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return { src, M: mod.exports };
};
const { src: webSrc, M: W } = load(join(WEB, 'lib', 'pending-approvals.ts'), 'lib/pending-approvals.ts');
const { M: A } = load(join(API, 'src', 'pending-approvals', 'model.ts'), 'pending-approvals/model.ts');
check('web lib fetches nothing', !/fetch\(|axios|api\./.test(webSrc));

// ── 1. Agreement ─────────────────────────────────────────────────────────────
check('kinds agree with the API, in order', JSON.stringify(W.PENDING_KINDS) === JSON.stringify(A.PENDING_KINDS), `${W.PENDING_KINDS} vs ${A.PENDING_KINDS}`);
check('where each is decided agrees with the API', JSON.stringify(W.PENDING_DECIDED_ON) === JSON.stringify(A.PENDING_DECIDED_ON));
for (const k of A.PENDING_KINDS) {
  check(`${k}: has a label`, typeof W.PENDING_LABEL[k] === 'string' && W.PENDING_LABEL[k].length > 2);
  const href = W.PENDING_LIST_HREF[k];
  const page = join(WEB, 'app', '(app)', ...String(href).split('?')[0].split('/').filter(Boolean), 'page.tsx');
  check(`${k}: its list ${href} is a page`, existsSync(page), page);
  const words = W.decidedOnText(k);
  check(`${k}: says where it is decided`, A.PENDING_DECIDED_ON[k] === 'signer' ? /approval signer, never in this console/.test(words) : !/signer/.test(words));
}
check('item and count caps are small', A.PENDING_ITEM_CAP > 0 && A.PENDING_ITEM_CAP <= 10 && A.PENDING_COUNT_CAP >= A.PENDING_ITEM_CAP && A.PENDING_COUNT_CAP <= 100);

// ── 2. Wording ───────────────────────────────────────────────────────────────
check('badge: nothing at zero or without data', W.badgeText({ total: 0, more: false }) === null && W.badgeText(null) === null && W.badgeText(undefined) === null);
check('badge: a number', W.badgeText({ total: 3, more: false }) === '3');
check('badge: capped says +', W.badgeText({ total: 50, more: true }) === '50+');
check('badge: past 99', W.badgeText({ total: 120, more: false }) === '99+' && W.badgeText({ total: 150, more: true }) === '99+');
check('label: count in words', W.indicatorLabel({ total: 4, more: false }) === 'Pending approvals: 4 waiting');
check('label: capped', W.indicatorLabel({ total: 50, more: true }) === 'Pending approvals: 50 or more waiting');
check('label: none', W.indicatorLabel({ total: 0, more: false }) === 'Pending approvals: none');
const groups = W.knownGroups({ total: 3, more: false, groups: [
  { kind: 'actions', count: 2, more: false, items: [] },
  { kind: 'something_newer', count: 1, more: false, items: [] },
  { kind: 'schedules', count: 0, more: false, items: [] },
] });
check('knownGroups drops an unknown kind and an empty group', groups.length === 1 && groups[0].kind === 'actions');
check('knownGroups of nothing', W.knownGroups(null).length === 0);

// ── 3. Read-only, from the source ───────────────────────────────────────────
const ctl = readFileSync(join(API, 'src', 'pending-approvals', 'pending-approvals.controller.ts'), 'utf8');
check('controller: exactly one GET', (ctl.match(/@Get\(/g) ?? []).length === 1);
check('controller: no write route', !/@(Post|Put|Patch|Delete)\(/.test(ctl));
check('controller: signed in (JwtAuthGuard) and rate-limited', /@UseGuards\(JwtAuthGuard\)/.test(ctl) && /@RateLimit\(/.test(ctl));
const svc = readFileSync(join(API, 'src', 'pending-approvals', 'pending-approvals.service.ts'), 'utf8');
for (const w of ['.create(', '.createMany(', '.update(', '.updateMany(', '.upsert(', '.delete(', '.deleteMany(', '$executeRaw', '$queryRaw', 'this.audit', 'AuditService', 'SignerClient', 'assertFresh', 'logOrFail']) {
  check(`service: no ${w}`, !svc.includes(w));
}
check('service: actions through endpointVisibilityWhere, every target visible', /endpointVisibilityWhere\(actor, null\)/.test(svc) && /targets: \{ every: \{ endpoint: visible \} \}/.test(svc));
// 0.301 (pm.linux-pending-indicator): and requested Linux package approvals, the fourth group behind computers:view.
check('service: actions, policies, schedules and Linux packages need computers:view', /canDevices = this\.acl\.can\(actor, CAP\.COMPUTERS_VIEW\)/.test(svc) && (svc.match(/canDevices \?/g) ?? []).length === 4);
check('service: Linux packages through endpointVisibilityWhere, the approvers\' rule, never the requester\'s own',
  /linuxPackageApproval\.findMany\(/.test(svc) && /status: 'requested', NOT: \{ requestedById: actor\.userId \}/.test(svc) && /this\.linux\.mayApprove\(actor, r\.customerId\)/.test(svc));
check('service: policies and schedules through their own scoped readers', /patchPolicies\.findVisibleAwaiting\(/.test(svc) && /automation\.findVisibleAwaiting\(/.test(svc));
check('service: scripts through viewOf, full only', (svc.match(/viewOf\(actor, [^)]*\) === 'full'/g) ?? []).length === 2);
check('service: a contributor is not asked to review their own version', /NOT: \{ contributorIds: \{ has: actor\.userId \} \}/.test(svc));
check('service: technician requests through TechniciansService.pendingApprovals', /technicians\.pendingApprovals\(actor\)/.test(svc));
for (const [file, model] of [['patching/policies.service.ts', 'PatchPolicy'], ['automation/automation.service.ts', 'AutomationPolicy']]) {
  const s = readFileSync(join(API, 'src', file), 'utf8');
  const body = /async findVisibleAwaiting\([\s\S]*?\n  \}\n/.exec(s)?.[0] ?? '';
  check(`${file}: findVisibleAwaiting reads each row through scoped()`, /await this\.scoped\(actor, r0\.id\)/.test(body), model);
  check(`${file}: findVisibleAwaiting narrows a non-admin to their own business`, /actor\.isPlatformAdmin \? \{\} : \{ customerId: actor\.businessId \?\? '-' \}/.test(body));
  check(`${file}: findVisibleAwaiting writes nothing`, body.length > 0 && !/\.(create|update|upsert|delete)\w*\(/.test(body));
}

// ── 4. The header component ─────────────────────────────────────────────────
const hdr = readFileSync(join(WEB, 'components', 'layout', 'header-menus.tsx'), 'utf8');
const comp = /export function PendingApprovals\(\)[\s\S]*?\n\}\n/.exec(hdr)?.[0] ?? '';
check('header: the component exists', comp.length > 0);
check('header: makes no mutation', !/useMutation|\.post\(|\.put\(|\.delete\(/.test(comp));
check('header: draws nothing at zero', /if \(!user \|\| !badge \|\| groups\.length === 0\) return null;/.test(comp));
check('header: polls once a minute, never in a hidden tab', /refetchInterval: 60_000/.test(comp) && /refetchIntervalInBackground: false/.test(comp));
check('header: no "Approve" button', !/>\s*Approve/.test(comp));

if (failures.length) {
  console.error(`\n✗ ${failures.length} failed:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log(`✓ ${passed} pending-approvals unit checks passed`);

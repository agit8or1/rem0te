#!/usr/bin/env node
// Agit8or Connect customer-directory/1, unit tests (0.273, §276, K3), against dist/ (run `npx nest build` first):
// the SDK's directory helpers as the host uses them (export limits and field rules, the preview's states, the
// link key, applyCustomer's decisions and stale refusals), and the host's own rules around them: a name is only
// ever a suggestion, every row starts at Skip, conflict codes, decision shape and the 500 limit, the preview
// digest, scheduled-preview intervals, audit metadata without names, the scopes and extension this host now
// offers, and the source rules (nothing links by name, the migration's database guards).
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const D = require(join(dist, 'connect', 'connect-directory-policy.js'));
const C = require(join(dist, 'connect', 'connect-catalog.js'));
const P = require(join(dist, 'connect', 'connect-protocol.js'));
const SD = require(join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'directory.js'));
const S = require(join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'index.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const code = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? e.message; } };
const acode = async (fn) => { try { await fn(); return null; } catch (e) { return e.code ?? e.message; } };

const NEG = { 'customer-directory': 1 };
const SCOPES = ['customers:discover'];

section('Export (the SDK\'s customerDirectory, as GET {api_base}/customer-directory uses it)');
check(code(() => SD.customerDirectory({}, SCOPES, [])) === 'insufficient_scope', 'not negotiated: 403 insufficient_scope');
check(code(() => SD.customerDirectory(NEG, ['connection:read'], [])) === 'insufficient_scope', 'without customers:discover granted: 403 insufficient_scope');
check(JSON.stringify(SD.customerDirectory(NEG, SCOPES, [])) === '{"customers":[]}', 'an empty selection (the default) is an empty list, never the whole directory');
const five01 = Array.from({ length: 501 }, (_, i) => ({ id: `c${i}`, label: `Company ${i}` }));
check(code(() => SD.customerDirectory(NEG, SCOPES, five01)) === 'invalid_request' && SD.customerDirectory(NEG, SCOPES, five01.slice(0, 500)).customers.length === 500, '500 rows at most; 501 is refused (400), never truncated');
check(code(() => SD.customerDirectory(NEG, SCOPES, [{ id: 'a', label: 'A' }, { id: 'a', label: 'B' }])) === 'invalid_request', 'a duplicate id is refused');
check(['', '   ', 'x\u0007y', 'x\u007fy', 'é'.repeat(201)].every((l) => code(() => SD.customerDirectory(NEG, SCOPES, [{ id: 'a', label: l }])) === 'invalid_request'), 'labels: empty, only spaces, ASCII controls, DEL and more than 200 characters are refused');
check(JSON.stringify(SD.customerDirectory(NEG, SCOPES, [{ id: 'a', label: 'Ünïcode 株式会社', email: 'x@y', notes: 'secret' }])) === '{"customers":[{"id":"a","label":"Ünïcode 株式会社"}]}', 'only id and label leave: any other field of a row is dropped');
check(['Acme', 'Ünïcode 株式会社', 'é'.repeat(200)].every(D.validLabel) && !['', ' ', 'a\nb', 'é'.repeat(201), 42].some(D.validLabel), 'the host\'s label check is the SDK\'s rule (an offer that could not be served is refused when made)');
check(D.validRemoteId('x'.repeat(128)) && !D.validRemoteId('x'.repeat(129)), 'ids 1 to 128');

section('Preview and apply (the SDK\'s previewCustomers / applyCustomer)');
const B = { active: true, owner_id: 'tenant-1', connection_id: 'conn-1', peer_installation: 'inst-hub', negotiated: NEG, scopes: SCOPES };
const links = new Map();
const lookup = async (k) => links.get(k) ?? null;
const resp = { customers: [{ id: 'org-1', label: 'Acme Ltd' }, { id: 'org-2', label: 'Beta' }] };
let plan = await SD.previewCustomers(B, resp, lookup);
check(plan.every((r) => r.action === 'new' && r.local_id === null && /^[0-9a-f]{64}$/.test(r.key) && /^[0-9a-f]{64}$/.test(r.review)), 'unlinked rows are new, with a link key and a review digest');
check(plan[0].key === S.sha256Hex(S.canonicalJson(['tenant-1', 'conn-1', 'inst-hub', 'org-1'])), 'the link key is the owner, connection, peer installation and remote id (unique per installation and operator)');
const other = await SD.previewCustomers({ ...B, connection_id: 'conn-2' }, resp, lookup);
check(other[0].key !== plan[0].key, 'the same remote id on another connection (another installation) is another key: never confused');
check(await acode(() => SD.previewCustomers({ ...B, active: false }, resp, lookup)) === 'invalid_request', 'an inactive binding (paused, revoked) is refused');
const writes = [];
const write = async (action, row, target) => { writes.push([action, row.id, target]); links.set(row.key, { local_id: target ?? `new-${row.id}`, local_label: row.label, last_label: row.label }); };
check(await SD.applyCustomer(B, resp, lookup, { action: 'skip', review: plan[0].review }, write) === 'skipped' && writes.length === 0, 'skip writes nothing');
check(await SD.applyCustomer(B, resp, lookup, { action: 'create', review: plan[0].review }, write) === 'applied' && writes[0][0] === 'create', 'create on a new row is applied');
check(await acode(() => SD.applyCustomer(B, resp, lookup, { action: 'create', review: plan[0].review }, write)) === 'conflict' && writes.length === 1, 'the same decision again (a retry, a second tab) is stale: 409, nothing written twice');
check(await acode(() => SD.applyCustomer(B, resp, lookup, { action: 'link', review: plan[1].review }, write)) === 'conflict', 'link without a local business is refused');
check(await SD.applyCustomer(B, resp, lookup, { action: 'link', review: plan[1].review, local_id: 'biz-9' }, write) === 'applied' && writes[1][2] === 'biz-9', 'link to the business the administrator named');
plan = await SD.previewCustomers(B, resp, lookup);
check(plan.every((r) => r.action === 'unchanged'), 'linked with the same name: unchanged');
const renamed = { customers: [{ id: 'org-1', label: 'Acme Group' }, { id: 'org-2', label: 'Beta' }] };
plan = await SD.previewCustomers(B, renamed, lookup);
check(plan[0].action === 'rename' && plan[1].action === 'unchanged', 'renamed at the source only: rename (offered, never automatic)');
check(await acode(() => SD.applyCustomer(B, renamed, lookup, { action: 'create', review: plan[0].review }, write)) === 'conflict', 'a rename row cannot be "created" again (no duplicate business)');
links.get(plan[1].key).local_label = 'Beta (edited here)';
const both = { customers: [{ id: 'org-2', label: 'Beta Corp' }] };
const conflictPlan = await SD.previewCustomers(B, both, lookup);
check(conflictPlan[0].action === 'conflict', 'renamed on both sides: conflict, for a person to decide');
check(await acode(() => SD.applyCustomer(B, both, lookup, { action: 'rename', review: conflictPlan[0].review }, write)) === 'conflict', 'a conflict is never applied as a rename');

section('The host\'s plan: suggestions only, Skip first, conflict codes');
const sdkRows = [
  { id: 'org-a', label: 'Same Name Ltd', key: 'k1', action: 'new', local_id: null, review: 'r'.repeat(64) },
  { id: 'org-b', label: 'Twins', key: 'k2', action: 'new', local_id: null, review: 'r'.repeat(64) },
  { id: 'org-c', label: 'Linked Co', key: 'k3', action: 'rename', local_id: 'biz-l', review: 'r'.repeat(64) },
  { id: 'org-d', label: 'Mine', key: 'k4', action: 'rename', local_id: 'biz-m', review: 'r'.repeat(64) },
  { id: 'org-e', label: 'Elsewhere', key: 'k5', action: 'new', local_id: null, review: 'r'.repeat(64) },
];
const locals = [
  { id: 'biz-1', name: 'same name, LTD.', linkedRemoteId: null }, { id: 'biz-2', name: 'Twins', linkedRemoteId: null }, { id: 'biz-3', name: 'TWINS', linkedRemoteId: null },
  { id: 'biz-l', name: 'Linked', linkedRemoteId: 'org-c' }, { id: 'biz-m', name: 'Mine', linkedRemoteId: 'org-d' }, { id: 'biz-e', name: 'Elsewhere', linkedRemoteId: 'org-z' },
];
const lmap = new Map([
  ['org-c', { id: 'l1', customerId: 'biz-l', lastLabel: 'Linked', authority: 'peer', lastSyncedAt: new Date(0), localName: 'Linked' }],
  ['org-d', { id: 'l2', customerId: 'biz-m', lastLabel: 'Mine', authority: 'local', lastSyncedAt: new Date(0), localName: 'Mine' }],
]);
const rows = D.planRows(sdkRows, lmap, locals);
check(rows.every((r) => r.proposed === 'skip' && r.allowed[0] === 'skip'), 'every row starts at Skip; nothing is preselected');
check(rows[0].confidence === 'name_only' && rows[0].localId === null && rows[0].candidates.map((x) => x.id).join() === 'biz-1' && rows[0].conflicts.includes('same_name_local'),
  'a business with the same name (case, punctuation folded) is a SUGGESTION, unconfirmed, and never linked', JSON.stringify(rows[0]));
check(rows[1].conflicts.includes('ambiguous_name') && rows[1].candidates.length === 2, 'two businesses with that name: ambiguous, a person decides');
check(rows[2].confidence === 'linked' && rows[2].allowed.join() === 'skip,rename' && rows[2].localName === 'Linked', 'a linked row renamed at the hub: Skip or Approve rename');
check(rows[3].conflicts.includes('local_authority') && !rows[3].allowed.includes('rename'), 'a link named here (approved reverse direction): the hub\'s rename is not offered');
check(rows[4].conflicts.includes('candidate_linked_elsewhere'), 'the same-name business is already linked to another remote customer: flagged');
check(rows.filter((r) => r.allowed.includes('create')).map((r) => r.remoteId).join() === 'org-a,org-b,org-e', 'Create and Link only on rows not linked');
check(D.nameKey('ACME,  Ltd.') === D.nameKey('acme ltd') && D.nameKey('Ａｃｍｅ') === 'acme', 'the suggestion key folds case, width, spacing and punctuation');
const cnt = D.planCounts(rows, ['org-c', 'org-d', 'org-gone']);
check(cnt.total === 5 && cnt.new === 3 && cnt.rename === 2 && cnt.missing === 1, 'counts: linked but no longer offered is counted as missing (never a deletion)', JSON.stringify(cnt));
check(D.planDigest('c1', rows) === D.planDigest('c1', [...rows].reverse()) && D.planDigest('c1', rows) !== D.planDigest('c2', rows), 'the preview digest is order-independent and bound to the connection');

section('Decisions');
const R64 = 'a'.repeat(64);
check('error' in D.checkDecisions([]) && 'error' in D.checkDecisions(Array.from({ length: 501 }, (_, i) => ({ remoteId: `x${i}`, review: R64, action: 'skip' }))), 'no decisions, or more than 500, are refused');
check(D.checkDecisions(Array.from({ length: 500 }, (_, i) => ({ remoteId: `x${i}`, review: R64, action: 'skip' }))).ok?.length === 500, '500 decisions are one batch');
check('error' in D.checkDecisions([{ remoteId: 'a', review: R64, action: 'skip' }, { remoteId: 'a', review: R64, action: 'create' }]), 'two decisions for one remote id are refused');
check('error' in D.checkDecisions([{ remoteId: 'a', review: R64, action: 'link' }]) && 'error' in D.checkDecisions([{ remoteId: 'a', review: R64, action: 'create', localId: 'biz-1' }]), 'link needs a local business; only link names one');
check('error' in D.checkDecisions([{ remoteId: 'a', review: 'nope', action: 'create' }]) && 'error' in D.checkDecisions([{ remoteId: 'a', review: R64, action: 'merge' }]), 'a review digest is required; there is no merge');

section('Scheduled previews, audit metadata');
check(D.PREVIEW_EVERY_HOURS.join() === '0,6,12,24,168' && D.nextPreviewAt(0, new Date()) === null && D.nextPreviewAt(5, new Date()) === null, 'off, or every 6, 12, 24 or 168 hours; nothing else');
check(D.nextPreviewAt(6, new Date(0)).getTime() === 6 * 3600_000, 'the next preview is the interval after now');
check(JSON.stringify(D.auditSafe({ op: 'x', count: 2, name: 'Acme', label: 'Acme', localName: 'A', remote_id: 'org-1' })) === '{"op":"x","count":2,"remote_id":"org-1"}', 'audit metadata never carries a field that could hold a company name');

section('What this host offers');
const doc = P.discoveryDocument({ base: 'https://rmm.example.com/api/v1/connect', installationId: '6b1f0000-0000-4000-8000-000000000001', appVersion: '0.273.0', displayName: 'R', scopes: C.OUR_SCOPES, events: C.ACCEPTED_EVENTS });
check(doc.extensions['customer-directory'] === 1 && P.OUR_EXTENSIONS['customer-directory'][0] === 1, 'customer-directory/1 is advertised (and so signed into Quick Connect) now that it is implemented');
check(S.negotiateExtensions({ 'customer-directory': [1] }, P.OUR_EXTENSIONS)['customer-directory'] === 1 && !('customer-directory' in S.negotiateExtensions({}, P.OUR_EXTENSIONS)), 'negotiated only when the peer advertises it too');
const rv = P.reviewRequestedScopes(C.OUR_SCOPES, ['customers:discover', 'events:publish', 'connection:read']);
check(rv.grantable.map((g) => g.scope).join() === 'connection:read,customers:discover,events:publish' && rv.refused.length === 0, 'customers:discover and events:publish are grantable, when asked for');
check(P.reviewRequestedScopes(C.OUR_SCOPES, []).grantable.length === 0, 'nothing is grantable that was not asked for');
check(C.OUR_SCOPES.asList().every((s) => s.risk !== 'high_risk' && s.risk !== 'admin'), 'still no elevated scope');

section('Source');
const src = readFileSync(join(here, '..', 'src', 'connect', 'connect-directory.service.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
check(/previewCustomers\(this\.binding\(c, fresh\.scopes\)/.test(src) && /await applyCustomer\(binding, \{ customers: \[row\] \}, look\.fn,/.test(src) && /customerDirectory\(neg, scopes,/.test(src), 'the host uses the SDK\'s previewCustomers, applyCustomer and customerDirectory');
check(!/nameKey|candidates/.test(src.slice(src.indexOf('async apply('), src.indexOf('private static stale('))), 'nothing in apply reads a name match: links only ever name a business the administrator chose');
const mig = readFileSync(join(here, '..', 'prisma', 'migrations', '0220_connect_customer_directory', 'migration.sql'), 'utf8');
check(/CREATE UNIQUE INDEX "ConnectCustomerLink_tenantId_connectionId_peerInstallation_remoteId_key"/.test(mig) && /CREATE UNIQUE INDEX "ConnectCustomerLink_connectionId_customerId_key"/.test(mig) && /CREATE UNIQUE INDEX "ConnectCustomerLink_linkKey_key"/.test(mig),
  'the database keeps links unique per (operator, connection, installation, remote id), per business and per link key');
check(/CREATE TRIGGER connect_tenant_grant_linked BEFORE INSERT OR UPDATE ON "ConnectTenantGrant"/.test(mig) && /NEW\."status" = 'active' AND NOT EXISTS/.test(mig), 'the database refuses an active tenant grant without the administrator\'s link');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

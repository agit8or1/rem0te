#!/usr/bin/env node
// 0.283 (dm.duplicate-detection, dm.reenrol-lineage, §290): which computers
// are suggested as duplicates, and what confirming one may do, without a
// database.
//
//   cd apps/api && npx nest build && node scripts/unit-device-duplicates.mjs
//
// What can be proved here:
//   - findDuplicatePairs (endpoints/duplicates.ts): grouped by customer first,
//     so the same serial in two customers is never a pair; retired computers
//     and computers with no customer are never candidates; the serial is the
//     warranty rule's (cleanSerial: trimmed, upper-cased, placeholders and
//     one-character serials ignored), the inventory's before the computer's
//     own; pairs are ordered older → newer by enrolment time, then id, the
//     same whatever the input order; a serial shared by more than MAX_GROUP
//     computers of one customer is skipped and counted, never paired;
//   - the service's source: the sweep is a monitoring sweep step (no timer of
//     its own), writes only suggestion rows (never an Endpoint, never a delete,
//     never an audit row); confirm goes through retireAsReplaced, conditional
//     on the suggestion still being open, with its audit row in the same
//     transaction; dismiss is conditional and audited in one transaction;
//   - migration 0230: the closed values, the replacement CHECK, the
//     same-customer and final-decision triggers, no UPDATE or DELETE of rows;
//   - the claim records a re-enrolment on the same computer;
//   - the web asks with useConfirm and draws controls by capability.
//   - 0.291 (§297): the Entra device id and the MDM enrolment id read on the
//     device are bases too, inside one customer the same way, the all-zero GUID
//     never matches, the strongest basis comes first; migration 0237 keeps one
//     live or decided suggestion per pair and lets only a restore reopen a
//     confirmed one; restore reopens it in its own transaction, audited.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const D = dist('endpoints', 'duplicates.js');
const V = dist('warranty', 'vendors.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');
const strip = (x) => x.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(`${name}${detail ? ` — ${detail}` : ''}`); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`); } };

const DAY = 86_400_000;
const t0 = Date.UTC(2026, 0, 1);
const c = (id, o = {}) => ({ id, customerId: 'A', status: 'ACTIVE', createdAt: new Date(t0 + (o.age ?? 0) * DAY), inventorySerial: 'ABC1234', serialNumber: null, ...o });
const pairs = (list) => D.findDuplicatePairs(list).pairs.map((p) => `${p.customerId}:${p.olderEndpointId}>${p.newerEndpointId}:${p.matchKey}`).sort();

console.log('Pairs, inside one customer');
check('two computers of one customer with the same serial: one pair, older first', J(pairs([c('new', { age: 5 }), c('old', { age: 1 })])) === J(['A:old>new:ABC1234']));
check('the same serial in another customer is never a pair', J(pairs([c('a1'), c('b1', { customerId: 'B', age: 2 })])) === J([]));
check('…even with a third computer: only the two of one customer pair', J(pairs([c('a1'), c('a2', { age: 3 }), c('b1', { customerId: 'B', age: 2 })])) === J(['A:a1>a2:ABC1234']));
check('a retired computer is never a candidate', J(pairs([c('a1', { status: 'ARCHIVED' }), c('a2', { age: 3 })])) === J([]));
check('a computer with no customer (the unassigned pool) is never a candidate', J(pairs([c('a1', { customerId: null }), c('a2', { age: 3 })])) === J([]));
check('pending and the dead OFFLINE status are candidates (not retired)', pairs([c('a1', { status: 'PENDING_ENROLLMENT' }), c('a2', { age: 3, status: 'OFFLINE' })]).length === 1);
check('three of one serial: three pairs, each older → newer', J(pairs([c('z', { age: 9 }), c('x', { age: 1 }), c('y', { age: 4 })])) === J(['A:x>y:ABC1234', 'A:x>z:ABC1234', 'A:y>z:ABC1234']));
check('the order of the input does not change the pairs', J(pairs([c('p', { age: 2 }), c('q', { age: 7 })])) === J(pairs([c('q', { age: 7 }), c('p', { age: 2 })])));
check('the same enrolment time: the smaller id is the older', J(pairs([c('m2'), c('m1')])) === J(['A:m1>m2:ABC1234']));
const big = Array.from({ length: D.MAX_GROUP + 1 }, (_, i) => c(`g${i}`, { age: i }));
const r = D.findDuplicatePairs([...big, c('k1', { inventorySerial: 'KEEP-1' }), c('k2', { inventorySerial: 'KEEP-1', age: 1 })]);
check(`more than ${D.MAX_GROUP} computers of one customer sharing a serial: skipped and counted, never paired; other groups unaffected`,
  r.skippedGroups === 1 && r.pairs.length === 1 && r.pairs[0].matchKey === 'KEEP-1', J(r));
check(`exactly ${D.MAX_GROUP}: paired (${(D.MAX_GROUP * (D.MAX_GROUP - 1)) / 2} pairs)`, D.findDuplicatePairs(big.slice(0, D.MAX_GROUP)).pairs.length === (D.MAX_GROUP * (D.MAX_GROUP - 1)) / 2);
check('every pair carries basis serial and its customer', D.findDuplicatePairs([c('a'), c('b', { age: 1 })]).pairs.every((p) => p.basis === 'serial' && p.customerId === 'A'));

console.log('\nThe serial is the warranty rule');
const S = (inv, own = null) => D.duplicateSerialOf({ inventorySerial: inv, serialNumber: own });
check('duplicateSerialOf is cleanSerial over the inventory serial, else the computer\'s own', S(' abc1234 ') === V.cleanSerial(' abc1234 ') && S(null, 'own-55') === 'OWN-55' && S('INV-1', 'OWN-1') === 'INV-1');
check('trimmed and upper-cased, so case and spaces do not hide a duplicate', J(pairs([c('a', { inventorySerial: ' 5cg1234xyz ' }), c('b', { age: 1, inventorySerial: '5CG1234XYZ' })])) === J(['A:a>b:5CG1234XYZ']));
for (const ph of ['To be filled by O.E.M.', 'Default string', 'System Serial Number', 'None', 'N/A', '0000000', '123456789', 'Chassis Serial Number', 'OEM', 'xx', '']) {
  check(`a placeholder never pairs: "${ph}"`, pairs([c('a', { inventorySerial: ph }), c('b', { age: 1, inventorySerial: ph })]).length === 0);
}
check('no serial at all never pairs', pairs([c('a', { inventorySerial: null }), c('b', { age: 1, inventorySerial: null })]).length === 0);
check('the bases and states are closed', J(D.DUPLICATE_BASES) === J(['serial', 'entra_device_id', 'mdm_enrollment_id']) && J(D.DUPLICATE_STATES) === J(['open', 'dismissed', 'confirmed', 'cleared']));
check('pairKey is the unique index (older, newer, basis)', D.pairKey({ olderEndpointId: 'o', newerEndpointId: 'n', basis: 'serial' }) === 'o|n|serial');

console.log('\n0.291 (§297): identifiers read on the device');
const G1 = '1b4e28ba-2fa1-11d2-883f-0016d3cca427', G2 = '6fa459ea-ee8a-3ca4-894e-db77e160355e', Z = '00000000-0000-0000-0000-000000000000';
const ip = (list) => D.findDuplicatePairs(list).pairs.map((p) => `${p.customerId}:${p.olderEndpointId}>${p.newerEndpointId}:${p.basis}:${p.matchKey}`).sort();
const n = (id, o = {}) => c(id, { inventorySerial: null, ...o });
check('two computers of one customer with the same Entra device id: one pair on entra_device_id', J(ip([n('a', { entraDeviceId: G1 }), n('b', { age: 2, entraDeviceId: G1 })])) === J([`A:a>b:entra_device_id:${G1}`]));
check('…the same MDM enrolment id: one pair on mdm_enrollment_id', J(ip([n('a', { mdmEnrollmentId: G2 }), n('b', { age: 2, mdmEnrollmentId: G2 })])) === J([`A:a>b:mdm_enrollment_id:${G2}`]));
check('the same Entra id in another customer is never a pair', J(ip([n('a', { entraDeviceId: G1 }), n('b', { customerId: 'B', age: 2, entraDeviceId: G1 })])) === J([]));
check('the same MDM enrolment id in another customer is never a pair', J(ip([n('a', { mdmEnrollmentId: G2 }), n('b', { customerId: 'B', age: 2, mdmEnrollmentId: G2 })])) === J([]));
check('a retired or unassigned computer is never a candidate on an identifier either', J(ip([n('a', { entraDeviceId: G1, status: 'ARCHIVED' }), n('b', { age: 2, entraDeviceId: G1 }), n('c', { age: 3, customerId: null, entraDeviceId: G1 })])) === J([]));
check('case and spaces do not hide an identifier (lower-cased GUID)', J(ip([n('a', { entraDeviceId: ` ${G1.toUpperCase()} ` }), n('b', { age: 2, entraDeviceId: G1 })])) === J([`A:a>b:entra_device_id:${G1}`]));
check('the all-zero GUID and anything not a GUID never match', ip([n('a', { entraDeviceId: Z, mdmEnrollmentId: Z }), n('b', { age: 2, entraDeviceId: Z, mdmEnrollmentId: Z })]).length === 0
  && ip([n('a', { entraDeviceId: 'not-a-guid' }), n('b', { age: 2, entraDeviceId: 'not-a-guid' })]).length === 0 && D.duplicateIdentifierOf(Z) === null && D.duplicateIdentifierOf(G1) === G1);
check('an Entra id and an MDM enrolment id with the same value are different bases: never a pair', ip([n('a', { entraDeviceId: G1 }), n('b', { age: 2, mdmEnrollmentId: G1 })]).length === 0);
const multi = D.findDuplicatePairs([c('a', { entraDeviceId: G1, mdmEnrollmentId: G2 }), c('b', { age: 2, entraDeviceId: G1, mdmEnrollmentId: G2 })]).pairs;
check('a pair matching on all three bases is returned once per basis, strongest first (Entra, MDM enrolment, serial)', J(multi.map((p) => p.basis)) === J(['entra_device_id', 'mdm_enrollment_id', 'serial']) && J(D.BASIS_PRIORITY) === J(['entra_device_id', 'mdm_enrollment_id', 'serial']));
const bigId = Array.from({ length: D.MAX_GROUP + 1 }, (_, i) => n(`h${i}`, { age: i, entraDeviceId: G1 }));
check(`more than ${D.MAX_GROUP} computers sharing an identifier: skipped and counted, never paired`, (() => { const r2 = D.findDuplicatePairs(bigId); return r2.skippedGroups === 1 && r2.pairs.length === 0; })());
check('duplicateKeyOf reads each basis from its own field, and nothing for an unknown basis', D.duplicateKeyOf('serial', { inventorySerial: 'abc1234' }) === 'ABC1234' && D.duplicateKeyOf('entra_device_id', { entraDeviceId: G1 }) === G1
  && D.duplicateKeyOf('mdm_enrollment_id', { mdmEnrollmentId: G2 }) === G2 && D.duplicateKeyOf('entra_device_id', { mdmEnrollmentId: G2 }) === null && D.duplicateKeyOf('hostname', { inventorySerial: 'abc1234' }) === null);
const pure = strip(read('apps/api/src/endpoints/duplicates.ts'));
check('identifiers are keyed by customer first, like the serial', /add\(`\$\{c\.customerId\}\\u0000\$\{basis\}\\u0000\$\{id\}`, c\.customerId, basis, id, c\);/.test(pure) && /if \(c\.status === 'ARCHIVED' \|\| !c\.customerId\) continue;/.test(pure));
check('nothing matches by name, hostname or the MDM\'s own device id', !/hostname|\.name\b|mdmDeviceId/.test(pure));

console.log('\nThe service');
const svc = strip(read('apps/api/src/endpoints/duplicates.service.ts'));
const scan = svc.slice(svc.indexOf('async scan('), svc.indexOf('async scanNow('));
check('the sweep is a step of the monitoring sweep, not a timer; DEVICE_DUPLICATE_SWEEP=off leaves it out',
  /this\.monitoring\.addSweepStep\('device-duplicates'/.test(svc) && !/setInterval|setTimeout|@Cron|@Interval/.test(svc) && /process\.env\.DEVICE_DUPLICATE_SWEEP === 'off'/.test(svc));
check('the sweep writes suggestion rows only: no Endpoint write, no delete, no audit row', !/endpoint\.(update|delete|create)|deleteMany|\.delete\(|activityLog|audit\./.test(scan) && /deviceDuplicateSuggestion\.createMany\(\{ data, skipDuplicates: true \}\)/.test(scan));
check('the sweep reads only computers that are not retired and belong to a customer', /status: \{ not: 'ARCHIVED' \}, customerId: \{ not: null \}/.test(scan));
check('the sweep never touches a decided row (only open and cleared)', /where: \{ state: \{ in: \['open', 'cleared'\] \} \}/.test(scan) && !/'dismissed'|'confirmed'/.test(scan));
const conf = svc.slice(svc.indexOf('async confirm('), svc.indexOf('async dismiss('));
const inOrder = (hay, ...needles) => { let at = -1; for (const n of needles) { const i = hay.indexOf(n, at + 1); if (i < 0) return false; at = i; } return true; };
check('confirm: computers:remove on the older, open only, both in the customer and not retired and still matching, then retireAsReplaced with a conditional decision and its audit row inside',
  inOrder(conf, 'this.load(actor, id, CAP.COMPUTERS_REMOVE, CAP.COMPUTERS_VIEW)', "if (s.state !== 'open')", 'e.customerId === s.customerId', "e.status !== 'ARCHIVED'", '=== s.matchKey',
    'this.endpoints.retireAsReplaced(actor, older.id, newer.id, async (tx) => {', "tx.deviceDuplicateSuggestion.updateMany({ where: { id: s.id, state: 'open' }", 'if (n.count !== 1) throw', 'tx.endpointChange.createMany(', "action: 'DEVICE_DUPLICATE_CONFIRMED'"));
check('confirm never deletes and never merges', !/delete|merge|\.update\(\{ where: \{ id: newer/i.test(conf));
const dis = svc.slice(svc.indexOf('async dismiss('));
check('dismiss: computers:edit on both, open only, a conditional update and its audit row in one transaction',
  inOrder(dis, 'this.load(actor, id, CAP.COMPUTERS_EDIT, CAP.COMPUTERS_EDIT)', "if (s.state !== 'open')", 'this.prisma.$transaction(async (tx) => {', "where: { id: s.id, state: 'open' }", 'if (n.count !== 1) throw', "action: 'DEVICE_DUPLICATE_DISMISSED'"));
check('a suggestion of another business is a 404, whichever computer is not the caller\'s', /if \(!older \|\| !newer\) throw new NotFoundException\('Suggestion not found'\);/.test(svc));
check('reads show only suggestions whose BOTH computers the caller sees', /where: \{ \.\.\.\(state === 'all' \? \{\} : \{ state \}\), older: vis, newer: vis \}/.test(svc) && /\{ olderEndpointId: id, newer: vis \}, \{ newerEndpointId: id, older: vis \}/.test(svc));
const ep = strip(read('apps/api/src/endpoints/endpoints.service.ts'));
const rr = ep.slice(ep.indexOf('async retireAsReplaced('), ep.indexOf('async retireAsReplaced(') + 2600);
check('retireAsReplaced: computers:remove in scope, a conditional retirement as replaced with the link, grants revoked, ENDPOINT_ARCHIVED and the caller\'s writes in one transaction',
  inOrder(rr, 'this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_REMOVE)', 'this.prisma.$transaction(async (tx) => {', "where: { id, customerId: existing.customerId, status: { not: 'ARCHIVED' } }",
    "data: { status: 'ARCHIVED', retiredReason: reason, retiredAt: new Date(), replacedById: newerId }", 'if (n.count !== 1) throw', 'tx.computerAccess.deleteMany(', "action: 'ENDPOINT_ARCHIVED'", 'await within(tx);'));
check('the full-row reads (and so the public API computer view) leave the link out', /\.\.\.this\.stripSecrets\(withoutLineage\(e\)\)/.test(ep) && /\.\.\.withoutLineage\(rest\), groups/.test(ep));

const svcScan = scan;
check('0.291: the sweep reads the identifiers from the inventory, re-opens one cleared row at a time (a pair already live on another basis stays cleared), and clears before it creates',
  /inventory: \{ select: \{ serialNumber: true, entraDeviceId: true, mdmEnrollmentId: true \} \}/.test(svcScan) && /if \(\(e as \{ code\?: string \}\)\.code !== 'P2002'\) throw e;/.test(svcScan)
    && svcScan.indexOf("data: { state: 'cleared', clearedAt: now }") < svcScan.indexOf('createMany({ data, skipDuplicates: true })'));
check('0.291: confirm re-checks the match on the suggestion\'s own basis', /duplicateKeyOf\(s\.basis, \{/.test(conf));
const rs = ep.slice(ep.indexOf('async restore('), ep.indexOf('async setBillingExclusion('));
check('0.291: restore, its audit row and reopening a confirmed suggestion naming it as the older are one transaction; only inside one customer; conditional; audited DEVICE_DUPLICATE_REOPENED; nothing on the other computer is written',
  inOrder(rs, 'this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_REMOVE)', 'await this.prisma.$transaction(async (tx) => {', 'tx.endpoint.update({ where: { id }', "action: 'ENDPOINT_RESTORED'",
    "where: { olderEndpointId: id, state: 'confirmed', customerId: existing.customerId, newer: { customerId: existing.customerId } }",
    "where: { id: c.id, state: 'confirmed' }", "data: { state: 'open', decidedAt: null, decidedById: null, reopenedAt: now, reopenedById: actor.userId, lastSeenAt: now }",
    'if (n.count !== 1) continue;', "action: 'DEVICE_DUPLICATE_REOPENED'")
    && !/tx\.endpoint\.(update|updateMany)\(\{ where: \{ id: c\./.test(rs) && !/delete|merge/i.test(rs) && !/this\.audit\.log\(/.test(rs));

console.log('\nMigration 0237');
const m40 = read('apps/api/prisma/migrations/0237_device_duplicate_identifiers/migration.sql');
check('the basis is widened to the two identifiers and stays closed', /CHECK \("basis" IN \('serial', 'entra_device_id', 'mdm_enrollment_id'\)\)/.test(m40));
check('one open, dismissed or confirmed suggestion per pair, whatever the basis', /CREATE UNIQUE INDEX "DeviceDuplicateSuggestion_pair_live_key" ON "DeviceDuplicateSuggestion"\("olderEndpointId", "newerEndpointId"\)\s+WHERE "state" IN \('open', 'dismissed', 'confirmed'\);/.test(m40));
check('dismissed is final always; confirmed goes back to open only with a new reopenedAt and its older computer no longer retired',
  /IF OLD\."state" IN \('dismissed', 'confirmed'\) AND NEW\."state" IS DISTINCT FROM OLD\."state" THEN\s+IF OLD\."state" = 'confirmed' AND NEW\."state" = 'open'\s+AND NEW\."reopenedAt" IS NOT NULL AND NEW\."reopenedAt" IS DISTINCT FROM OLD\."reopenedAt"\s+AND EXISTS \(SELECT 1 FROM "Endpoint" e WHERE e\."id" = OLD\."olderEndpointId" AND e\."status" <> 'ARCHIVED'\) THEN\s+RETURN NEW;\s+END IF;\s+RAISE EXCEPTION/.test(m40));
check('0237 updates and deletes no row', !/^\s*(UPDATE|DELETE|TRUNCATE)\b/im.test(m40.replace(/--.*$/gm, '')));

console.log('\nMigration 0230');
const mig = read('apps/api/prisma/migrations/0230_device_lineage/migration.sql');
check('closed basis and state; a pair is two different computers; a decision has a time', /CHECK \("basis" IN \('serial'\)\)/.test(mig) && /CHECK \("state" IN \('open', 'dismissed', 'confirmed', 'cleared'\)\)/.test(mig)
  && /CHECK \("olderEndpointId" <> "newerEndpointId"\)/.test(mig) && /CHECK \(\("state" IN \('dismissed', 'confirmed'\)\) = \("decidedAt" IS NOT NULL\)\)/.test(mig));
check('the link only on a computer retired as replaced, never itself', /CHECK \("replacedById" IS NULL OR \("replacedById" <> "id" AND "status" = 'ARCHIVED' AND "retiredReason" = 'replaced'\)\)/.test(mig));
check('the retirement trigger clears the link when the computer is no longer retired as replaced', /IF NEW\."retiredReason" IS DISTINCT FROM 'replaced' THEN\s+NEW\."replacedById" := NULL;/.test(mig) && /BEFORE INSERT OR UPDATE OF "status", "retiredAt", "retiredReason", "replacedById" ON "Endpoint"/.test(mig));
check('a suggestion is refused unless both computers are in its customer', /e\."customerId" = NEW\."customerId"\) <> 2 THEN\s+RAISE EXCEPTION/.test(mig) && /CREATE TRIGGER device_duplicate_same_customer\s+BEFORE INSERT OR UPDATE OF "customerId", "olderEndpointId", "newerEndpointId"/.test(mig));
check('a dismissed or confirmed suggestion keeps its state', /IF OLD\."state" IN \('dismissed', 'confirmed'\) AND NEW\."state" IS DISTINCT FROM OLD\."state" THEN\s+RAISE EXCEPTION/.test(mig));
check('the migration updates and deletes no row', !/^\s*(UPDATE|DELETE|TRUNCATE)\b/im.test(mig.replace(/--.*$/gm, '')));

console.log('\nRe-enrolment');
const enr = strip(read('apps/api/src/enrollment/enrollment.service.ts'));
check('a token minted for this computer re-enrols it on the same id and records agent/reenrolled, never a secret or an ID',
  /const reenrolled = !!endpoint && !!record\.endpointId && !adoptedEndpointId;/.test(enr) && /category: 'agent', change: 'reenrolled', subject,/.test(enr)
    && !/agentSecret[^H]*?,\s*(before|after):/.test(enr.slice(enr.indexOf("change: 'reenrolled'") - 400, enr.indexOf("change: 'reenrolled'") + 300)) && /\.\.\.\(reenrolled \? \{ reenrolled: true \} : \{\}\)/.test(enr));

console.log('\nThe web');
const web = read('apps/web/components/endpoints/duplicates.tsx');
check('confirm and dismiss ask with useConfirm, never window.confirm', /const ask = useConfirm\(\);/.test(web) && !/window\.confirm/.test(web) && (web.match(/await ask\(\{/g) ?? []).length === 2);
check('confirm is drawn for computers:remove, dismiss for computers:edit', /const mayConfirm = can\(CAP\.COMPUTERS_REMOVE\);/.test(web) && /const mayDismiss = can\(CAP\.COMPUTERS_EDIT\);/.test(web));
check('0.291: the basis is named in words, and a reopened suggestion says so', /entra_device_id: 'Entra device ID', mdm_enrollment_id: 'MDM enrolment ID'/.test(web) && /Both report \{DUPLICATE_BASIS_LABEL\[s\.basis\]\}/.test(web) && /the device retired as replaced was restored, so decide again/.test(web));
check('the device page shows "Possible duplicate of"', /Possible duplicate of <Link/.test(web) && /<DuplicateNotice endpointId=\{endpointId\} \/>/.test(read('apps/web/components/endpoints/workspace/overview-tab.tsx')));

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }

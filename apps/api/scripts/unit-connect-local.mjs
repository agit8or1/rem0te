#!/usr/bin/env node
// Agit8or Connect items that are local to this host, unit tests (0.287, §294, R11), against dist/ (run
// `npx nest build` first): recorded directory conflicts (never resolved by themselves; only the name; never a
// credential field), asset-link suggestions (a strong identifier always, never a hostname, address or MAC alone,
// a disagreeing strong identifier refuses), the states only a person moves, the 90-day rotation reminder and
// the scheduled attempt, the kill switch's reason, and the source rules: the kill switch is checked on the one
// outbound choke point and every inbound route that names a connection, and the migration's database guards.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const L = require(join(dist, 'connect', 'connect-local-policy.js'));
const P = require(join(dist, 'connect', 'connect-protocol.js'));
const src = (f) => readFileSync(join(here, '..', 'src', 'connect', f), 'utf8');
const mig = readFileSync(join(here, '..', 'prisma', 'migrations', '0234_connect_local_completion', 'migration.sql'), 'utf8');

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const J = JSON.stringify;
const day = 86400_000;

section('Conflicts: only the contract\'s field, a person\'s two choices, never by themselves');
check(J(L.CONFLICT_FIELDS) === '["name"]' && Object.isFrozen(L.CONFLICT_FIELDS), 'the only field is the name (customer-directory/1 carries id and name)');
check(L.conflictField('name') === 'name' && ['password', 'token', 'secret', 'apiKey', 'lapsPassword', 'escrow', 'email', ''].every((f) => L.conflictField(f) === null), 'any other field, and every credential-shaped one, is refused');
check([...L.CONFLICT_FIELDS, ...L.ASSET_STRONG_BASIS, ...L.ASSET_WEAK_BASIS].every((f) => !L.CREDENTIAL_WORD.test(f)), 'no conflict field or asset basis word names a credential');
check(['password', 'passphrase', 'client_secret', 'access_token', 'private_key', 'api-key', 'laps', 'escrow', 'session_password', 'otp'].every((f) => L.CREDENTIAL_WORD.test(f)), 'the credential word catches the owner\'s list');
check(L.resolutionOf('take_remote') === 'take_remote' && L.resolutionOf('source') === 'take_remote' && L.resolutionOf('keep_local') === 'keep_local' && [undefined, '', 'auto', 'merge', 'newest'].every((v) => L.resolutionOf(v) === null),
  'two resolutions (K3\'s `source` is take_remote); there is no automatic, newest-wins or merge');
check(L.conflictValue('é'.repeat(250)).length === 200 && L.conflictValue(null) === null, 'a stored value never exceeds the contract\'s 200 characters');
const R = (id, state, review) => ({ remoteId: id, state, review });
let plan = L.reconcileConflicts([], [R('a', 'conflict', 'r1'), R('b', 'unchanged', 'x'), R('c', 'rename', 'y')]);
check(J(plan.insert.map((x) => x.remoteId)) === '["a"]' && !plan.supersede.length && !plan.clear.length, 'a new conflict is recorded; renames and unchanged rows are not conflicts');
plan = L.reconcileConflicts([{ id: 'o1', remoteId: 'a', field: 'name', review: 'r1' }], [R('a', 'conflict', 'r1')]);
check(J(plan.touch) === '["o1"]' && !plan.insert.length, 'the same conflict seen again is touched, not duplicated');
plan = L.reconcileConflicts([{ id: 'o1', remoteId: 'a', field: 'name', review: 'r1' }], [R('a', 'conflict', 'r2')]);
check(J(plan.supersede) === '["o1"]' && plan.insert[0]?.review === 'r2', 'changed again on either side: the old record is superseded and the new one recorded (a resolution is never applied to a view it was not made on)');
plan = L.reconcileConflicts([{ id: 'o1', remoteId: 'a', field: 'name', review: 'r1' }], [R('a', 'unchanged', 'z')]);
check(J(plan.clear) === '["o1"]', 'no longer in conflict (someone made the names agree): cleared');
plan = L.reconcileConflicts([{ id: 'o1', remoteId: 'a', field: 'name', review: 'r1' }], []);
check(!plan.clear.length && !plan.supersede.length && !plan.insert.length, 'absent from the preview: nothing changes (absence is never a decision)');
check(!Object.keys(plan).some((k) => /resol/i.test(k)), 'reconciling records never resolves anything');

section('Asset links: a strong identifier, never a hostname, address or MAC alone');
const local = { endpointId: 'ep1', serialNumber: 'SN-ABC-123', managementId: 'mgmt-1', hostname: 'PC-01', ips: ['10.0.0.5'], macs: ['AA:BB:CC:00:11:22'] };
check(L.assetSuggestionBasis(local, { assetId: 'h1', hostname: 'pc-01' }) === null, 'the same hostname alone suggests nothing');
check(L.assetSuggestionBasis(local, { assetId: 'h1', ips: ['10.0.0.5'] }) === null, 'the same address alone suggests nothing');
check(L.assetSuggestionBasis(local, { assetId: 'h1', hostname: 'PC-01', ips: ['10.0.0.5'], macs: ['aa:bb:cc:00:11:22'] }) === null, 'hostname, address and MAC together still suggest nothing');
check(J(L.assetSuggestionBasis(local, { assetId: 'h1', serialNumber: 'sn-abc-123', hostname: 'pc-01' })) === '["serial","hostname"]', 'a matching serial suggests, with the hostname recorded beside it');
check(J(L.assetSuggestionBasis(local, { assetId: 'h1', endpointRef: 'ep1' })) === '["endpoint_ref"]', 'the hub naming this computer\'s own id suggests');
check(L.assetSuggestionBasis(local, { assetId: 'h1', serialNumber: 'OTHER-999', hostname: 'PC-01', ips: ['10.0.0.5'] }) === null, 'a disagreeing serial refuses, whatever else matches');
check(L.assetSuggestionBasis(local, { assetId: 'h1', endpointRef: 'ep2', serialNumber: 'SN-ABC-123' }) === null, 'the hub naming another computer\'s id refuses');
check(['To be filled by O.E.M.', 'System Serial Number', '0000000', 'N/A', 'Default string'].every((s) => L.assetSuggestionBasis({ endpointId: 'e', serialNumber: s }, { assetId: 'h', serialNumber: s }) === null), 'placeholder serials identify nothing');
check(L.basisAcceptable(['serial', 'hostname']) && !L.basisAcceptable(['hostname']) && !L.basisAcceptable(['hostname', 'ip', 'mac']) && !L.basisAcceptable([]) && !L.basisAcceptable(['serial', 'password']), 'the service\'s basis rule is the database\'s');
check(L.assetTransition('suggested', 'confirm') === 'confirmed' && L.assetTransition('suggested', 'dismiss') === 'dismissed' && L.assetTransition('confirmed', 'unlink') === 'unlinked'
  && L.assetTransition('dismissed', 'confirm') === null && L.assetTransition('unlinked', 'confirm') === null && L.assetTransition('confirmed', 'confirm') === null, 'only a person moves a row, along suggested → confirmed or dismissed, confirmed → unlinked; a dismissal is final');

section('Scheduled rotation: a reminder per cycle, an attempt a day, through the one path');
const now = new Date('2026-12-24T12:00:00Z');
check(L.rotationState(null, now) === 'unscheduled' && L.rotationState(new Date(now.getTime() + 30 * day), now) === 'ok' && L.rotationState(new Date(now.getTime() + 10 * day), now) === 'due_soon' && L.rotationState(new Date(now.getTime() - 1), now) === 'overdue', 'ok, due within 14 days, overdue');
const cA = { state: 'active', nextRotationAt: new Date(now.getTime() + 10 * day), rotationRemindedAt: null };
check(L.reminderDue(cA, now) && !L.reminderDue({ ...cA, rotationRemindedAt: new Date(now.getTime() - day) }, now), 'a reminder is due once in a cycle');
check(L.reminderDue({ ...cA, rotationRemindedAt: new Date(now.getTime() - 100 * day) }, now), 'a reminder from the previous cycle does not count');
check(!L.reminderDue({ ...cA, state: 'suspended' }, now) && !L.reminderDue({ ...cA, nextRotationAt: new Date(now.getTime() + 30 * day) }, now), 'none for a paused connection, or before the window');
const cR = { state: 'active', autoRotate: true, nextRotationAt: new Date(now.getTime() - 1000), rotationAttemptAt: null };
check(L.autoRotationDue(cR, now) && !L.autoRotationDue({ ...cR, autoRotate: false }, now) && !L.autoRotationDue({ ...cR, state: 'suspended' }, now) && !L.autoRotationDue({ ...cR, nextRotationAt: new Date(now.getTime() + 1000) }, now),
  'automatic rotation: active, switched on, past its date');
check(!L.autoRotationDue({ ...cR, rotationAttemptAt: new Date(now.getTime() + 3600_000) }, now) && L.ROTATION_RETRY_MS === 86400_000, 'a failed attempt waits a day');
const svc = src('connect.service.ts');
const rk = svc.slice(svc.indexOf('async rotateKeys('), svc.indexOf('async rotationDue('));
const rd = svc.slice(svc.indexOf('async rotationDue('), svc.indexOf('async setAutoRotate('));
check(/await this\.rotateKeys\(c, actor\.userId, false\);/.test(svc) && /await this\.rotateKeys\(fresh, null, true\);/.test(rd) && /await this\.peerToken\(c, staged\);/.test(rk),
  'the button and the schedule use the same rotateKeys: stage, prove with the peer, promote');
check(/if \(!autoRotationDue\(c, now\) \|\| await this\.kill\.engaged\(c\.tenantId\)\) return out;/.test(rd) && /rotationAttemptAt: new Date\(now\.getTime\(\) \+ ROTATION_RETRY_MS\)/.test(rd),
  'never while the kill switch is engaged; claimed by compare-and-set, a day apart');
check(/await this\.connect\.rotationDue\(c\);/.test(src('connect-sync.service.ts')), 'run by the existing sync worker, not a new scheduler');

section('The kill switch');
check(L.killReason(undefined) === null && L.killReason('') === null && L.killReason('  incident 42  ') === 'incident 42' && L.killReason('x'.repeat(201)) === undefined && L.killReason('a\u0007b') === undefined && L.killReason(5) === undefined, 'an optional plain reason of at most 200 characters');
check(P.ERROR_NEXT.kill_switch?.next === 'release_kill_switch' && /Nothing was sent/.test(P.ERROR_NEXT.kill_switch.message) && /nothing was deleted/.test(P.ERROR_NEXT.kill_switch.message), 'the console words it: nothing sent, nothing deleted, how to release');
const req = svc.slice(svc.indexOf('private async request('), svc.indexOf('private static parse('));
check(/await this\.kill\.assertReleasedFor\(c\.id\);\s*return this\.store\.transport\(c\.id\)\.request\(/.test(req), 'the one outbound choke point refuses while engaged, before the transport');
const inb = src('connect-inbound.service.ts');
check((inb.match(/await this\.connect\.kill\.assertReleased\(/g) ?? []).length === 7, 'every inbound route that names a connection checks it: pairing, pairing status, Quick Connect exchange, token, resources, JWKS, events');
const sy = src('connect-sync.service.ts');
check(/if \(await this\.connect\.kill\.engaged\(c\.tenantId\)\) continue;/.test(sy) && /if \(await this\.connect\.kill\.engaged\(tenantId\)\) return \{ kind: 'stop', code: 'kill_switch' \};/.test(sy), 'the worker claims nothing while engaged, and a send claimed before it is given back unspent');
const ks = src('connect-kill-switch.service.ts');
check(!/deleteMany|\.delete\(|cancelConnection|status: 'revoked'/.test(ks), 'engaging or releasing deletes, cancels and revokes nothing');

section('The database');
check(/CHECK \("field" IN \('name'\)\)/.test(mig) && /CHECK \("profile" = 'customer-directory\/1'\)/.test(mig), 'a conflict row can only be about the name of a customer-directory/1 link');
check(/CHECK \(\("status" = 'resolved'\) = \("resolution" IS NOT NULL AND "resolvedById" IS NOT NULL AND "resolvedAt" IS NOT NULL\)\)/.test(mig), 'resolved only with a person, a side and a time; nothing else carries a resolution');
check(/CHECK \("basis" && ARRAY\['serial', 'endpoint_ref', 'management_id'\]::TEXT\[\]\)/.test(mig) && /CHECK \("status" = 'suggested' OR \("decidedById" IS NOT NULL AND "decidedAt" IS NOT NULL\)\)/.test(mig),
  'an asset link always has a strong identifier, and every decided state a person');
check(/CREATE TRIGGER connect_asset_link_scope/.test(mig) && /CREATE UNIQUE INDEX "ConnectAssetLink_confirmed_endpoint_key"[^;]*WHERE "status" = 'confirmed'/.test(mig), 'scoped to a linked business; one confirmed link per computer and per asset');
check(/CHECK \(NOT "engaged" OR \("engagedAt" IS NOT NULL AND "engagedById" IS NOT NULL\)\)/.test(mig), 'the kill switch is engaged only by a person');
check(!/password|secret|token|privateKey|escrow/i.test(mig.replace(/--.*$/gm, '')), 'no column of the migration is a credential');
check(!/\bDELETE\b|\bDROP\b|UPDATE "(?!ConnectAssetLink)/.test(mig.replace(/--.*$/gm, '').replace(/ON DELETE (CASCADE|SET NULL)|BEFORE INSERT OR UPDATE|BEFORE UPDATE|ON UPDATE CASCADE/g, '')), 'additive: no DELETE, DROP or UPDATE of existing rows');

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);

#!/usr/bin/env node
// Disk cleanup and P25's gated actions (0.293, §300), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-actions-r8.mjs
//
// windows.disk.cleanup@1's closed parameters (the same rule as the agent's
// DiskCleanupCategories), and the gate: with no gate passed the proposable
// set is 0.280's (the Spooler start only); with P25's actions_r8_v1 passed it
// is that plus the six gated actions, and action_schemas describes exactly
// those. The gate itself (P19's double opt-in) is proposed-features.ts: off
// unless this server's switch names it AND the peer lists it. No database,
// no network.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, existsSync } from 'node:fs';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const ROOT = join(here, '..', '..', '..');
const CAT = require(join(dist, 'actions', 'catalog.js'));
const PF = require(join(dist, 'integration', 'proposed-features.js'));
const AS = require(join(dist, 'integration', 'action-schemas.js'));
const K = require(join(dist, 'integration', 'contract.js'));
const { canonicalJson } = require(join(dist, 'integration', 'crypto.js'));

let pass = 0, fail = 0;
const t = (name, fn) => { try { fn(); pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } catch (e) { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${e.message}`); } };

const GATED = ['windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.disk.cleanup@1', 'linux.services.restart@1', 'linux.reboot@1'];

console.log('\nwindows.disk.cleanup@1: closed parameters');
t('the entry: high risk anywhere, one computer, direct, not offered without the gate, repeat-safe, no rollback, after the application-control actions', () => {
  const a = CAT.DISK_CLEANUP;
  assert.equal(CAT.catalogEntry('windows.disk.cleanup', 1), a);
  assert.equal(CAT.CATALOG[CAT.CATALOG.indexOf(CAT.APPLOCKER_ENFORCE) + 1], a);
  assert.equal(a.risk([{ deviceClass: 'WORKSTATION' }]), 'high');
  assert.equal(a.maxTargets, 1); assert.equal(a.direct, true); assert.equal(a.integration, false); assert.equal(a.peerGate, 'actions_r8_v1');
  assert.equal(a.repeat.safe, true); assert.equal(a.rollback.kind, 'none'); assert.equal(a.platform, undefined);
  assert.deepEqual([...CAT.DISK_CLEANUP_CATEGORIES], ['temp', 'windows_update_cache', 'recycle_bin', 'delivery_optimization']);
});
t('one to four categories, each once, in the listed order; nothing else', () => {
  const ok = (c) => CAT.DISK_CLEANUP.params.safeParse(c).success;
  for (const c of [{ categories: ['temp'] }, { categories: ['temp', 'windows_update_cache', 'recycle_bin', 'delivery_optimization'] }, { categories: ['recycle_bin', 'delivery_optimization'] }]) assert.ok(ok(c), JSON.stringify(c));
  for (const c of [{}, { categories: [] }, { categories: 'temp' }, { categories: ['Temp'] }, { categories: ['temp', 'temp'] }, { categories: ['recycle_bin', 'temp'] },
    { categories: ['documents'] }, { categories: ['temp'], path: 'C:\\' }, { categories: ['temp'], olderThanDays: 0 }, { categories: [1] }]) assert.ok(!ok(c), JSON.stringify(c));
});

console.log('\nThe gate (P25 behind P19)');
t('actions_r8_v1 is a proposed feature, off unless the switch names it, and then only if the peer lists it', () => {
  assert.ok(PF.PROPOSED_FEATURES.includes('actions_r8_v1'));
  const doc = { features: ['actions_r8_v1'] };
  assert.equal(PF.proposedFeatureActive('actions_r8_v1', doc, {}), false);
  assert.equal(PF.proposedFeatureActive('actions_r8_v1', doc, { CLIENTST0R_PROPOSED_FEATURES: 'device_identity_v1' }), false);
  assert.equal(PF.proposedFeatureActive('actions_r8_v1', { features: ['something_else'] }, { CLIENTST0R_PROPOSED_FEATURES: 'actions_r8_v1' }), false);
  assert.equal(PF.proposedFeatureActive('actions_r8_v1', null, { CLIENTST0R_PROPOSED_FEATURES: 'actions_r8_v1' }), false);
  assert.equal(PF.proposedFeatureActive('actions_r8_v1', doc, { CLIENTST0R_PROPOSED_FEATURES: 'actions_r8_v1' }), true);
  assert.equal(K.ACTIONS_R8_FEATURE, 'actions_r8_v1');
});
t('with no gate the proposable set is 0.280\'s; with the gate it is that and exactly the six, in catalog order', () => {
  assert.deepEqual(CAT.peerProposableIds(), ['windows.service.start@1']);
  assert.deepEqual(CAT.peerProposableIds([]), ['windows.service.start@1']);
  assert.deepEqual(CAT.peerProposableIds(['actions_r8_v1']), ['windows.service.start@1', ...GATED]);
  assert.deepEqual(CAT.peerProposableIds(['something_else']), ['windows.service.start@1']);
  for (const a of CAT.CATALOG) {
    assert.equal(CAT.peerProposable(a), a.integration && a.direct, a.id);
    if (a.peerGate) assert.equal(a.integration, false, `${a.id}: a gated action is not integration-allowed on its own`);
  }
  assert.deepEqual(CAT.CATALOG.filter((a) => a.peerGate).map((a) => `${a.id}@${a.version}`), GATED);
  assert.ok(!CAT.peerProposableIds(['actions_r8_v1']).includes('windows.update.install@1'), 'update install stays a patch deployment (§15)');
  assert.ok(!CAT.peerProposableIds(['actions_r8_v1']).some((k) => /script|software|agent\.remove|logs\.collect|pve/.test(k)));
});
t('the two Linux gated actions are not direct: the proposal service routes them to their own workflow, never the Request path', () => {
  for (const id of ['linux.services.restart', 'linux.reboot']) { const a = CAT.catalogEntry(id, 1); assert.equal(a.direct, false); assert.equal(a.platform, 'linux'); }
  const svc = readFileSync(join(ROOT, 'apps/api/src/integration/action-proposals.service.ts'), 'utf8');
  assert.ok(/if \(entry\.direct\) \{[\s\S]*?this\.actions\.request\([\s\S]*?\} else \{[\s\S]*?this\.ownWorkflow\(/.test(svc));
  assert.ok(/this\.linuxReboot\.requestRestart\(/.test(svc) && /this\.linuxReboot\.requestReboot\(/.test(svc));
});

console.log('\naction_schemas (P25)');
const schemas = AS.actionSchemas(['windows.service.start@1', ...GATED]);
t('one entry per proposable action, in order, each valid against the proposed schema', () => {
  assert.deepEqual(schemas.map((s) => `${s.id}@${s.version}`), ['windows.service.start@1', ...GATED]);
  for (const s of schemas) K.ActionSchemaEntry.parse(s);
  assert.ok(K.ActionSchemas.safeParse({ contract: 'ticket-rmm-v1', action_schemas: schemas }).success);
});
t('platforms, oldest agent, worst risk and its approvals, rollback and repeat', () => {
  const by = Object.fromEntries(schemas.map((s) => [s.id, s]));
  assert.deepEqual(by['windows.disk.cleanup'].platforms, ['windows']); assert.equal(by['windows.disk.cleanup'].min_agent, '0.293.0');
  assert.deepEqual(by['linux.reboot'].platforms, ['linux']); assert.equal(by['linux.reboot'].min_agent, '0.261.0');
  for (const s of schemas) { assert.equal(s.risk, 'high', s.id); assert.equal(s.approvals, 2, s.id); }
  assert.equal(by['windows.reboot.schedule'].rollback, 'manual'); assert.equal(by['windows.disk.cleanup'].rollback, 'none');
  assert.equal(by['windows.reboot.schedule'].repeat_safe, false); assert.equal(by['windows.disk.cleanup'].repeat_safe, true);
});
t('the parameter schemas are closed: disk cleanup enumerates its categories, the reboot proposal is only its basis', () => {
  const by = Object.fromEntries(schemas.map((s) => [s.id, s.params_schema]));
  const disk = by['windows.disk.cleanup'];
  assert.equal(disk.additionalProperties, false);
  assert.deepEqual(disk.properties.categories.items.enum, ['temp', 'windows_update_cache', 'recycle_bin', 'delivery_optimization']);
  assert.deepEqual(by['linux.reboot'].properties, { basis: { type: 'string', enum: ['required', 'authorized'] } });
  assert.equal(by['linux.reboot'].additionalProperties, false);
  assert.ok(!JSON.stringify(schemas).match(/"(path|command|script|url|args|cmd)"/i));
});
t('a stored plan matches its proposal: the reboot by basis, the restart by its units in any order, the rest exactly', () => {
  const R = CAT.LINUX_REBOOT, S = CAT.LINUX_SERVICES_RESTART, D = CAT.DISK_CLEANUP;
  assert.ok(AS.storedMatchesProposal(R, { basis: 'required', graceMinutes: 5, ignoreSessions: false, expectedKernel: null, requiredUnits: [] }, { basis: 'required' }, canonicalJson));
  assert.ok(!AS.storedMatchesProposal(R, { basis: 'required' }, { basis: 'authorized' }, canonicalJson));
  assert.ok(AS.storedMatchesProposal(S, { units: ['a.service', 'b.service'] }, { units: ['b.service', 'a.service'] }, canonicalJson));
  assert.ok(!AS.storedMatchesProposal(S, { units: ['a.service'] }, { units: ['a.service', 'b.service'] }, canonicalJson));
  assert.ok(AS.storedMatchesProposal(D, { categories: ['temp'] }, { categories: ['temp'] }, canonicalJson));
  assert.ok(!AS.storedMatchesProposal(D, { categories: ['temp'] }, { categories: ['temp', 'recycle_bin'] }, canonicalJson));
});

console.log('\nThe contract');
t('CONTRACT_REVISION stays 3; the revision 3 Capabilities refuses action_schemas, capabilities-r8 (proposed) accepts it', () => {
  assert.equal(K.CONTRACT_REVISION, 3);
  const base = {
    contract: 'ticket-rmm-v1', contract_revision: 3, rem0te_version: '0.293.0', audience: 'rem0te:lab', peer_id: 'p', organizations: [],
    features: { ticket_analysis: true, model_comparison: true, endpoint_evidence: ['inventory'], actions: ['windows.service.start@1', ...GATED], alerts: true },
    model_profiles: [], limits: { max_model_profiles: 3, max_job_ttl_seconds: 1, max_delegation_ttl_seconds: 1, max_request_bytes: 1 }, signing_keys: [],
  };
  assert.ok(K.Capabilities.safeParse(base).success);
  assert.ok(!K.Capabilities.safeParse({ ...base, action_schemas: schemas }).success);
  assert.ok(K.CapabilitiesR8.safeParse({ ...base, action_schemas: schemas }).success);
  assert.ok(!('capabilities-r8' in K.CONTRACT_SCHEMAS) && 'capabilities-r8' in K.PROPOSED_SCHEMAS);
  assert.ok(existsSync(join(ROOT, 'docs/contracts/ticket-rmm-v1/proposed/capabilities-r8.schema.json')));
  assert.ok(!existsSync(join(ROOT, 'docs/contracts/ticket-rmm-v1/capabilities-r8.schema.json')));
});

t('a list parameter is P25\'s request only: revision 3 refuses it, the gated request accepts it and refuses alert_id (not built)', () => {
  const b = { contract: 'ticket-rmm-v1', idempotency_key: 'k-12345678', organization_id: 'org-1', technician_id: 't-1', rem0te_endpoint_id: 'abc123', action: { id: 'windows.disk.cleanup', version: 1 }, params: { categories: ['temp', 'recycle_bin'] }, reason: 'low disk', origin: 'technician' };
  assert.ok(!K.ActionProposalRequest.safeParse(b).success);
  assert.ok(K.ActionProposalRequestGated.safeParse(b).success);
  assert.ok(!K.ActionProposalRequestGated.safeParse({ ...b, alert_id: 'a1' }).success);
  assert.ok(!K.ActionProposalRequestGated.safeParse({ ...b, params: { categories: Array(17).fill('temp') } }).success);
  assert.ok(!K.ActionProposalRequestGated.safeParse({ ...b, params: { categories: [{ x: 1 }] } }).success);
  assert.ok(!('action-proposal-request-gated' in K.CONTRACT_SCHEMAS));
});

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (fail) process.exit(1);

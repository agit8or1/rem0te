#!/usr/bin/env node
// Tests for PROPOSED revision 5 alert events (0.294, cs.revision5-events,
// cs.alert-evidence-peer, security-invariants §301), against dist:
//
//   node apps/api/scripts/unit-alert-r5.mjs                  check
//   node apps/api/scripts/unit-alert-r5.mjs --write-examples  rewrite the signed examples
//
// Pure: the gate (the switch, the peer's signed feature, its declared
// revision), the eleven kinds, the P26 mapping from 0.281's recorded evidence,
// and the signed examples under docs/contracts/ticket-rmm-v1/proposed/examples/,
// reproduced byte for byte with the TEST-ONLY keys (Ed25519 is deterministic).
// The database and the wire (own sequence, older peers see nothing, gap fill)
// are e2e-integration.mjs.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const root = join(here, '..', '..', '..');
delete process.env.CLIENTST0R_PROPOSED_FEATURES;
const R5 = require(join(dist, 'integration', 'revision5.js'));
const K = require(join(dist, 'integration', 'contract.js'));
const EV = require(join(dist, 'monitoring', 'evidence.js'));
const C = require(join(dist, 'integration', 'crypto.js'));
const AE = require(join(dist, 'monitoring', 'alert-events.service.js'));
const PF = require(join(dist, 'integration', 'proposed-features.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = (x) => JSON.stringify(x);
const ON = { CLIENTST0R_PROPOSED_FEATURES: 'alert_events_r5' };
const ELEVEN = ['AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING', 'BACKUP_STALE', 'BACKUP_FAILED', 'DISK_FORECAST', 'NETWORK_MONITOR', 'SECURITY_POLICY_DRIFT'];

// ── The kinds and the feature ───────────────────────────────────────────────
check('the eleven revision 5 kinds, in order', J(K.ALERT_KINDS_R5_ONLY) === J(ELEVEN), J(K.ALERT_KINDS_R5_ONLY));
check('none of them is a revision 3 kind', ELEVEN.every((k) => !K.Alert.shape.kind.options.includes(k)));
check('revision 3 still has its eight kinds', J(K.Alert.shape.kind.options) === J(['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'SITE_OUTAGE']));
check('CONTRACT_REVISION stays 3', K.CONTRACT_REVISION === 3);
check('alert_events_r5 is a proposed feature', PF.PROPOSED_FEATURES.includes('alert_events_r5'));
check('rem0te never advertises it itself', !J(K.PEER_CAPABILITIES ?? []).includes('alert_events_r5'));
check('DRILL_FAILED, RPO_EXCEEDED, CREDENTIAL_ROTATION and the drift group are not carried at all', ['DRILL_FAILED', 'RPO_EXCEEDED', 'CREDENTIAL_ROTATION', 'SECURITY_POLICY_DRIFT_GROUP'].every((k) => !R5.revision5Kind(k, ON)));

// ── The gate: switch AND signed feature AND declared revision ───────────────
{
  const full = { features: ['alert_events_r5'], contract_revision: 5 };
  check('switch absent: off', R5.revision5Active(full, {}) === false);
  check('switch empty: off', R5.revision5Active(full, { CLIENTST0R_PROPOSED_FEATURES: '' }) === false);
  check('switch names something else: off', R5.revision5Active(full, { CLIENTST0R_PROPOSED_FEATURES: 'device_identity_v1,on,*' }) === false);
  check('switch in another case: off', R5.revision5Active(full, { CLIENTST0R_PROPOSED_FEATURES: 'ALERT_EVENTS_R5' }) === false);
  check('switch on, feature listed, revision 5: on', R5.revision5Active(full, ON) === true);
  check('revision 6 also counts', R5.revision5Active({ ...full, contract_revision: 6 }, ON) === true);
  check('declares revision 4: off', R5.revision5Active({ ...full, contract_revision: 4 }, ON) === false);
  check('declares revision 3 with the feature listed: off', R5.revision5Active({ ...full, contract_revision: 3 }, ON) === false);
  check('declares no revision: off', R5.revision5Active({ features: ['alert_events_r5'] }, ON) === false);
  check('declares revision 5 without the feature: off', R5.revision5Active({ features: [], contract_revision: 5 }, ON) === false);
  check('a string "5" is not a declaration', R5.revision5Active({ ...full, contract_revision: '5' }, ON) === false);
  check('no document: off', R5.revision5Active(null, ON) === false);
  check('revision5Kind: a kind of the eleven, switched on', ELEVEN.every((k) => R5.revision5Kind(k, ON)) && ELEVEN.every((k) => !R5.revision5Kind(k, {})));
  check('revision5Kind: a revision 3 kind is never a revision 5 kind', !R5.revision5Kind('DISK_FREE', ON) && !R5.revision5Kind('OFFLINE', ON));
  // The peer's document keeps contract_revision through the parse (not stripped as an unknown key).
  const doc = K.PeerCapabilities.parse({ contract: 'ticket-rmm-v1', peer_id: 'p', inference_tasks: [], features: ['alert_events_r5'], contract_revision: 5, later_field: 1 });
  check('PeerCapabilities keeps contract_revision', doc.contract_revision === 5, J(doc));
  check('PeerCapabilities refuses a revision that is not a whole number', !K.PeerCapabilities.safeParse({ contract: 'ticket-rmm-v1', peer_id: 'p', inference_tasks: [], contract_revision: 5.5 }).success);
}

// ── P26's view: a mapping of the recorded evidence ──────────────────────────
const NOW = new Date(Date.UTC(2026, 11, 24, 9, 0, 0));
const ago = (ms) => new Date(NOW.getTime() - ms);
function row(kind, detail, over = {}) {
  return {
    id: 'ckalertr5example0000000001', ruleKey: 'drive-free', kind, severity: 'WARNING', state: 'OPEN', title: 'FRONTDESK-01: drive D: 6.0% free',
    endpointId: 'ckendpointexample00000001', endpoint: { name: 'FRONTDESK-01' }, site: { name: 'Main office' },
    firstSeenAt: ago(3_600_000), lastSeenAt: ago(600_000), occurrences: 3, resolvedAt: null, parentId: null, ticketId: null, ticketUrl: null,
    detail, suppressed: false, notifyFrom: ago(3_600_000), ...over,
  };
}
{
  const e = EV.evidence({ metric: 'volume.free_percent', value: 6, threshold: 10, unit: 'percent', subject: 'D:', observedAt: ago(1_800_000), source: 'inventory', now: ago(1_700_000) });
  const a = row('DRIVE_FREE', { evidence: e, free: 6 });
  const v = R5.toContractAlertR5(AE.toContractAlert(a), a, NOW);
  check('evidence: P26\'s five fields, nothing local', J(v.evidence) === J({ metric: 'volume.free_percent', value: 6, threshold: 10, unit: 'percent', subject: 'D:' }), J(v.evidence));
  check('observed_at is the reading\'s, not the alert\'s', v.observed_at === e.observed_at);
  check('freshness is computed now (inventory window 48 h: fresh)', v.freshness === 'fresh');
  check('freshness goes stale past the source window', R5.toContractAlertR5(AE.toContractAlert(a), a, new Date(NOW.getTime() + 3 * 86_400_000)).freshness === 'stale');
  check('no recovery while open', v.recovery === null);
  check('not held: maintenance { held: false, until: null }', J(v.maintenance) === J({ held: false, until: null }));
  check('the revision 3 fields are unchanged', v.alert_id === a.id && v.kind === 'DRIVE_FREE' && v.patch_summary === null && v.computer_name === 'FRONTDESK-01');
  const held = row('DRIVE_FREE', { evidence: e }, { suppressed: true, notifyFrom: new Date(NOW.getTime() + 3_600_000) });
  check('a maintenance hold says until when', J(R5.toContractAlertR5(AE.toContractAlert(held), held, NOW).maintenance) === J({ held: true, until: new Date(NOW.getTime() + 3_600_000).toISOString() }));
  const rc = EV.recovery({ by: 'monitor', now: NOW, observedAt: ago(60_000), value: 31, basis: 'reading' });
  const res = row('DRIVE_FREE', { evidence: e, recovery: rc }, { state: 'RESOLVED', resolvedAt: NOW });
  check('a resolve carries the recovery observation, without basis', J(R5.toContractAlertR5(AE.toContractAlert(res), res, NOW).recovery) === J({ observed_at: rc.observed_at, value: 31, by: 'monitor' }));
  const person = row('DRIVE_FREE', { evidence: e, recovery: EV.recovery({ by: 'person', now: NOW }) }, { state: 'RESOLVED', resolvedAt: NOW });
  check('a person\'s resolve is by: person, no reading', R5.toContractAlertR5(AE.toContractAlert(person), person, NOW).recovery.by === 'person' && R5.toContractAlertR5(AE.toContractAlert(person), person, NOW).recovery.value === null);
  const old = row('UPTIME_LONG', { days: 40 });
  const ov = R5.toContractAlertR5(AE.toContractAlert(old), old, NOW);
  check('no recorded evidence (raised before 0.281): evidence null, stale, observed_at = last seen', ov.evidence === null && ov.freshness === 'stale' && ov.observed_at === old.lastSeenAt.toISOString());
  const leak = row('SECURITY_POLICY_DRIFT', { evidence: EV.evidence({ metric: 'security_policy.compliant', value: 0, threshold: 1, unit: 'state', subject: 'password=hunter2 on 10.1.2.3', source: 'security_score', now: NOW }) });
  const lv = R5.toContractAlertR5(AE.toContractAlert(leak), leak, NOW);
  check('the subject still passes redactForPeer', !/hunter2|10\.1\.2\.3/.test(lv.evidence.subject), lv.evidence.subject);
  let threw = false;
  try { R5.toContractAlertR5(AE.toContractAlert(row('DRILL_FAILED', {})), row('DRILL_FAILED', {}), NOW); } catch { threw = true; }
  check('a kind outside revision 5 does not parse (never signed)', threw);
}

// ── Signed examples (TEST-ONLY keys), reproduced byte for byte ──────────────
{
  const keys = join(root, 'docs/contracts/ticket-rmm-v1/examples/keys');
  const priv = createPrivateKey(readFileSync(join(keys, 'rem0te-self.TEST-ONLY.pem'), 'utf8'));
  const pub = createPublicKey(readFileSync(join(keys, 'rem0te-self.pub.pem'), 'utf8'));
  const e = EV.evidence({ metric: 'volume.free_percent', value: 6, threshold: 10, unit: 'percent', subject: 'D:', observedAt: ago(1_800_000), source: 'inventory', now: ago(1_700_000) });
  const a = row('DRIVE_FREE', { evidence: e });
  const ev = {
    contract: 'ticket-rmm-v1', event_id: '6f0d6c1e-8a51-4c43-9d8e-2b7f3f0a9e51', sequence: 1, type: 'alert.raised', occurred_at: NOW.toISOString(),
    peer_id: 'clientst0r-example', organization_id: 'org-example-1', alert: R5.toContractAlertR5(AE.toContractAlert(a), a, NOW),
  };
  check('the example event is a valid alert-event-r5', K.AlertEventR5.safeParse(ev).success);
  const sig = { alg: 'Ed25519', kid: 'rem0te-example-1', sig: C.signEd25519(priv, C.alertEventSigningString(ev)) };
  check('it verifies with the published TEST-ONLY public key', C.verifyEd25519(pub, C.alertEventSigningString(ev), sig.sig));
  const file = join(root, 'docs/contracts/ticket-rmm-v1/proposed/examples/alert-event-r5.drive-free.json');
  const text = JSON.stringify({
    proposal: 'P13/P26 (INTEGRATION_COORDINATION.md §5B, §12H), revision 5. NOT AGREED: rem0te sends this only to a peer whose signed capabilities declare contract_revision 5 and list alert_events_r5, and only while CLIENTST0R_PROPOSED_FEATURES names it.',
    schema: 'alert-event-r5', envelope: 'alert_event', signed_as: 'rem0te-alert-event-v1',
    keys: '../../examples/keys/rem0te-self.pub.pem verifies it; the private half beside it is TEST-ONLY and protects nothing.',
    generated_by: 'apps/api/scripts/unit-alert-r5.mjs --write-examples',
    body: { alert_event: ev, signature: sig },
  }, null, 2) + '\n';
  if (process.argv.includes('--write-examples')) { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text); }
  let onDisk = '';
  try { onDisk = readFileSync(file, 'utf8'); } catch { /* missing */ }
  check('docs/contracts/ticket-rmm-v1/proposed/examples/alert-event-r5.drive-free.json is reproduced byte for byte', onDisk === text);
}

console.log(`unit-alert-r5: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

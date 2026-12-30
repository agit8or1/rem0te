#!/usr/bin/env node
// Tests for the PROPOSED R8 features (0.295, security-invariants §302), against dist:
//
//   node apps/api/scripts/unit-cs-r8.mjs                  check
//   node apps/api/scripts/unit-cs-r8.mjs --write-examples  rewrite the signed example
//
// Pure: P28's steps (which proposal.* types a plan passed through since the
// last one written, never one twice), P25's view an event carries, the event
// shape and its signed example (TEST-ONLY keys, reproduced byte for byte);
// P27's and P28's P19 gates (switch first); P27's schema. The database and
// the wire are e2e-integration.mjs (P27, P28) and e2e-connect-tickets.mjs (P31).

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
const PE = require(join(dist, 'integration', 'proposal-events.js'));
const TS = require(join(dist, 'integration', 'ticket-state.js'));
const K = require(join(dist, 'integration', 'contract.js'));
const C = require(join(dist, 'integration', 'crypto.js'));
const PF = require(join(dist, 'integration', 'proposed-features.js'));
const AP = require(join(dist, 'integration', 'action-proposals.service.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = (x) => JSON.stringify(x);
const NOW = new Date(Date.UTC(2026, 11, 24, 10, 0, 0));
const later = new Date(NOW.getTime() + 3_600_000), earlier = new Date(NOW.getTime() - 3_600_000);
const job = (status, over = {}) => ({ status, notBefore: earlier, recoveryVerification: null, recoveryCheckedAt: null, ...over });

// ── Features ────────────────────────────────────────────────────────────────
// 0.296 (stack-1238, pinned position moved, disclosed): R15b's two follow these two, so they are no longer last;
// the whole list is pinned in unit-security-audit-0189.mjs.
check('eleven proposed features, the two P27/P28 names right after alert_events_r5', J(PF.PROPOSED_FEATURES.slice(PF.PROPOSED_FEATURES.indexOf('alert_events_r5') + 1, PF.PROPOSED_FEATURES.indexOf('alert_events_r5') + 3)) === J(['ticket_state_v1', 'proposal_events_v1']) && PF.PROPOSED_FEATURES.length === 11);
check('rem0te never advertises them', !/ticket_state_v1|proposal_events_v1/.test(J(K.PEER_CAPABILITIES ?? [])));
check('CONTRACT_REVISION stays 3', K.CONTRACT_REVISION === 3);
for (const f of ['ticket_state_v1', 'proposal_events_v1']) {
  check(`${f}: off without the switch`, PF.proposedFeatureActive(f, { features: [f] }, {}) === false);
  check(`${f}: on with the switch and the peer's list`, PF.proposedFeatureActive(f, { features: [f] }, { CLIENTST0R_PROPOSED_FEATURES: f }) === true);
  check(`${f}: off when the peer does not list it`, PF.proposedFeatureActive(f, { features: [] }, { CLIENTST0R_PROPOSED_FEATURES: f }) === false);
}

// ── P28 steps ───────────────────────────────────────────────────────────────
{
  const S = (last, j) => J(PE.stepsAfter(last, j, NOW));
  check('first look at a waiting plan: awaiting_approval', S(null, job('AWAITING_APPROVAL')) === J(['awaiting_approval']));
  check('approved, window open: approved', S('awaiting_approval', job('APPROVED')) === J(['approved']));
  check('approved, window later: approved then scheduled', S('awaiting_approval', job('APPROVED', { notBefore: later })) === J(['approved', 'scheduled']));
  check('scheduled, then the window opens: nothing again', S('scheduled', job('APPROVED')) === J([]));
  check('scheduled, then dispatched', S('scheduled', job('DISPATCHED')) === J(['dispatched']));
  check('dispatched then succeeded', S('dispatched', job('SUCCEEDED')) === J(['succeeded']));
  check('first seen already succeeded: the whole path once', S(null, job('SUCCEEDED')) === J(['awaiting_approval', 'approved', 'dispatched', 'succeeded']));
  check('succeeded, verdict pending: nothing', S('succeeded', job('SUCCEEDED', { recoveryVerification: 'pending' })) === J([]));
  check('succeeded, verified by the monitor (final): verified', S('succeeded', job('SUCCEEDED', { recoveryVerification: 'verified', recoveryCheckedAt: NOW })) === J(['verified']));
  check('succeeded, unresolved (final): unresolved', S('succeeded', job('SUCCEEDED', { recoveryVerification: 'unresolved', recoveryCheckedAt: NOW })) === J(['unresolved']));
  check('succeeded, verification unavailable: no verified, no unresolved', S('succeeded', job('SUCCEEDED', { recoveryVerification: 'unavailable', recoveryCheckedAt: NOW })) === J([]));
  check('a verdict not yet final is never reported', S('succeeded', job('SUCCEEDED', { recoveryVerification: 'verified' })) === J([]));
  check('rejected', S('awaiting_approval', job('REJECTED')) === J(['rejected']));
  check('canceled', S('awaiting_approval', job('CANCELED')) === J(['canceled']));
  check('expired', S('awaiting_approval', job('EXPIRED')) === J(['expired']));
  check('refused by the computer is failed', S('dispatched', job('REFUSED_BY_ENDPOINT')) === J(['failed']));
  check('not executed', S('dispatched', job('NOT_EXECUTED')) === J(['not_executed']));
  check('unknown, then reconciled to succeeded: succeeded only', S('dispatched', job('UNKNOWN')) === J(['unknown']) && S('unknown', job('SUCCEEDED')) === J(['succeeded']));
  check('a final step writes nothing more', ['rejected', 'canceled', 'expired', 'failed', 'not_executed', 'verified', 'unresolved'].every((f) => S(f, job('SUCCEEDED', { recoveryVerification: 'verified', recoveryCheckedAt: NOW })) === '[]'));
  check('the same state twice is nothing', S('dispatched', job('DISPATCHED')) === J([]) && S('awaiting_approval', job('AWAITING_APPROVAL')) === J([]));
  check('every step is a P28 type', ['AWAITING_APPROVAL', 'APPROVED', 'REJECTED', 'CANCELED', 'EXPIRED', 'DISPATCHED', 'SUCCEEDED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'UNKNOWN']
    .every((st) => PE.stepsAfter(null, job(st, { recoveryVerification: 'verified', recoveryCheckedAt: NOW }), NOW).every((s) => K.PROPOSAL_EVENT_TYPES.includes(`proposal.${s}`))));
}

// ── P25 view and the signed example ─────────────────────────────────────────
const row = (over = {}) => ({
  id: '3f1c9a2b4d5e6f708192a3b4c5d6e7f8', customerId: 'ckcustomer0000000000000001', endpointId: 'ckendpointexample00000001', actionId: 'windows.service.restart', actionVersion: 1,
  params: { service: 'Spooler' }, reason: 'Spooler stopped', origin: 'technician', via: 'clientst0r', ticketRef: 'T-1001', status: 'SUCCEEDED', statusReason: null,
  risk: 'low', approvalsRequired: 1, customerSignoff: false, notBefore: earlier, notAfter: later, digest: 'a'.repeat(64), approvalUrl: 'https://rem0te.example.com/approve/x',
  outcome: 'succeeded', result: { observed: { service: 'running' } }, createdAt: earlier, updatedAt: NOW, integrationPeer: 'clientst0r-example', integrationKey: 'idem-example-0001',
  recoveryAlertId: 'ckalertexample00000000001', recoveryVerification: 'verified', recoveryCheckedAt: NOW, ...over,
});
{
  const r = row();
  const v = PE.proposalViewR8(AP.toProposal(r, r.integrationKey), r);
  check('the view is a valid action-proposal-r8', K.ActionProposalR8.safeParse(v).success);
  check('alert_id, scheduled_for and a final verification', v.alert_id === r.recoveryAlertId && v.scheduled_for === earlier.toISOString() && J(v.verification) === J({ state: 'verified', alert_id: r.recoveryAlertId, observed_at: NOW.toISOString() }));
  const w = row({ status: 'AWAITING_APPROVAL', recoveryVerification: null, recoveryCheckedAt: null, outcome: null, result: null });
  const wv = PE.proposalViewR8(AP.toProposal(w, w.integrationKey), w);
  check('a waiting plan has no scheduled_for and no verification', wv.scheduled_for === null && wv.verification === null);
  const p = row({ recoveryVerification: 'pending', recoveryCheckedAt: null });
  check('a pending verdict is not a verification', PE.proposalViewR8(AP.toProposal(p, p.integrationKey), p).verification === null);
  const keys = join(root, 'docs/contracts/ticket-rmm-v1/examples/keys');
  const priv = createPrivateKey(readFileSync(join(keys, 'rem0te-self.TEST-ONLY.pem'), 'utf8'));
  const pub = createPublicKey(readFileSync(join(keys, 'rem0te-self.pub.pem'), 'utf8'));
  const ev = PE.proposalEvent({ eventId: '0b8e2f5c-3d1a-4f6e-9b7c-1a2d3e4f5a6b', sequence: 5, step: 'verified', occurredAt: NOW, peerId: 'clientst0r-example', organizationId: 'org-example-1', jobId: r.id, proposal: v });
  check('the event is a valid proposal-event', K.ProposalEvent.safeParse(ev).success && ev.type === 'proposal.verified');
  const sig = { alg: 'Ed25519', kid: 'rem0te-example-1', sig: C.signEd25519(priv, C.eventSigningString(ev)) };
  check('signed rem0te-event-v1, it verifies with the TEST-ONLY public key', C.verifyEd25519(pub, C.eventSigningString(ev), sig.sig));
  check('the signed envelope is a valid signed-proposal-event', K.SignedProposalEvent.safeParse({ proposal_event: ev, signature: sig }).success);
  const file = join(root, 'docs/contracts/ticket-rmm-v1/proposed/examples/proposal-event.verified.json');
  const text = JSON.stringify({
    proposal: 'P28 (INTEGRATION_COORDINATION.md §12J, feature proposal_events_v1). NOT AGREED: rem0te writes this only for a peer whose signed capabilities list proposal_events_v1, and only while CLIENTST0R_PROPOSED_FEATURES names it.',
    schema: 'proposal-event', envelope: 'proposal_event', signed_as: 'rem0te-event-v1',
    keys: '../../examples/keys/rem0te-self.pub.pem verifies it; the private half beside it is TEST-ONLY and protects nothing.',
    generated_by: 'apps/api/scripts/unit-cs-r8.mjs --write-examples',
    body: { proposal_event: ev, signature: sig },
  }, null, 2) + '\n';
  if (process.argv.includes('--write-examples')) { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text); }
  let onDisk = '';
  try { onDisk = readFileSync(file, 'utf8'); } catch { /* missing */ }
  check('docs/contracts/ticket-rmm-v1/proposed/examples/proposal-event.verified.json is reproduced byte for byte', onDisk === text);
}

// ── P27 ─────────────────────────────────────────────────────────────────────
{
  const base = { contract: 'ticket-rmm-v1', organization_id: 'org-1', ticket_id: 'T-1', ticket_url: null };
  check('P27: the four states', J(TS.TICKET_STATES) === J(['open', 'acknowledged', 'resolved', 'closed']));
  check('P27: a state with its time parses', K.AlertTicketLinkR9.safeParse({ ...base, ticket_state: 'resolved', state_at: NOW.toISOString() }).success);
  check('P27: a state without its time does not', !K.AlertTicketLinkR9.safeParse({ ...base, ticket_state: 'resolved' }).success);
  check('P27: another word does not', !K.AlertTicketLinkR9.safeParse({ ...base, ticket_state: 'done', state_at: NOW.toISOString() }).success);
  check('P27: revision 3\'s link still refuses ticket_state (strict)', !K.AlertTicketLink.safeParse({ ...base, ticket_state: 'open', state_at: NOW.toISOString() }).success);
  check('P27: a state_at more than five minutes ahead is refused', TS.TICKET_STATE_FUTURE_SKEW_MS === 5 * 60_000);
}

console.log(`unit-cs-r8: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

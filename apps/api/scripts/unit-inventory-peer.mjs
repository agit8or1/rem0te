#!/usr/bin/env node
// 0.289 (§296, cs.billable-inventory-peer): rem0te's side of PROPOSED P24
// (signed inventory snapshots for ClientSt0r), without a database or a peer.
//
//   cd apps/api && npx nest build && node scripts/unit-inventory-peer.mjs
//
// What can be proved here:
//   - P19: `inventory_snapshots_v1` is a proposed feature, off unless this
//     server's switch names it AND the peer's signed capabilities list it;
//     rem0te never puts it in PEER_CAPABILITIES; CONTRACT_REVISION stays 3 and
//     no P24 schema is in CONTRACT_SCHEMAS;
//   - the peer form: every member parses against P24's proposed (strict)
//     member schema with exactly P24's keys and nothing else; the five
//     mappings (platform, enrolment, replaces, caption, version words) do
//     what peer-form.ts says; device-reported text is redacted;
//   - the peer digest is sha256 over ticket-rmm-v1's canonical JSON of the
//     members in id order: order-independent, re-computable from pages,
//     moved by any change; a pinned vector catches a silent mapping change;
//   - counts add up; rule_version fits P24's pattern;
//   - the event signs under its own prefix and verifies only as itself.
import { createRequire } from 'node:module';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const S = dist('inventory', 'inventory-snapshot.js');
const P = dist('inventory', 'peer-form.js');
const I = dist('common', 'inventory-state.js');
const K = dist('integration', 'contract.js');
const C = dist('integration', 'crypto.js');
const F = dist('integration', 'proposed-features.js');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(`${name}${detail ? ` — ${detail}` : ''}`); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);

section('P19: off by default, both switches, never advertised as a revision-3 capability');
{
  const FEAT = 'inventory_snapshots_v1';
  check('the feature constant is P24\'s name, and is a proposed feature', K.INVENTORY_SNAPSHOTS_FEATURE === FEAT && F.PROPOSED_FEATURES.includes(FEAT));
  check('the read scope is inventory:read and is not one of revision 3\'s delegation scopes', K.INVENTORY_READ_SCOPE === 'inventory:read' && !K.DELEGATION_SCOPES.includes('inventory:read'));
  const doc = { features: [FEAT] };
  check('off with no switch, whatever the peer lists', F.proposedFeatureActive(FEAT, doc, {}) === false);
  check('off with the switch naming something else', F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: 'security_findings_v1' }) === false);
  check('off with the switch on but the peer not listing it', F.proposedFeatureActive(FEAT, { features: ['security_findings_v1'] }, { CLIENTST0R_PROPOSED_FEATURES: FEAT }) === false);
  check('off with the switch on and no peer document', F.proposedFeatureActive(FEAT, null, { CLIENTST0R_PROPOSED_FEATURES: FEAT }) === false);
  check('off when the peer lists it only as an inference task', F.proposedFeatureActive(FEAT, { inference_tasks: [{ task: FEAT }] }, { CLIENTST0R_PROPOSED_FEATURES: FEAT }) === false);
  check('a near name is not the name', F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: 'inventory_snapshots_v2,inventory_snapshots' }) === false);
  check('on only with both', F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: ` security_findings_v1 , ${FEAT} ` }) === true);
  check('PEER_CAPABILITIES never names it', !K.PEER_CAPABILITIES.includes(FEAT));
  check('CONTRACT_REVISION stays 3', K.CONTRACT_REVISION === 3);
  const p24 = ['inventory-snapshot-list', 'inventory-snapshot-page', 'inventory-snapshot-event', 'signed-inventory-snapshot-event'];
  check('the four P24 schemas are proposed, none in CONTRACT_SCHEMAS', p24.every((n) => n in K.PROPOSED_SCHEMAS && !(n in K.CONTRACT_SCHEMAS)));
}

// ── Fixtures: stored members, as 0.285 makes them ───────────────────────────
const MIN = 60_000, DAY = 24 * 60 * MIN;
const now = Date.UTC(2026, 11, 24, 0, 5, 0);
const staleMs = I.inventoryStaleMs(14);
let n = 0;
const ep = (o = {}) => ({
  id: `c${String(++n).padStart(4, '0')}x`, siteId: 'site1', platform: 'Windows', status: 'ACTIVE', isOnline: true, lastSeenAt: new Date(now - 5 * MIN),
  createdAt: new Date(now - 90 * DAY), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.289.0', retiredAt: null, retiredReason: null,
  replacedById: null, billingExclusion: 'none', serialNumber: null, inventory: { osCaption: 'Microsoft Windows 11 Pro', osBuild: '22631.4602', serialNumber: 'SN1' },
  enrollment: { status: 'ACTIVE' }, ...o,
});
const MEMBER_KEYS = ['rem0te_endpoint_id', 'site_id', 'platform', 'os', 'device_class', 'agent', 'enrolment', 'connectivity', 'inventory_state', 'last_check_in_at',
  'retired_at', 'retired_reason', 'replaced_by', 'replaces', 'exclusion', 'serial_present'];

section('The peer form: P24\'s member, exactly, facts only');
{
  n = 0;
  const newer = ep();
  const rows = [
    newer,
    ep({ status: 'ARCHIVED', retiredAt: new Date(now - 3 * DAY), retiredReason: 'replaced', replacedById: newer.id, isOnline: false }),
    ep({ status: 'ARCHIVED', retiredAt: new Date(now - 2 * DAY), retiredReason: 'replaced', replacedById: newer.id, isOnline: false }),
    ep({ platform: null, inventory: null, agentVersion: null, updateChannel: null, enrollment: null, deviceClass: 'SERVER' }),
    ep({ platform: 'Linux', enrollment: { status: 'CLAIMED' } }),
    ep({ platform: 'macOS', enrollment: { status: 'PENDING' }, status: 'PENDING', isOnline: false, lastSeenAt: null }),
    ep({ enrollment: { status: 'REVOKED' } }),
    ep({ isOnline: false, lastSeenAt: new Date(now - 30 * DAY), billingExclusion: 'lab' }),
    ep({ inventory: { osCaption: 'Win\u0007dows 10.1.2.3 admin@example.com host-77', osBuild: 'build with spaces', serialNumber: null }, agentVersion: 'x'.repeat(40) }),
    ep({ platform: 'FreeBSD' }),
  ];
  const stored = S.membersOf(rows, staleMs, now);
  const peer = stored.map(P.peerMemberOf);
  const bad = peer.map((m) => K.InventorySnapshotMember.safeParse(m)).filter((r) => !r.success);
  check('every peer-form member parses against P24\'s proposed (strict) member schema', bad.length === 0, bad.map((r) => J(r.error.issues)).join(' | '));
  check('exactly P24\'s keys, in P24\'s order, nothing else', peer.every((m) => J(Object.keys(m)) === J(MEMBER_KEYS)));
  check('no hostname, address, user, serial, note, price or verdict key anywhere',
    peer.every((m) => !/hostname|ip_?address|user|serial"|"serial_number|note|price|eligib|rustdesk|password|secret/i.test(J(Object.keys(m))) && !('serial' in m)));
  const byId = Object.fromEntries(peer.map((m) => [m.rem0te_endpoint_id, m]));
  const [nw, old1, old2, unk, lin, mac, rev, stale, dirty, bsd] = rows.map((r) => byId[r.id]);
  check('platform: unknown (nothing reported) is P24\'s other; Windows, Linux, macOS as stored; another OS is other',
    unk.platform === 'other' && nw.platform === 'windows' && lin.platform === 'linux' && mac.platform === 'macos' && bsd.platform === 'other');
  check('enrolment: active, pending (claimed or pending), retired (retired or revoked); no enrolment record is active',
    nw.enrolment === 'active' && lin.enrolment === 'pending' && mac.enrolment === 'pending' && rev.enrolment === 'retired' && old1.enrolment === 'retired' && unk.enrolment === 'active', J([nw.enrolment, lin.enrolment, mac.enrolment, rev.enrolment, old1.enrolment, unk.enrolment]));
  check('replaces: P24 names one computer, the first in id order; each older one still says replaced_by itself',
    nw.replaces === [old1.rem0te_endpoint_id, old2.rem0te_endpoint_id].sort()[0] && old1.replaced_by === nw.rem0te_endpoint_id && old2.replaced_by === nw.rem0te_endpoint_id
      && stored.find((m) => m.rem0te_endpoint_id === nw.rem0te_endpoint_id).replaces.length === 2);
  check('a retired member keeps its reason and date; offline and stale stay apart; the exclusion is the closed value',
    old1.retired_reason === 'replaced' && old1.retired_at !== null && old1.inventory_state === 'retired' && stale.inventory_state === 'stale' && stale.exclusion === 'lab');
  check('device-reported caption: redacted (address, email), control characters dropped',
    !/10\.1\.2\.3|admin@example\.com/.test(dirty.os.caption ?? '') && !(dirty.os.caption ?? '').includes('\u0007') && /\[ip\]/.test(dirty.os.caption) && /\[email\]/.test(dirty.os.caption), J(dirty.os.caption));
  check('a build or version that is not a short version word is null; a good one is kept', dirty.os.build === null && dirty.agent.version === null && nw.os.build === '22631.4602' && nw.agent.version === '0.289.0');
  check('serial_present only, never the serial', nw.serial_present === true && !J(peer).includes('SN1'));
  const counts = P.peerCountsOf(peer);
  check('peer counts add up to the members, over P24\'s platforms only', counts.reduce((a, c) => a + c.count, 0) === peer.length && counts.every((c) => ['windows', 'macos', 'linux', 'other'].includes(c.platform)));
  const sum = K.InventorySnapshotSummary.safeParse({ snapshot_id: 'cmabc123', taken_at: new Date(now).toISOString(), trigger: 'daily', rule_version: P.peerRuleVersion(S.SNAPSHOT_RULE_VERSION), stale_after_days: 14, member_count: peer.length, counts, digest: P.peerDigestOf(peer) });
  check('a summary built from them parses (rule_version fits P24\'s pattern)', sum.success && P.peerRuleVersion(1) === '1.p24-1', sum.success ? '' : J(sum.error.issues));
  check('the proposed schemas refuse an extra field (strict): a hostname is never accepted', !K.InventorySnapshotMember.safeParse({ ...nw, hostname: 'PC-1' }).success && !K.InventorySnapshotSummary.safeParse({ ...sum.data, price: 1 }).success);
}

section('The peer digest: deterministic, re-computable, moved by any change');
{
  n = 0;
  const rows = Array.from({ length: 103 }, () => ep());
  const peer = S.membersOf(rows, staleMs, now).map(P.peerMemberOf);
  const d = P.peerDigestOf(peer);
  const manual = createHash('sha256').update(C.canonicalJson([...peer].sort((a, b) => (a.rem0te_endpoint_id < b.rem0te_endpoint_id ? -1 : 1))), 'utf8').digest('hex');
  check('sha256 over ticket-rmm-v1\'s canonical JSON of the members in id order', d === manual && /^[a-f0-9]{64}$/.test(d));
  check('order-independent: reversed and shuffled input give the same digest', P.peerDigestOf([...peer].reverse()) === d);
  const pages = [peer.slice(0, 40), peer.slice(40, 80), peer.slice(80)];
  check('re-computed from three pages concatenated: the same digest (what a reader does)', P.peerDigestOf(pages.flat()) === d);
  check('103 active, none excluded: a reader counting active and not excluded gets 103', peer.filter((m) => m.inventory_state === 'active' && m.exclusion === 'none').length === 103);
  const moved = peer.map((m, i) => (i === 50 ? { ...m, exclusion: 'spare' } : m));
  check('one member\'s exclusion changed: the digest moves', P.peerDigestOf(moved) !== d);
  check('one member dropped: the digest moves', P.peerDigestOf(peer.slice(1)) !== d);
  // replay over stored rows: memberRow → memberFromRow → peer form, the path the API serves
  const replayed = S.membersOf(rows, staleMs, now).map((m, i) => S.memberFromRow(S.memberRow('snap', i, m))).map(P.peerMemberOf);
  check('stored rows read back give the same peer digest (what the API serves equals what take() wrote)', P.peerDigestOf(replayed) === d);
  const pf = P.peerFormOf(S.membersOf(rows, staleMs, now));
  check('peerFormOf (take()) agrees with the parts', pf.digest === d && J(pf.counts) === J(P.peerCountsOf(peer)));
}

section('A pinned vector: a mapping change cannot pass silently');
{
  const m = {
    rem0te_endpoint_id: 'cvector0001', site_id: 'site9', platform: 'unknown', os: { caption: 'Microsoft Windows Server 2022 Standard', build: '20348.2849' },
    device_class: 'server', agent: { type: 'signed', version: '0.289.0' }, enrolment: 'none', connectivity: 'offline', inventory_state: 'retired',
    last_check_in_at: '2026-12-01T10:00:00.000Z', retired_at: '2026-12-02T10:00:00.000Z', retired_reason: 'decommissioned', replaced_by: null,
    replaces: ['cvector0003', 'cvector0002'], exclusion: 'customer_owned_unmanaged', serial_present: false,
  };
  const p = P.peerMemberOf(m);
  const canon = C.canonicalJson([p]);
  const expect = '[{"agent":{"type":"signed","version":"0.289.0"},"connectivity":"offline","device_class":"server","enrolment":"retired","exclusion":"customer_owned_unmanaged","inventory_state":"retired","last_check_in_at":"2026-12-01T10:00:00.000Z","os":{"build":"20348.2849","caption":"Microsoft Windows Server 2022 Standard"},"platform":"other","rem0te_endpoint_id":"cvector0001","replaced_by":null,"replaces":"cvector0002","retired_at":"2026-12-02T10:00:00.000Z","retired_reason":"decommissioned","serial_present":false,"site_id":"site9"}]';
  check('the canonical peer form of a fixed member is exactly the pinned bytes', canon === expect, canon);
  check('and its digest is sha256 of them', P.peerDigestOf([p]) === createHash('sha256').update(expect, 'utf8').digest('hex'));
  check('PEER_FORM_VERSION is p24-1 (a change to the mapping moves it)', P.PEER_FORM_VERSION === 'p24-1');
}

section('The event: its own signing prefix, verifies only as itself');
{
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const summary = { snapshot_id: 'cmabc123', taken_at: '2026-12-24T00:00:00.000Z', trigger: 'daily', rule_version: '1.p24-1', stale_after_days: 14, member_count: 0, counts: [], digest: 'a'.repeat(64) };
  const ev = { contract: 'ticket-rmm-v1', event_id: '6f1c3b8e-9a4d-5c2e-8f7a-1b2c3d4e5f60', sequence: 1, type: 'inventory.snapshot_taken', occurred_at: summary.taken_at, peer_id: 'clientst0r', organization_id: 'org-1', snapshot: summary };
  check('the event parses against P24\'s proposed event schema', K.InventorySnapshotEvent.safeParse(ev).success);
  const s = C.inventoryEventSigningString(ev);
  check('signed under rem0te-inventory-event-v1\\n then the canonical JSON', s === `rem0te-inventory-event-v1\n${C.canonicalJson(ev)}`);
  const sig = C.signEd25519(privateKey, s);
  check('it verifies as an inventory event', C.verifyEd25519(publicKey, C.inventoryEventSigningString(ev), sig));
  check('and never as a job, alert, ticket-request or security event (domain separation)',
    ![C.eventSigningString(ev), C.alertEventSigningString(ev), C.ticketRequestSigningString(ev), C.securityEventSigningString(ev)].some((x) => C.verifyEd25519(publicKey, x, sig)));
  check('the signed envelope parses ({inventory_event, signature})', K.SignedInventorySnapshotEvent.safeParse({ inventory_event: ev, signature: { alg: 'Ed25519', kid: 'k1', sig } }).success);
  const resp = Buffer.from('{"a":1}');
  const rs = C.signEd25519(privateKey, C.responseSigningString('nonce-123456789012', C.sha256Hex(resp)));
  check('a response signature binds the nonce: another nonce does not verify', C.verifyEd25519(publicKey, C.responseSigningString('nonce-123456789012', C.sha256Hex(resp)), rs)
    && !C.verifyEd25519(publicKey, C.responseSigningString('nonce-other-0000000', C.sha256Hex(resp)), rs));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

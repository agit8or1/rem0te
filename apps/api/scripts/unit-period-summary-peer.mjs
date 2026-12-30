#!/usr/bin/env node
// 0.296 (§303, cs.period-summary-peer, cs.summary-assets-peer): rem0te's side
// of PROPOSED P32 (period summaries and device change history) and P33
// (hardware, warranty, backup and protection in the P10 summary), without a
// database or a peer.
//
//   cd apps/api && npx nest build && node scripts/unit-period-summary-peer.mjs
//
// What can be proved here:
//   - P19: both names are proposed features, off unless this server's switch
//     names one AND the peer's signed capabilities list it; rem0te never puts
//     either in PEER_CAPABILITIES; CONTRACT_REVISION stays 3 and neither
//     schema is in CONTRACT_SCHEMAS; reports:read is not a revision-3 scope;
//   - the figures: a local figure keeps its numbers in P32's shape, a figure
//     the reader may not see carries none; device_counts is read from a
//     snapshot's stored counts, and with no snapshot is 0% complete, never 0;
//     the whole summary parses against the proposed (strict) schema;
//   - the change history: each stored category and change maps to P32's
//     closed values; the values that name a computer (hostname, console name,
//     serial, domain, a duplicate's other computer, a re-enrolment's
//     hostnames) are withheld; addresses are redacted; unknown categories are
//     dropped; a page parses against the proposed schema;
//   - P33: each group parses against the proposed summary schema; no restore
//     claim is carried; unknown words become unknown, never pass.
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const K = dist('integration', 'contract.js');
const F = dist('integration', 'proposed-features.js');
const P = dist('integration', 'period-summary-peer.js');
const S = dist('reports', 'period-summary.js');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(`${name}${detail ? ` — ${detail}` : ''}`); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const issues = (r) => J(r.error?.issues?.slice(0, 3));

section('P19: off by default, both switches, never a revision-3 capability');
for (const FEAT of ['period_summary_v1', 'summary_assets_v1']) {
  const doc = { features: [FEAT] };
  check(`${FEAT}: is a proposed feature`, F.PROPOSED_FEATURES.includes(FEAT));
  check(`${FEAT}: off with no switch, whatever the peer lists`, F.proposedFeatureActive(FEAT, doc, {}) === false);
  check(`${FEAT}: off with the switch naming the other one`, F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: FEAT === 'period_summary_v1' ? 'summary_assets_v1' : 'period_summary_v1' }) === false);
  check(`${FEAT}: off with the switch on and the peer not listing it`, F.proposedFeatureActive(FEAT, { features: ['security_findings_v1'] }, { CLIENTST0R_PROPOSED_FEATURES: FEAT }) === false);
  check(`${FEAT}: off when the peer lists it only as an inference task`, F.proposedFeatureActive(FEAT, { inference_tasks: [{ task: FEAT }] }, { CLIENTST0R_PROPOSED_FEATURES: FEAT }) === false);
  check(`${FEAT}: a near name is not the name`, F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: `${FEAT.replace('_v1', '_v2')},${FEAT.replace('_v1', '')}` }) === false);
  check(`${FEAT}: on only with both`, F.proposedFeatureActive(FEAT, doc, { CLIENTST0R_PROPOSED_FEATURES: ` device_identity_v1 , ${FEAT} ` }) === true);
  check(`${FEAT}: PEER_CAPABILITIES never names it`, !K.PEER_CAPABILITIES.includes(FEAT));
}
check('the feature constants are P32\'s and P33\'s names', K.PERIOD_SUMMARY_FEATURE === 'period_summary_v1' && K.SUMMARY_ASSETS_FEATURE === 'summary_assets_v1');
check('reports:read is the summary\'s scope and not one of revision 3\'s delegation scopes', K.REPORTS_READ_SCOPE === 'reports:read' && !K.DELEGATION_SCOPES.includes('reports:read'));
check('CONTRACT_REVISION stays 3', K.CONTRACT_REVISION === 3);
check('the P32/P33 schemas are proposed, none in CONTRACT_SCHEMAS', ['period-summary', 'computer-changes', 'computer-summary-proposed'].every((n) => n in K.PROPOSED_SCHEMAS && !(n in K.CONTRACT_SCHEMAS)));

section('P32 figures: the local summary\'s numbers, nothing computed again; withheld is not zero');
{
  const at = new Date('2026-12-20T12:00:00Z');
  const f = S.figure('staleness_sweep', at, 87.9, 12, { online: 100, offline: 3, unobserved: 12 }, 'a note');
  const pf = P.peerFigure(f);
  check('an included figure keeps source, observed_at, completeness, unknown and values', J(pf) === J({ source: 'staleness_sweep', observed_at: at.toISOString(), completeness_percent: 87, unknown: 12, values: { online: 100, offline: 3, unobserved: 12 } }), J(pf));
  check('the local note and included flag are not sent', !('note' in pf) && !('included' in pf));
  const hidden = P.peerFigure(S.notIncluded('security_findings', 'Needs security:view.'));
  check('a figure the technician may not see: no values, nothing observed, 0% complete', J(hidden) === J({ source: 'security_findings', observed_at: null, completeness_percent: 0, unknown: 0, values: {} }), J(hidden));
  check('the reason text is not sent either', !J(hidden).includes('Needs'));

  const counts = [
    { inventory_state: 'active', device_class: 'workstation', platform: 'windows', excluded: false, count: 93 },
    { inventory_state: 'active', device_class: 'server', platform: 'linux', excluded: false, count: 10 },
    { inventory_state: 'active', device_class: 'workstation', platform: 'windows', excluded: true, count: 2 },
    { inventory_state: 'offline', device_class: 'workstation', platform: 'unknown', excluded: false, count: 2 },
    { inventory_state: 'retired', device_class: 'workstation', platform: 'windows', excluded: false, count: 1 },
  ];
  const dc = P.snapshotCountsFigure({ takenAt: at, memberCount: 108, counts });
  check('device_counts from the snapshot: members, by state, class and platform, excluded', dc.source === 'inventory_snapshots' && dc.values.members === 108 && dc.values['state:active'] === 105
    && dc.values['state:offline'] === 2 && dc.values['class:server'] === 10 && dc.values['platform:windows'] === 96 && dc.values['platform:linux'] === 10 && dc.values.excluded === 2, J(dc.values));
  check('unknown is the members whose platform is unknown; observed when the snapshot was taken; 100% complete', dc.unknown === 2 && dc.observed_at === at.toISOString() && dc.completeness_percent === 100);
  check('no eligibility figure: no key says eligible, billable or price', !Object.keys(dc.values).some((k) => /eligib|billab|price/.test(k)));
  const none = P.snapshotCountsFigure(null);
  check('no snapshot in the period: nothing observed, 0% complete, no count (never zero devices)', none.completeness_percent === 0 && none.observed_at === null && J(none.values) === '{}');

  const figures = Object.fromEntries(S.FIGURE_KEYS.map((k) => [k, k === 'device_counts' ? dc : k === 'encryption_coverage' ? hidden : pf]));
  const doc = { contract: 'ticket-rmm-v1', organization_id: 'org-1', from: '2026-11-20T00:00:00.000Z', to: '2026-12-20T00:00:00.000Z', generated_at: at.toISOString(), figures };
  const r = K.PeriodSummary.safeParse(doc);
  check('a whole summary parses against P32\'s proposed (strict) schema', r.success, issues(r));
  check('… and the schema refuses a local field (included)', !K.PeriodSummary.safeParse({ ...doc, figures: { ...figures, warranty: { ...pf, included: true } } }).success);
  check('the twelve figure keys are P32\'s', J(S.FIGURE_KEYS) === J(Object.keys(K.PeriodSummary.shape.figures.shape)));
}

section('P32 change history: closed values, values naming the computer withheld, text redacted');
{
  const d = new Date('2026-12-21T09:00:00Z');
  const row = (category, change, subject, before = null, after = null, id = 'cabc' + Math.random().toString(36).slice(2, 8)) => ({ id, category, change, subject, before, after, detectedAt: d });
  const sw = P.peerChangeOf(row('software', 'changed', '7-Zip', '23.01', '24.08'));
  check('software changed: passed through', sw.category === 'software' && sw.change === 'changed' && sw.subject === '7-Zip' && sw.before === '23.01' && sw.after === '24.08' && sw.detected_at === d.toISOString());
  check('disk and printer rows are hardware', P.peerChangeOf(row('disk', 'added', 'Disk C:', null, '512 GB')).category === 'hardware' && P.peerChangeOf(row('printer', 'removed', 'HP LaserJet', 'drv', null)).category === 'hardware');
  const host = P.peerChangeOf(row('identity', 'changed', 'Hostname', 'DESKTOP-OLD1', 'ACME-FIN-07'));
  check('a hostname change keeps its subject and loses both values', host.category === 'identity' && host.subject === 'Hostname' && host.before === null && host.after === null);
  const name = P.peerChangeOf(row('identity', 'changed', 'Name', 'Reception PC', 'Jane Doe laptop'));
  check('a console rename keeps its subject and loses both values (a user name never leaves)', name.before === null && name.after === null);
  const serial = P.peerChangeOf(row('hardware', 'changed', 'Serial number', 'ABC123', 'XYZ789'));
  check('a serial number change: values withheld (serials are P29\'s, behind device_identity_v1)', serial.category === 'hardware' && serial.before === null && serial.after === null);
  const dom = P.peerChangeOf(row('os', 'changed', 'Domain', 'corp.acme.example', 'acme.local'));
  check('a domain change: values withheld', dom.category === 'os' && dom.before === null && dom.after === null);
  const re = P.peerChangeOf(row('agent', 'reenrolled', 'with the same device secret', 'ACME-FIN-07', 'ACME-FIN-07'));
  check('a re-enrolment is lifecycle/changed with a fixed subject; its hostnames withheld', re.category === 'lifecycle' && re.change === 'changed' && re.subject === 'Re-enrolled on the same id' && re.before === null && re.after === null);
  const dupOld = P.peerChangeOf(row('agent', 'replaced', 'by ACME-FIN-07'));
  const dupNew = P.peerChangeOf(row('agent', 'replaces', 'ACME-FIN-07-OLD'));
  check('a confirmed duplicate\'s two rows: lifecycle with fixed subjects; the other computer\'s name never leaves', dupOld.category === 'lifecycle' && dupNew.category === 'lifecycle'
    && !J([dupOld, dupNew]).includes('ACME') && dupOld.subject === 'Retired as replaced by another computer' && dupNew.subject === 'Replaces a retired computer');
  const mig = P.peerChangeOf(row('agent', 'replaced', 'Agent replaced by the signed agent', 'standard agent', 'signed agent 0.296.0'));
  check('the signed-agent migration stays agent/changed with its subject and values', mig.category === 'agent' && mig.change === 'changed' && mig.before === 'standard agent' && mig.after === 'signed agent 0.296.0');
  const net = P.peerChangeOf(row('network', 'changed', 'Ethernet ipv4', '192.168.10.5', '10.0.0.7'));
  const mac = P.peerChangeOf(row('network', 'added', 'Wi-Fi', null, 'aa:bb:cc:dd:ee:ff'));
  check('addresses are redacted by redactForPeer ([ip], [mac])', net.before === '[ip]' && net.after === '[ip]' && mac.after === '[mac]', J([net, mac]));
  const secret = P.peerChangeOf(row('software', 'added', 'Tool password=hunter2 for admin@acme.example', null, 'v1'));
  check('credentials and e-mail addresses in device text are redacted', !/hunter2|admin@acme/.test(J(secret)), secret.subject);
  check('a category P32 has no word for is never sent', P.peerChangeOf(row('hardening', 'changed', 'x')) === null);
  check('a change word P32 has no word for is never sent', P.peerChangeOf(row('software', 'moved', 'x')) === null);
  const ctl = P.peerChangeOf(row('software', 'added', 'bad\u0007name', null, 'x\u0000y'));
  check('control characters are removed', ![...(ctl.subject + ctl.after)].some((c) => c.charCodeAt(0) < 9));
  const long = P.peerChangeOf(row('software', 'changed', 'Sw '.repeat(150), 'be '.repeat(300), 'af '.repeat(300)));
  check('subject cut to 200, values to 500', long.subject.length === 200 && long.before.length === 500 && long.after.length === 500);
  const page = { contract: 'ticket-rmm-v1', organization_id: 'org-1', rem0te_endpoint_id: 'cabc123', changes: [sw, host, name, serial, dom, re, dupOld, dupNew, mig, net, mac, secret, long], next_after: 'cabc999' };
  const r = K.ComputerChanges.safeParse(page);
  check('a page parses against P32\'s proposed (strict) changes schema', r.success, issues(r));
}

section('P33: the four groups, closed values, no restore claim');
{
  const hw = P.hardwareGroup({ manufacturer: 'Dell Inc.', model: 'Latitude 7440', cpuModel: '13th Gen Intel(R) Core(TM) i7', memoryTotalMb: 16384,
    disks: [{ drive: 'C:', totalBytes: 512e9 }, { drive: 'D:', totalBytes: 1e12 }, { drive: 'E:', totalBytes: null }], chassisType: 'Notebook', biosDate: new Date('2025-03-01T00:00:00Z'), collectedAt: new Date('2026-12-20T08:00:00Z') });
  check('hardware: the inventory facts, disks summed, the BIOS date as a day', hw.memory_mb === 16384 && hw.disks_total_bytes === 1512e9 && hw.bios_date === '2025-03-01' && hw.chassis === 'Notebook' && hw.observed_at === '2026-12-20T08:00:00.000Z');
  check('hardware: no serial, name or hostname key', !Object.keys(hw).some((k) => /serial|name|host/.test(k)));
  const empty = P.hardwareGroup(null);
  check('hardware with no inventory: every value null, never invented', Object.values(empty).every((v) => v === null));
  const w = P.warrantyGroup({ warrantyStartsAt: new Date('2024-01-01T00:00:00Z'), warrantyEndsAt: new Date('2027-01-01T00:00:00Z'), warrantySource: 'dell', warrantyCheckedAt: new Date('2026-12-01T00:00:00Z') });
  check('warranty: dates and source', w.source === 'dell' && w.ends_at === '2027-01-01T00:00:00.000Z');
  check('warranty: a source P33 does not name is none; no dates are null', P.warrantyGroup({ warrantyStartsAt: null, warrantyEndsAt: null, warrantySource: 'acme-portal', warrantyCheckedAt: null }).source === 'none');
  const b = P.backupGroup({ verdict: 'ok', last_success_at: '2026-12-20T01:00:00.000Z', provider_kind: 'comet', observed_at: '2026-12-20T02:00:00.000Z', linked: 1, restore: 'verified', restore_verified_at: '2026-12-01T00:00:00.000Z' });
  check('backup: verdict, last success, provider, observed; never restore or restore_verified_at', b.verdict === 'ok' && b.provider_kind === 'comet' && !('restore' in b) && !('restore_verified_at' in b) && !('linked' in b));
  check('backup: several provider kinds are multiple', P.backupGroup({ verdict: 'stale', last_success_at: null, provider_kind: 'comet,veeam', observed_at: null }).provider_kind === 'multiple');
  check('backup: an unknown verdict is unknown', P.backupGroup({ verdict: 'great', last_success_at: null, provider_kind: null, observed_at: null }).verdict === 'unknown');
  const p = P.protectionGroup({ av: 'pass', encryption: 'fail', firewall: 'unknown', observed_at: '2026-12-19T00:00:00.000Z', av_product: 'Sophos', signatures: 'pass', containment: { paused: false } });
  check('protection: exactly av, encryption, firewall and observed_at, P17\'s closed values', J(Object.keys(p)) === J(['av', 'encryption', 'firewall', 'observed_at']) && p.encryption === 'fail');
  check('protection: a word that is not P17\'s is unknown, never pass', P.protectionGroup({ av: 'ok', encryption: 'yes', firewall: 'on', observed_at: null }).av === 'unknown');
  const base = { contract: 'ticket-rmm-v1', organization_id: 'org-1', rem0te_endpoint_id: 'cabc123', observed_at: '2026-12-21T00:00:00.000Z', platform: 'Windows',
    connectivity: { state: 'online', last_seen_at: null, observed_at: '2026-12-21T00:00:00.000Z' }, agent: { type: 'signed', version: '0.296.0', observed_at: null },
    boot: { last_boot_at: null, observed_at: null }, alerts: null, patch_summary: null };
  for (const [label, extra] of [['all four', { hardware: hw, warranty: w, backup: b, protection: p }], ['backup null (no backups:view)', { hardware: empty, warranty: w, backup: null }]]) {
    const r = K.ComputerSummaryProposed.safeParse({ ...base, ...extra });
    check(`the summary with P33's groups parses against the proposed schema: ${label}`, r.success, issues(r));
  }
  check('the base P10 summary parses as revision 3 without them (off is P10 unchanged)', K.ComputerSummary.safeParse(base).success);
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

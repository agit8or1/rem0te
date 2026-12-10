#!/usr/bin/env node
// Tests for 0.170 (§160), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-policy-rollout.mjs
//
// sec.policy-rollout — security-center/policy-rollout.ts (pure): the diff
// (each device's move named by where it ends up, worst first, every one
// counted), the stored prediction (encoded and decoded, a bad row refuses the
// whole), who must approve (anything wider than one device, decided from
// scopes, never a device count), why an approval is refused (the proposer
// never approves; an expired or stale proposal neither), the verification
// verdicts (a device not assessed since the change is never "as predicted",
// and nothing is "verified" until every device in view is), and 0151's
// closed lists agreeing in order.
//
// sec.posix-admin-group-partial, sec.posix-av-providers — controls.ts: the
// macOS and Linux administrator counts say they are partial, and what they
// leave out, without moving the fingerprint; XProtect, ClamAV and Microsoft
// Defender Antivirus are named on their controls.
//
// sec.score-names-distinct — security-report.ts SCORE_NAMES: the PDF names
// Security Posture and Endpoint Health, as the console does. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const R = dist('security-center', 'policy-rollout.js');
const P = dist('security-center', 'policies.js');
const K = dist('security-center', 'controls.js');
const Rep = dist('security-center', 'security-report.js');
const read = (...p) => readFileSync(join(here, '..', ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;
const DAY = 86_400_000;
const now = Date.UTC(2026, 11, 10, 12, 0, 0);

// ── The diff ────────────────────────────────────────────────────────────────
{
  check('a change is named by where it ends up', R.changeOf('compliant', 'not_compliant') === 'to_not_compliant' && R.changeOf('unknown', 'compliant') === 'to_compliant'
    && R.changeOf(null, 'unknown') === 'to_unknown' && R.changeOf('compliant', null) === 'no_longer_covered' && R.changeOf('compliant', 'conflict') === 'to_conflict'
    && R.changeOf('not_compliant', 'excepted') === 'other' && R.changeOf('compliant', 'compliant') === 'unchanged' && R.changeOf(null, null) === 'unchanged');
  const rows = [
    { id: 'd5', before: 'compliant', after: 'compliant' },
    { id: 'd4', before: 'compliant', after: 'unknown' },
    { id: 'd3', before: null, after: 'compliant' },
    { id: 'd2', before: 'compliant', after: 'not_compliant' },
    { id: 'd1', before: 'compliant', after: 'not_compliant' },
  ];
  const d = R.diffOf(rows);
  check('every device is counted, unchanged included', d.devices === 5 && d.counts.to_not_compliant === 2 && d.counts.to_unknown === 1 && d.counts.to_compliant === 1 && d.counts.unchanged === 1);
  check('changed devices are listed worst first, then by id; unchanged ones are not', J(d.changed.map((x) => x.id)) === J(['d1', 'd2', 'd4', 'd3']) && !d.more);
  const many = Array.from({ length: R.DIFF_LIST_MAX + 3 }, (_, i) => ({ id: `x${String(i).padStart(4, '0')}`, before: 'compliant', after: 'not_compliant' }));
  const dm = R.diffOf(many);
  check('the list is cut at DIFF_LIST_MAX, never the counts', dm.changed.length === R.DIFF_LIST_MAX && dm.more && dm.counts.to_not_compliant === R.DIFF_LIST_MAX + 3);
  check('unknown is never counted as compliant', R.diffOf([{ id: 'a', before: 'compliant', after: 'unknown' }]).counts.to_compliant === 0);
  check('every change and coverage has words', R.DIFF_CHANGES.every((c) => typeof R.CHANGE_WORDS[c] === 'string') && R.coverageWords(null) === 'Not covered' && P.DEVICE_COMPLIANCE.every((c) => R.coverageWords(c) !== undefined));
}

// ── The stored prediction ───────────────────────────────────────────────────
{
  const rows = P.DEVICE_COMPLIANCE.map((c, i) => ({ id: `e${i}`, before: c, after: i % 2 ? null : c }));
  const enc = R.encodePrediction(rows, now);
  const dec = R.decodePrediction(JSON.parse(J(enc)));
  check('a prediction survives storage exactly', dec && dec.at === now && J(dec.rows) === J(rows), J(dec));
  check('a malformed prediction is refused whole, never repaired',
    R.decodePrediction({ ...enc, v: 2 }) === null && R.decodePrediction({ ...enc, rows: [...enc.rows, ['z', 99, 0]] }) === null
      && R.decodePrediction({ ...enc, rows: [['z', 0]] }) === null && R.decodePrediction(null) === null && R.decodePrediction([]) === null);
}

// ── Who must approve ────────────────────────────────────────────────────────
{
  check('an assignment to one device needs no second person', J(R.approvalNeeded({ kind: 'assignment', scopeKind: 'endpoint' })) === J({ needed: false, why: 'one_device' }));
  check('every wider assignment needs one', ['global', 'customer', 'site', 'group', 'os', 'deviceType'].every((s) => R.approvalNeeded({ kind: 'assignment', scopeKind: s }).needed));
  check('a pilot always needs one', R.approvalNeeded({ kind: 'assignment', scopeKind: 'customer', pilot: true }).why === 'pilot');
  check('a revision needs one unless the policy reaches at most one device',
    !R.approvalNeeded({ kind: 'revision', openAssignments: [] }).needed && !R.approvalNeeded({ kind: 'revision', openAssignments: [{ scopeKind: 'endpoint' }] }).needed
      && R.approvalNeeded({ kind: 'revision', openAssignments: [{ scopeKind: 'endpoint' }, { scopeKind: 'endpoint' }] }).needed
      && R.approvalNeeded({ kind: 'revision', openAssignments: [{ scopeKind: 'group' }] }).why === 'revision_wider');
  check('every reason has words', Object.keys(R.APPROVAL_WORDS).length === 4);
  const r = { state: 'pending_approval', expiresAt: now + DAY, proposedById: 'u1', baseRevision: 3 };
  const x = { actorId: 'u2', currentRevision: 3, now };
  check('another person may approve a pending, current proposal', R.approveProblem(r, x) === null);
  check('the proposer never approves', R.approveProblem(r, { ...x, actorId: 'u1' }) === 'same_person');
  check('an expired proposal is refused, even to someone else', R.approveProblem({ ...r, expiresAt: now - 1 }, x) === 'expired');
  check('a proposal against an older revision is refused', R.approveProblem(r, { ...x, currentRevision: 4 }) === 'stale_revision');
  check('only a pending proposal is approved', ['applied', 'rejected', 'cancelled', 'rolled_back'].every((s) => R.approveProblem({ ...r, state: s }, x) === 'not_pending'));
  check('a proposal waits seven days', R.ROLLOUT_PENDING_MS === 7 * DAY);
}

// ── Verification ────────────────────────────────────────────────────────────
{
  check('not assessed since is never as predicted, even when it matches', R.verdictOf('compliant', 'compliant', false) === 'awaiting_assessment');
  check('assessed and matching is as predicted; otherwise it differs', R.verdictOf('compliant', 'compliant', true) === 'as_predicted' && R.verdictOf('compliant', 'unknown', true) === 'differs');
  check('a device out of view is said so', R.verdictOf('compliant', 'not_visible', true) === 'not_visible');
  const row = (verdict) => ({ id: verdict, before: null, predicted: 'compliant', observed: 'compliant', verdict });
  check('verified only when every device in view was assessed again and is as predicted',
    R.verifySummary([row('as_predicted'), row('not_visible')]).verified && !R.verifySummary([row('as_predicted'), row('awaiting_assessment')]).verified
      && !R.verifySummary([row('as_predicted'), row('differs')]).verified && !R.verifySummary([]).verified && !R.verifySummary([row('not_visible')]).verified);
}

// ── 0151 agrees, in order ───────────────────────────────────────────────────
{
  const sql = read('prisma', 'migrations', '0151_security_policy_rollouts', 'migration.sql');
  const list = (name) => J([...((sql.match(new RegExp(`"${name}" IN \\(([^)]*)\\)`)) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]));
  check('0151 CHECKs the kinds, states and stages in order', list('kind') === J(R.ROLLOUT_KINDS) && list('state') === J(R.ROLLOUT_STATES) && list('stage') === J(R.ROLLOUT_STAGES), `${list('kind')} ${list('state')} ${list('stage')}`);
  check('0151 keeps the seven days and the second person', /"expiresAt" = "proposedAt" \+ interval '7 days'/.test(sql) && /"decidedById" <> "proposedById"/.test(sql));
  check('the reason is the policy\'s rule (3–500)', R.rolloutReason('ok') === null && R.rolloutReason('fine') === 'fine' && R.rolloutReason('x'.repeat(501)) === null && /BETWEEN 3 AND 500/.test(sql));
}

// ── Partial counts and antivirus products ───────────────────────────────────
{
  const mac = K.controlById('mac.admins.count'), lin = K.controlById('linux.admins.count');
  check('the POSIX admin counts carry what an agent before 0.180 leaves out (0.170, §160)',
    mac.partial === K.PARTIAL_ADMIN_COUNT.macos && /nested groups/.test(mac.partial) && lin.partial === K.PARTIAL_ADMIN_COUNT.linux && /primary group/.test(lin.partial) && /sudoers/.test(lin.partial));
  // 0.180 (§170): partial per reading. An agent before 0.180 (no adminSources) is partial and never a pass; a complete count is not partial.
  const j1 = mac.judge({ adminCount: '1' }, null), j4 = mac.judge({ adminCount: '4' }, null), jAll = mac.judge({ adminCount: '1', adminSources: 'all' }, null);
  check('the evidence says partial for an older agent, which is never a pass; a complete count passes with no note', /Partial count/.test(j1.evidence) && j1.status === 'unknown' && j4.status === 'fail' && /Partial count/.test(j4.evidence)
    && jAll.status === 'pass' && !/Partial/.test(jAll.evidence) && K.partialNote(mac, jAll.basis) === null && K.partialNote(mac, j1.basis) === K.PARTIAL_ADMIN_COUNT.macos, `${j1.evidence} / ${j4.evidence} / ${jAll.evidence}`);
  check('the basis (and so the fingerprint) carries no wording', !J(j1.basis).includes('Partial') && !J(jAll.basis).includes('Partial'));
  check('XProtect, ClamAV and Microsoft Defender Antivirus are named on their controls',
    K.controlById('mac.xprotect.current').provider === 'xprotect' && K.controlById('linux.antivirus.clamav').provider === 'clamav'
      && K.CONTROLS.filter((c) => c.id.startsWith('win.defender.')).every((c) => c.provider === 'defender')
      && K.CONTROLS.filter((c) => c.provider).every((c) => /^(win\.defender\.|mac\.xprotect\.|linux\.antivirus\.)/.test(c.id)));
  check('a report line names the product; from 0.180 a count is partial per device, so its title no longer says so', K.labelledTitle(K.controlById('linux.antivirus.clamav')).includes('ClamAV') && K.labelledTitle(lin) === lin.title);
}

// ── The scores' names ───────────────────────────────────────────────────────
check('the PDF names Security Posture and Endpoint Health, never Device health', Rep.SCORE_NAMES.posture === 'Security Posture' && Rep.SCORE_NAMES.health === 'Endpoint Health' && /never/.test(Rep.SCORES_APART));

if (failures.length) {
  console.error(`✗ ${failures.length} of ${failures.length + passed} failed:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log(`✓ security policy rollouts: ${passed} checks passed`);

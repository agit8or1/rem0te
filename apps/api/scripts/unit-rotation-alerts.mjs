#!/usr/bin/env node
// Tests for 0.211 (§206, sec.rotation-overdue-notify): the CREDENTIAL_ROTATION
// monitor kind. monitoring/rotation-alerts.ts (pure) and engine.ts, run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-rotation-alerts.mjs
//
// Opt-in (not in RECOMMENDED, its own ROTATION_KINDS set, the other sets
// unchanged); its parameters (the overdue floor is the console's
// ROTATION_OVERDUE_HOURS); every verdict: overdue raises; a rotate-after-use
// job given up for the release in force raises; a job about an earlier
// release, or acknowledged since, does not; staging again holds an open
// alert and never clears it; only an acknowledgement is called one; nothing
// secret reaches a title or detail; 0176's CHECK agrees. No database.
//
// 0.218 (§213, sec.rotation-notify-refusals): a refused confirmation of the
// rotation staged now raises without waiting the hours, one about an earlier
// staging does not; a revocation rotation that could not be staged raises
// for the four reasons that can end in an acknowledgement and for no other;
// a staging since holds, an acknowledgement since clears; both are toggles,
// on by default; the reason words never carry the staging error.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const RA = dist('monitoring', 'rotation-alerts.js');
const E = dist('monitoring', 'engine.js');
const EV = dist('remote-access', 'rotation-evidence.js');
const Q = dist('remote-access', 'rotation-queue.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const HOUR = 3_600_000;
const NOW = Date.parse('2026-12-15T12:00:00.000Z');
const inp = (o = {}) => ({ name: 'PC-1', pendingAt: null, deliveredAt: null, ackAt: null, disclosedAt: null, job: null, refusal: null, revocation: null, open: false, now: NOW, hours: 24, failed: true, refused: true, notStaged: true, ...o });
const v = (o) => RA.rotationAlertVerdict(inp(o));

// ── The kind ────────────────────────────────────────────────────────────────
{
  check('kind: CREDENTIAL_ROTATION is the last monitor kind, after SECURITY_POLICY_DRIFT', E.MONITOR_KINDS.at(-1) === 'CREDENTIAL_ROTATION' && E.MONITOR_KINDS.at(-2) === 'SECURITY_POLICY_DRIFT' && E.MONITOR_KINDS.length === 19);
  check('kind: opt-in — no RECOMMENDED monitor has it', !E.RECOMMENDED.some((r) => r.kind === 'CREDENTIAL_ROTATION'));
  check('kind: its own set, exactly it; the security and backup sets unchanged', j([...E.ROTATION_KINDS]) === j(['CREDENTIAL_ROTATION']) && j([...E.SECURITY_KINDS]) === j(['SECURITY_POLICY_DRIFT']) && !E.BACKUP_KINDS.has('CREDENTIAL_ROTATION'));
  const def = E.parseParams('CREDENTIAL_ROTATION', {});
  check('params: defaults are 24 hours, failed, refused and notStaged on', def.ok && j(def.params) === j({ hours: 24, failed: true, refused: true, notStaged: true }), j(def));
  check('params: refused and notStaged are booleans', E.parseParams('CREDENTIAL_ROTATION', { refused: false, notStaged: false }).ok && !E.parseParams('CREDENTIAL_ROTATION', { refused: 'no' }).ok && !E.parseParams('CREDENTIAL_ROTATION', { notStaged: 1 }).ok);
  check('params: the floor is the console\'s overdue window, the ceiling 30 days, integers only, nothing else',
    RA.ROTATION_ALERT_HOURS.min === EV.ROTATION_OVERDUE_HOURS && RA.ROTATION_ALERT_HOURS.def === EV.ROTATION_OVERDUE_HOURS
      && E.parseParams('CREDENTIAL_ROTATION', { hours: 24 }).ok && E.parseParams('CREDENTIAL_ROTATION', { hours: 720 }).ok
      && !E.parseParams('CREDENTIAL_ROTATION', { hours: 23 }).ok && !E.parseParams('CREDENTIAL_ROTATION', { hours: 721 }).ok
      && !E.parseParams('CREDENTIAL_ROTATION', { hours: 30.5 }).ok && !E.parseParams('CREDENTIAL_ROTATION', { failed: 'yes' }).ok
      && !E.parseParams('CREDENTIAL_ROTATION', { notify: 'x@example.com' }).ok);
  check('params: RuleInput accepts the kind (configured like every other monitor)', E.RuleInput.safeParse({ scope: 'global', key: 'rotation', kind: 'CREDENTIAL_ROTATION', name: 'x', params: {} }).success);
  const rule = (params) => ({ id: 'r', scopeKey: 'global', key: 'rotation', kind: 'CREDENTIAL_ROTATION', enabled: true, severity: 'WARNING', params, name: 'x' });
  const facts = { name: 'PC-1', pendingAt: NOW - 30 * HOUR, deliveredAt: null, ackAt: null, disclosedAt: null, job: null, open: false, now: NOW };
  check('evaluateRotation: the monitor\'s hours decide', E.evaluateRotation(rule({}), facts).verdict === 'breach' && E.evaluateRotation(rule({ hours: 48 }), facts).verdict === 'ok');
  check('evaluateRotation: invalid stored params skip, another kind skips', E.evaluateRotation(rule({ hours: 1 }), facts).verdict === 'skip' && E.evaluateRotation({ ...rule({}), kind: 'OFFLINE' }, facts).verdict === 'skip');
  check('evaluateRotation: an override of hours or failed in the facts is not taken', E.evaluateRotation(rule({ hours: 48 }), { ...facts, hours: 24 }).verdict === 'ok');
  const ref = { ...facts, pendingAt: NOW - HOUR, refusal: { at: NOW - 60_000, reason: 'digest_mismatch' } };
  check('evaluateRotation: refused is the monitor\'s toggle, on by default', E.evaluateRotation(rule({}), ref).cause === 'refused' && E.evaluateRotation(rule({ refused: false }), ref).verdict === 'ok' && E.evaluateRotation(rule({ refused: false }), { ...ref, refused: true }).verdict === 'ok');
  const rv = { ...facts, pendingAt: null, revocation: { at: NOW - HOUR, reason: 'no_device_secret' } };
  check('evaluateRotation: notStaged is the monitor\'s toggle, on by default', E.evaluateRotation(rule({}), rv).cause === 'not_staged' && E.evaluateRotation(rule({ notStaged: false }), rv).verdict === 'ok' && E.evaluateRotation(rule({ notStaged: false }), { ...rv, notStaged: true }).verdict === 'ok');
}

// ── Overdue ─────────────────────────────────────────────────────────────────
{
  const a = v({ pendingAt: NOW - 30 * HOUR, disclosedAt: NOW - 31 * HOUR });
  check('overdue: staged 30 h ago, not acknowledged → breach, cause overdue', a.verdict === 'breach' && a.cause === 'overdue' && a.detail.cause === 'overdue' && a.detail.state === 'staged', j(a));
  check('overdue: the title is stable (the staging day, not an age) so a sweep does not rewrite it', a.title === 'PC-1: password rotation not acknowledged (staged 2026-12-14)' && j(v({ pendingAt: NOW - 30 * HOUR, now: NOW + 5 * 60_000 }).title) === j(a.title));
  check('overdue: it says the old password still works', /keeps working/.test(a.detail.note));
  const d = v({ pendingAt: NOW - 30 * HOUR, deliveredAt: NOW - 29 * HOUR });
  check('overdue: handed to the device is still overdue, and says delivered', d.verdict === 'breach' && d.detail.state === 'delivered' && /handed to the device/.test(d.detail.note));
  check('overdue: a delivery older than the staging is not this staging\'s', v({ pendingAt: NOW - 30 * HOUR, deliveredAt: NOW - 40 * HOUR }).detail.state === 'staged');
  check('not overdue: staged 23 h ago → ok (nothing raised)', v({ pendingAt: NOW - 23 * HOUR }).verdict === 'ok');
  check('not overdue: exactly the threshold is not past it', v({ pendingAt: NOW - 24 * HOUR }).verdict === 'ok');
  check('the hours are clamped to the floor: 1 hour behaves as 24', v({ pendingAt: NOW - 2 * HOUR, hours: 1 }).verdict === 'ok' && v({ pendingAt: NOW - 25 * HOUR, hours: 1 }).verdict === 'breach');
  check('overdue agrees with the console\'s rotationEvidence at the default', (() => {
    for (const h of [1, 23, 24.01, 25, 100]) {
      const at = NOW - h * HOUR;
      if ((v({ pendingAt: at }).verdict === 'breach') !== EV.rotationEvidence({ pendingPasswordAt: new Date(at) }, NOW).overdue) return false;
    }
    return true;
  })());
}

// ── Failed (rotate after use gave up) ───────────────────────────────────────
{
  const rel = NOW - 5 * HOUR;
  const job = { state: 'failed', disclosedAt: rel, attempts: Q.ROTATE_AFTER_USE_MAX_ATTEMPTS, lastAttemptAt: NOW - HOUR };
  const a = v({ disclosedAt: rel, job });
  check('failed: given up for the release in force → breach, cause failed, the attempts and times', a.verdict === 'breach' && a.cause === 'failed' && a.title === 'PC-1: automatic password rotation failed' && a.detail.attempts === 5 && a.detail.disclosedAt === new Date(rel).toISOString(), j(a));
  check('failed: off with failed: false', v({ disclosedAt: rel, job, failed: false }).verdict === 'ok');
  check('failed: a job about an earlier release does not raise', v({ disclosedAt: rel + HOUR, job }).verdict === 'ok');
  check('failed: retrying, held or staged jobs do not raise', ['retrying', 'held', 'staged'].every((s) => v({ disclosedAt: rel, job: { ...job, state: s } }).verdict === 'ok'));
  check('failed: an acknowledgement since the release clears it, and is named as one', (() => { const x = v({ disclosedAt: rel, ackAt: NOW - 10 * 60_000, job, open: true }); return x.verdict === 'ok' && x.note === RA.ROTATION_CLEAR_NOTE.acknowledged; })());
  check('failed: an acknowledgement before the release does not', v({ disclosedAt: rel, ackAt: rel - HOUR, job }).verdict === 'breach');
  const p = v({ disclosedAt: rel, job, pendingAt: NOW - HOUR, open: true });
  check('failed, then staged by hand: still a breach (not done until acknowledged), and the title says a rotation is staged', p.verdict === 'breach' && p.cause === 'failed' && /a new rotation is staged, not yet acknowledged/.test(p.title) && p.detail.state === 'staged');
  check('failed and overdue: overdue is the cause', v({ disclosedAt: rel, job, pendingAt: NOW - 30 * HOUR }).cause === 'overdue');
}

// ── Refused (0.218) ─────────────────────────────────────────────────────────
{
  const pendingAt = NOW - HOUR;
  const a = v({ pendingAt, refusal: { at: NOW - 30 * 60_000, reason: 'digest_mismatch' } });
  check('refused: a confirmation refused for the rotation staged now → breach at once (an hour, not 24)', a.verdict === 'breach' && a.cause === 'refused' && a.detail.cause === 'refused' && a.detail.reason === 'digest_mismatch' && a.detail.refusedAt === new Date(NOW - 30 * 60_000).toISOString(), j(a));
  check('refused: the title is stable and names no time', a.title === 'PC-1: password rotation refused at the device\'s confirmation');
  check('refused: the note says it stays staged and the old password still works', /did not match/.test(a.detail.note) && /offered again/.test(a.detail.note) && /keeps working/.test(a.detail.note));
  check('refused: decrypt_failed says the server could not read it', /could not read the staged password/.test(v({ pendingAt, refusal: { at: NOW, reason: 'decrypt_failed' } }).detail.note));
  check('refused: a refusal before this staging (an earlier rotation\'s) raises nothing', v({ pendingAt, refusal: { at: pendingAt - 1, reason: 'digest_mismatch' } }).verdict === 'ok');
  check('refused: with nothing pending (acknowledged since) it raises nothing', v({ refusal: { at: NOW - 60_000, reason: 'digest_mismatch' }, ackAt: NOW - 1000 }).verdict === 'ok');
  check('refused: off with refused: false', v({ pendingAt, refusal: { at: NOW - 60_000, reason: 'digest_mismatch' }, refused: false }).verdict === 'ok');
  check('refused and overdue: overdue is the cause, and the detail carries the refusal', (() => { const x = v({ pendingAt: NOW - 30 * HOUR, refusal: { at: NOW - HOUR, reason: 'digest_mismatch' } }); return x.cause === 'overdue' && x.detail.refusedAt === new Date(NOW - HOUR).toISOString(); })());
  const ack = v({ ackAt: NOW - 60_000, disclosedAt: NOW - 30 * HOUR, refusal: { at: NOW - 2 * 60_000, reason: 'digest_mismatch' }, open: true });
  check('refused: the acknowledgement clears it, named as one', ack.verdict === 'ok' && ack.note === RA.ROTATION_CLEAR_NOTE.acknowledged);
}

// ── Not staged after a revocation (0.218) ───────────────────────────────────
{
  const at = NOW - 2 * HOUR;
  for (const reason of ['staging_failed', 'remote_pause', 'no_device_secret', 'standard_agent_read_only']) {
    const a = v({ revocation: { at, reason } });
    check(`not staged (${reason}): breach at once, cause not_staged, the reason's label`, a.verdict === 'breach' && a.cause === 'not_staged' && a.detail.reason === reason && a.detail.revokedAt === new Date(at).toISOString() && a.title === `PC-1: password not rotated after access was revoked (${RA.REVOCATION_ALERT_REASONS[reason].label})` && /keeps working/.test(a.detail.note), j(a));
  }
  check('not staged: off with notStaged: false', v({ revocation: { at, reason: 'no_device_secret' }, notStaged: false }).verdict === 'ok');
  check('not staged: an acknowledgement before the revocation does not end it', v({ revocation: { at, reason: 'no_device_secret' }, ackAt: at - 1 }).verdict === 'breach');
  const ack = v({ revocation: { at, reason: 'no_device_secret' }, ackAt: at + 60_000, disclosedAt: at - HOUR, open: true });
  check('not staged: an acknowledgement at or after the revocation clears it, named as one', ack.verdict === 'ok' && ack.note === RA.ROTATION_CLEAR_NOTE.acknowledged);
  const h = v({ revocation: { at, reason: 'standard_agent_read_only' }, pendingAt: at + 60_000, open: true });
  check('not staged, then a rotation staged since: holds (staged is not done), never cleared', h.verdict === 'hold' && h.openDetail.cause === 'pending');
  check('not staged, then staged since and overdue: overdue', v({ revocation: { at: NOW - 40 * HOUR, reason: 'remote_pause' }, pendingAt: NOW - 30 * HOUR }).cause === 'overdue');
  check('not staged: a rotation pending from before the revocation does not end it', v({ revocation: { at, reason: 'no_device_secret' }, pendingAt: at - HOUR }).cause === 'not_staged');
  check('not staged and given up: rotate after use\'s failure is named first', v({ revocation: { at, reason: 'remote_pause' }, disclosedAt: at, job: { state: 'failed', disclosedAt: at, attempts: 5, lastAttemptAt: NOW } }).cause === 'failed');
  // The reason words from an offboarding case's rotation row.
  const R = RA.revocationAlertReason;
  check('revocationAlertReason: an error is staging_failed; the four alerting reasons are themselves',
    R({ stagedAt: null, error: 'boom' }) === 'staging_failed' && ['remote_pause', 'no_device_secret', 'standard_agent_read_only'].every((x) => R({ stagedAt: null, notStaged: x }) === x));
  check('revocationAlertReason: staged, archived, unassigned, Managed Secure Access, Linux or macOS, unknown or empty → null',
    R({ stagedAt: '2026-12-15T00:00:00Z' }) === null && ['archived', 'unassigned', 'msa_managed', 'read_only_agent', 'toString', 'constructor', '__proto__', ''].every((x) => R({ stagedAt: null, notStaged: x }) === null) && R({}) === null && R({ stagedAt: null, error: '' }) === null);
  check('the alerting reasons are a subset of the not-staged reasons revocation rotation records', (() => {
    const RR = dist('offboarding', 'revocation-rotation.js');
    return Object.keys(RA.REVOCATION_ALERT_REASONS).filter((k) => k !== 'staging_failed' && k !== 'remote_pause').every((k) => k in RR.NOT_ROTATABLE_TEXT);
  })());
}

// ── Hold and clear ──────────────────────────────────────────────────────────
{
  const h = v({ pendingAt: NOW - HOUR, open: true });
  check('hold: an open alert with a rotation staged again (not overdue) holds; it is not cleared', h.verdict === 'hold' && /staged, not yet acknowledged/.test(h.openTitle) && h.openDetail.cause === 'pending');
  check('hold is only for an open alert: with none open, a fresh staging is ok (nothing raised)', v({ pendingAt: NOW - HOUR, open: false }).verdict === 'ok');
  const ack = v({ ackAt: NOW - 60_000, disclosedAt: NOW - 30 * HOUR, open: true });
  check('clear: acknowledged since the release → the acknowledged note', ack.verdict === 'ok' && ack.note === RA.ROTATION_CLEAR_NOTE.acknowledged);
  const gone = v({ ackAt: NOW - 50 * HOUR, disclosedAt: NOW - 30 * HOUR, open: true });
  check('clear: nothing pending and no acknowledgement since → never claims one', gone.verdict === 'ok' && gone.note === RA.ROTATION_CLEAR_NOTE.nothing_pending && !/acknowledged a new/.test(gone.note));
  check('clear: no facts at all → nothing_pending', v({ open: true }).note === RA.ROTATION_CLEAR_NOTE.nothing_pending);
}

// ── Nothing secret ──────────────────────────────────────────────────────────
{
  const all = [
    v({ pendingAt: NOW - 30 * HOUR, deliveredAt: NOW - 29 * HOUR, disclosedAt: NOW - 31 * HOUR }),
    v({ disclosedAt: NOW - 5 * HOUR, job: { state: 'failed', disclosedAt: NOW - 5 * HOUR, attempts: 5, lastAttemptAt: NOW - HOUR, lastError: 'SECRET-PASSWORD-MARKER', pendingPassword: 'SECRET-PASSWORD-MARKER' } }),
    v({ pendingAt: NOW - HOUR, open: true }),
    v({ pendingAt: NOW - HOUR, refusal: { at: NOW - 60_000, reason: 'digest_mismatch', digest: 'SECRET-PASSWORD-MARKER' } }),
    v({ revocation: { at: NOW - HOUR, reason: 'staging_failed', error: 'SECRET-PASSWORD-MARKER' } }),
  ];
  const keys = new Set(all.flatMap((x) => Object.keys(x.detail ?? x.openDetail ?? {})));
  check('no detail key names a password, secret, digest, ciphertext, RustDesk ID or error', ![...keys].some((k) => /pass|secret|sha|digest|cipher|rustdesk|error/i.test(k)), j([...keys]));
  check('extra fields on the job (an error, a password) never reach the alert', !j(all).includes('SECRET-PASSWORD-MARKER'));
  check('detail keys are exactly the documented ones', j([...keys].sort()) === j(['attempts', 'cause', 'deliveredAt', 'disclosedAt', 'lastAcknowledgedAt', 'lastAttemptAt', 'note', 'overdueAfterHours', 'reason', 'refusedAt', 'revokedAt', 'stagedAt', 'state']), j([...keys].sort()));
  check('revocationAlertReason never returns the staging error', RA.revocationAlertReason({ stagedAt: null, error: 'SECRET-PASSWORD-MARKER' }) === 'staging_failed');
}

// ── The module and the migration ───────────────────────────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'monitoring', 'rotation-alerts.ts'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  check('rotation-alerts.ts is pure: no import, no clock, no environment', !/^import\b/m.test(code) && !/Date\.now\(|new Date\(\)|process\.|require\(/.test(code));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0176_rotation_alerts', 'migration.sql'), 'utf8');
  const kinds = /"MonitorTicketPolicy_kinds" CHECK \(\s*"kinds" IS NULL OR "kinds" <@ ARRAY\[([^\]]*)\]/.exec(sql)?.[1];
  check('0176: the automatic-ticket kinds CHECK is MONITOR_KINDS, in order', kinds && j(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(E.MONITOR_KINDS), kinds);
  check('0176: adds the enum value, creates no monitor and no column', /ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'CREDENTIAL_ROTATION';/.test(sql) && !/INSERT INTO|ADD COLUMN|CREATE TABLE/i.test(sql.replace(/^--.*$/gm, '')));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-rotation-alerts: ${passed} passed`);

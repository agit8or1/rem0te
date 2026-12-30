#!/usr/bin/env node
/**
 * Bounded retry (0.116, roadmap 2.2, §110): the pure module both the portal
 * and the approval signer decide from (actions/retry.ts), against the
 * compiled code, plus the static rules the sweep and the request keep.
 *
 *   node apps/api/scripts/unit-action-retry.mjs   (after `npx nest build`)
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const src = (f) => readFileSync(join(here, '..', 'src', f), 'utf8');
const R = require(join(dist, 'actions', 'retry.js'));
const { CATALOG: ACTION_CATALOG } = require(join(dist, 'actions', 'catalog.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── the bounds ──────────────────────────────────────────────────────────────
check('at most two retries, within 24 hours, 15 minutes apart, never a window under 30 minutes',
  R.RETRY_MAX === 2 && R.RETRY_WITHIN_HOURS === 24 && R.RETRY_DELAY_MS === 15 * 60_000 && R.RETRY_MIN_WINDOW_MS === 30 * 60_000);

// ── which actions ───────────────────────────────────────────────────────────
const eligible = ACTION_CATALOG.filter((a) => R.retryRefusal(a) === null).map((a) => a.id);
check('only actions safe to repeat may be retried', ACTION_CATALOG.every((a) => (R.retryRefusal(a) === null) === (a.repeat.safe && a.id !== 'windows.script.run')));
check('a scheduled restart and a script run are never retried', !eligible.includes('windows.reboot.schedule') && !eligible.includes('windows.script.run'), eligible.join(', '));
// 0.293 (§300, pinned count moved at integration of stack-1238): windows.disk.cleanup is safe to repeat, so the general rule admits it.
check('twenty-seven actions are eligible (§89\'s safe ones; 0.293\'s windows.disk.cleanup (closed categories, safe to repeat); windows.update.uninstall from 0.252, windows.storage.removable from 0.267, windows.localadmin.rotate from 0.268, 0.269\'s windows.applocker.apply and .enforce (idempotent; the console never asks for retries on them), the read-only linux.health.check from 0.256; 0.259\'s linux.packages scan, refresh and download, never its install; 0.261\'s linux.services.restart, never linux.reboot; 0.275\'s read-only linux.pve.discover and linux.pve.ct.packages.scan, never a node step, a container install or restart; changed in 0.311.5: 0.309.0\'s linux.rustdesk.rotate, declared safe to repeat like windows.localadmin.rotate, never linux.script.run; changed in 0.315.0 at the owner\'s decision of 2026-12-28: linux.software.install and .uninstall, each refused before anything runs when repeated; changed in 0.315.1: linux.rustdesk.reinstall, safe to repeat like the rotation)', eligible.length === 27 && eligible.includes('linux.rustdesk.reinstall') && eligible.includes('linux.software.install') && eligible.includes('linux.software.uninstall') && eligible.includes('linux.rustdesk.rotate') && !eligible.includes('linux.script.run') && eligible.includes('windows.disk.cleanup') && !eligible.includes('linux.packages.install') && !eligible.includes('linux.reboot') && !eligible.some((x) => /^linux\.pve\.(node|ct\.packages\.install|ct\.restart)/.test(x)), eligible.join(', '));

// ── the allowance ───────────────────────────────────────────────────────────
check('an allowance is exactly { max: 1 | 2, withinHours: 24 }',
  JSON.stringify(R.parseAllowance({ max: 2, withinHours: 24 })) === '{"max":2,"withinHours":24}'
    && JSON.stringify(R.parseAllowance({ withinHours: 24, max: 1 })) === '{"max":1,"withinHours":24}');
for (const [why, raw] of [['three', { max: 3, withinHours: 24 }], ['zero', { max: 0, withinHours: 24 }], ['a fraction', { max: 1.5, withinHours: 24 }], ['a string', { max: '2', withinHours: 24 }],
  ['another horizon', { max: 2, withinHours: 12 }], ['an extra field', { max: 2, withinHours: 24, delay: 1 }], ['a missing field', { max: 2 }], ['an array', [2, 24]], ['true', true], ['null', null]]) {
  check(`an allowance of ${why} is refused`, R.parseAllowance(raw) === null);
}
const d0 = 'a'.repeat(64);
check('the approval digest binds the plan digest and the allowance, and differs from each',
  R.retryApprovalDigest(d0, { max: 2, withinHours: 24 }) !== R.retryApprovalDigest(d0, { max: 1, withinHours: 24 })
    && R.retryApprovalDigest(d0, { max: 2, withinHours: 24 }) !== d0
    && R.retryApprovalDigest(d0, { max: 2, withinHours: 24 }) !== R.retryApprovalDigest('b'.repeat(64), { max: 2, withinHours: 24 })
    && /^[0-9a-f]{64}$/.test(R.retryApprovalDigest(d0, { max: 2, withinHours: 24 })));

// ── what counts as passing ─────────────────────────────────────────────────
const T = (status, statusReason) => R.transientReason({ status, statusReason });
check('never delivered before the window closed is passing', T('CANCELED', 'window_closed') === 'window_closed');
check('expired, a RustDesk session, or a session that could not be read are passing', T('NOT_EXECUTED', 'expired') === 'expired' && T('NOT_EXECUTED', 'remote_session_open') === 'remote_session_open' && T('NOT_EXECUTED', 'session_state_unknown') === 'session_state_unknown');
check('a failed download is passing', T('FAILED', 'download_failed') === 'download_failed');
for (const [s, r] of [['SUCCEEDED', null], ['FAILED', 'install_failed'], ['FAILED', 'hash_mismatch'], ['FAILED', null], ['UNKNOWN', null], ['UNKNOWN', 'expired'],
  ['REFUSED_BY_ENDPOINT', 'expired'], ['REFUSED_BY_ENDPOINT', 'managed_elsewhere'], ['NOT_EXECUTED', 'paused'], ['NOT_EXECUTED', 'protected_program'], ['CANCELED', null], ['CANCELED', 'revoked'], ['CANCELED', 'expired'], ['PENDING', null], ['DISPATCHED', null]]) {
  check(`${s}/${r ?? '—'} is never retried`, T(s, r) === null);
}

// ── when ────────────────────────────────────────────────────────────────────
const A = { max: 2, withinHours: 24 };
const H = 3_600_000, M = 60_000;
const now = new Date('2026-12-02T12:00:00Z');
const base = { reason: 'remote_session_open', allowance: A, used: 0, rootNotAfter: new Date(now.getTime() - H), windowMs: 4 * H, endedAt: new Date(now.getTime() - 20 * M), lastSeenAt: new Date(now.getTime() - M), reporting: true, now };
let d = R.retryDue(base);
check('a session that was open 20 minutes ago is due, from now', d.due && d.window.notBefore.getTime() === now.getTime() && d.window.notAfter.getTime() === now.getTime() + 4 * H);
d = R.retryDue({ ...base, endedAt: new Date(now.getTime() - 5 * M) });
check('a failure on the computer waits 15 minutes first', !d.due && !d.final, JSON.stringify(d));
d = R.retryDue({ ...base, endedAt: new Date(now.getTime() - 5 * M), delayMs: 0 });
check('the wait is a parameter (the sweep shortens it only under NODE_ENV=test)', d.due);
d = R.retryDue({ ...base, reporting: false });
check('a device that is not reporting waits', !d.due && !d.final);
d = R.retryDue({ ...base, reason: 'window_closed', endedAt: new Date(now.getTime() - M), lastSeenAt: new Date(now.getTime() - 2 * M) });
check('a plan nobody delivered waits for the device to report after the window closed', !d.due && !d.final, JSON.stringify(d));
d = R.retryDue({ ...base, reason: 'window_closed', endedAt: new Date(now.getTime() - 2 * M), lastSeenAt: new Date(now.getTime() - M) });
check('…and is due as soon as it has, with no 15-minute wait', d.due);
d = R.retryDue({ ...base, used: 2 });
check('two retries used is final', !d.due && d.final);
d = R.retryDue({ ...base, used: 1, allowance: { max: 1, withinHours: 24 } });
check('one allowed and one used is final', !d.due && d.final);
d = R.retryDue({ ...base, rootNotAfter: new Date(now.getTime() - 24 * H + 20 * M) });
check('less than 30 minutes of the 24-hour horizon left is final', !d.due && d.final, JSON.stringify(d));
d = R.retryDue({ ...base, rootNotAfter: new Date(now.getTime() - 22 * H) });
check('a retry window never ends past the horizon', d.due && d.window.notAfter.getTime() === now.getTime() + 2 * H);

// ── what the signer checks (the bounds are shared) ─────────────────────────
const parent = {
  jobId: 'p'.repeat(32), action: { id: 'windows.service.start', version: 1 }, params: { service: 'Spooler' }, reason: 'stuck',
  requestedBy: { userId: 'u1', name: 'Dana', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, policy: { risk: 'low', approvalsRequired: 1, customerSignoff: false },
  targets: [{ endpointId: 'e1', businessId: 'b', businessName: 'B', hostname: 'H1', deviceClass: 'WORKSTATION', rustdeskId: '1', deviceSecretSha256: 'c'.repeat(64) }],
  window: { notBefore: new Date(now.getTime() - 5 * H).toISOString(), notAfter: new Date(now.getTime() - H).toISOString() },
};
const retry = (over = {}) => ({ ...parent, jobId: 'r'.repeat(32), window: { notBefore: now.toISOString(), notAfter: new Date(now.getTime() + 4 * H).toISOString() }, ...over });
const P = (r, used = () => 0) => R.retryPlanProblem(parent, A, r, used, now)?.code ?? null;
check('the same plan, a new job id and a window from now is a retry', P(retry()) === null);
check('…but not the same job id', P(retry({ jobId: parent.jobId })) === 'retry_mismatch');
check('…nor a window ending more than 24 hours after the approved one', P(retry({ window: { notBefore: now.toISOString(), notAfter: new Date(now.getTime() - H + 24 * H + M).toISOString() } })) === 'retry_window');
check('…nor one opening before the approved one', P(retry({ window: { notBefore: new Date(now.getTime() - 6 * H).toISOString(), notAfter: now.toISOString() } })) === 'retry_window');
check('…nor a script', P(retry({ script: { allowlistId: 'x' } })) === 'retry_not_allowed');
check('…nor a third on a computer', P(retry(), () => 2) === 'retry_limit');

// ── static: the request, the sweep, the switch ─────────────────────────────
const svc = src('actions/actions.service.ts');
const sweep = src('actions/action-retry.service.ts');
check('a request asks for retries only when told to (no default)', /retry: z\.boolean\(\)\.optional\(\),/.test(svc) && !/retry: z\.boolean\(\)\.default/.test(svc));
check('createPlan refuses an action not safe to repeat, and every plan but a person\'s plain request, before anything is signed',
  /const why = retryRefusal\(action\);\s*if \(why\) throw new BadRequestException\(\{ code: 'RETRY_NOT_SAFE'/.test(svc)
    && /if \(origin\.via !== 'portal' \|\| r\.underPolicy \|\| r\.deployment \|\| r\.softwareDeployment \|\| r\.script \|\| r\.retryOf\)/.test(svc)
    && svc.indexOf("code: 'RETRY_NOT_SAFE'") < svc.indexOf('this.signer.submit(plan, allowance)'));
check('an older signer is refused, and one that did not record the allowance is cancelled', /caps\.body\.retries !== 1\) throw new ConflictException\(\{ code: 'SIGNER_TOO_OLD'/.test(svc) && /await this\.signer\.cancel\(plan\.jobId\)/.test(svc));
check('ACTION_RETRY_SWEEP=off is exact', /process\.env\.ACTION_RETRY_SWEEP !== 'off'/.test(sweep));
check('the shortened wait is honoured only under NODE_ENV=test', /process\.env\.NODE_ENV === 'test' && Number\.isFinite\(t\)/.test(sweep));
check('a target is claimed by one conditional update from no decision', /updateMany\(\{ where: \{ id: t\.id, retryState: null \}, data: \{ retryState: 'claimed'/.test(sweep));
check('the sweep waits out an actions pause before it claims', sweep.indexOf("this.containment.blocking('actions'") > 0 && sweep.indexOf("this.containment.blocking('actions'") < sweep.indexOf("retryState: 'claimed'"));
check('a retry is made only through createPlan, as the requester, naming its root', /this\.actions\.createPlan\(actor, \{[\s\S]*?retryOf: \{ rootId: root\.id, attempt, rootPlan \},/.test(sweep) && /this\.actors\.contextFor\(root\.requestedById/.test(sweep));
check('the sweep writes no ActionJob and never calls the signer itself', !/actionJob\.(create|update|upsert|delete)/.test(sweep) && !/signer\./.test(sweep));
check('every outcome is audited on the root job', ['ACTION_RETRY_REQUESTED', 'ACTION_RETRY_REFUSED', 'ACTION_RETRY_EXHAUSTED'].every((a) => sweep.includes(`'${a}'`)));
const runE2e = readFileSync(join(here, '..', '..', '..', 'scripts', 'run-e2e.sh'), 'utf8');
const ui = readFileSync(join(here, '..', '..', 'web', 'scripts', 'e2e-ui.mjs'), 'utf8');
check('run-e2e.sh exports the switch and passes it to the scratch API; e2e-ui sets it; the posture names it',
  /^export ACTION_RETRY_SWEEP=off$/m.test(runE2e) && / ACTION_RETRY_SWEEP=off /.test(runE2e) && /ACTION_RETRY_SWEEP: 'off'/.test(ui) && /name: 'ACTION_RETRY_SWEEP'/.test(src('admin/host-security/posture.ts')));
const mig = readFileSync(join(here, '..', 'prisma', 'migrations', '0111_action_retry', 'migration.sql'), 'utf8');
check('0111 bounds the allowance and the attempt, and keeps a retry from allowing retries', /"retryMax" BETWEEN 1 AND 2/.test(mig) && /"retryAttempt" BETWEEN 1 AND 2/.test(mig) && /"retryOfId" IS NOT NULL AND "retryAttempt" IS NOT NULL AND "retryMax" IS NULL/.test(mig));
check('0111 closes the target\'s retry states', /"retryState" IN \('claimed', 'requested', 'refused', 'exhausted'\)/.test(mig));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`✓ ${passed} action-retry checks passed`);

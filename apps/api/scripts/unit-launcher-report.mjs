#!/usr/bin/env node
// Tests for the desktop launcher's reports (0.200, §195, ra.launcher-transport-report):
//
//   - session-state.ts: the launcher may report a client opening or failing
//     to start and nothing more; neither is a connection or an end, and a
//     launch failure after a confirmed connection is not applied.
//   - connect-timeline.ts: the launcher's transport reports say whose they
//     are; what it saw of RustDesk (process, exit code, --config) is put in
//     words from closed lists only; what Rem0te cannot see stays four items.
//   - The report DTO takes exactly the Connect script's reason lists, and
//     events the launcher cannot see are not in its list.
//   - The Rust launcher sends the same event and reason names (report.rs).
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-launcher-report.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(API, 'dist', ...p));
const S = dist('sessions', 'session-state.js');
const T = dist('sessions', 'connect-timeline.js');
const D = dist('launcher', 'dto', 'launcher.dto.js');

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const NOW = Date.UTC(2026, 11, 14, 12, 0, 0);
const MIN = 60_000;
const d = (m) => new Date(NOW - m * MIN);

section('State: what the launcher may move');
{
  const snap = (o = {}) => ({ status: 'LAUNCHER_ACKNOWLEDGED', createdAt: d(10), launchRequestedAt: d(10), launcherAckAt: d(9), clientOpenedAt: null, connectionConfirmedAt: null, endedAt: null, statusSource: 'server', lastSignalAt: null, timingQuality: 'UNKNOWN', ...o });
  const ev = (type) => ({ type, source: 'launcher', receivedAt: new Date(NOW) });
  const allowed = Object.entries(S.ALLOWED_SOURCES).filter(([, src]) => src.includes('launcher')).map(([k]) => k).sort();
  check(JSON.stringify(allowed) === JSON.stringify(['client_launch_failed', 'client_opened', 'launcher_acknowledged']), 'the launcher may say only that it opened, that RustDesk started, or that it did not', allowed.join());
  for (const t of ['connection_confirmed', 'disconnected', 'technician_completed', 'timeout_ended']) {
    check(S.applySessionEvent(snap(), ev(t)).applied === false, `${t} from the launcher is refused (source_not_allowed)`);
  }
  const o = S.applySessionEvent(snap(), ev('client_opened'));
  check(o.applied && o.patch.status === 'CLIENT_OPENED' && !('connectionConfirmedAt' in o.patch), 'client_opened: Client opened, never a confirmation', JSON.stringify(o.patch));
  const f = S.applySessionEvent(snap({ status: 'CLIENT_OPENED', clientOpenedAt: d(8) }), ev('client_launch_failed'));
  check(f.applied && f.patch.status === 'FAILED' && f.patch.duration === null, 'client_launch_failed before any confirmation: Failed, no duration');
  const c = S.applySessionEvent(snap({ status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: d(5) }), ev('client_launch_failed'));
  check(!c.applied && c.reason === 'already_confirmed' && Object.keys(c.patch).length === 0, 'after the agent confirmed a connection, a launch failure ends nothing', JSON.stringify(c));
  const cs = S.applySessionEvent(snap({ status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: d(5) }), { ...ev('client_launch_failed'), source: 'connect_script' });
  check(!cs.applied, '…from the Connect script either');
  const tf = S.applySessionEvent(snap({ status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: d(5) }), { type: 'technician_failed', source: 'technician', receivedAt: new Date(NOW) });
  check(tf.applied && tf.patch.status === 'SESSION_COMPLETED', 'the technician saying it failed after a confirmation still ends it, as before');
}

section('Timeline: the launcher\'s observations, in words');
{
  const row = (o = {}) => ({ status: 'CLIENT_OPENED', statusSource: 'launcher', createdAt: d(10), launchRequestedAt: d(10), launcherAckAt: d(9), clientOpenedAt: d(8), connectionConfirmedAt: null, endedAt: null, completedAt: null, endReason: null, endInferred: false, launcherToken: { createdAt: d(10), usedAt: d(9) }, ...o });
  const ev = (event, source, m, metadata = null, applied = true) => ({ event, source, occurredAt: d(m), timestamp: d(m), applied, metadata });
  const base = [ev('launcher_acknowledged', 'server', 9), ev('client_opened', 'launcher', 8, { config: 'applied' })];
  const run = T.legacyTimeline(row(), [...base, ev('client_process_observed', 'launcher', 8, { process: 'running', observedMs: 4000 }, false), ev('transport_reported', 'launcher', 8, { reason: 'rendezvous_unreachable' }, false)]);
  check(run.steps.find((s) => s.step === 'client_opened')?.by === 'the launcher' && /not a connection/.test(run.steps.find((s) => s.step === 'client_opened').note), 'Client opened is said by the launcher, and is not a connection');
  check(run.transport.length === 1 && run.transport[0].by === 'the launcher' && run.transport[0].reason === 'rendezvous_unreachable', 'a transport report says it was the launcher\'s', JSON.stringify(run.transport));
  check(run.client?.process === 'running' && run.client.config === 'applied' && /still running 4 s/.test(run.client.text) && /pointed RustDesk at this server/.test(run.client.text) && /not reported/.test(run.client.text),
    'still running: said, with --config, and that what RustDesk showed is not reported', run.client?.text);
  check(!run.steps.some((s) => s.step === 'connected') && /has not confirmed/.test(run.status), 'no Connected', run.status);
  const ex0 = T.legacyTimeline(row(), [...base, ev('client_process_observed', 'launcher', 8, { process: 'exited', exitCode: 0, observedMs: 900 }, false)]);
  check(/exited within 1 s with code 0/.test(ex0.client.text) && /already running/.test(ex0.client.text) && /cannot see/.test(ex0.client.text), 'exit code 0: the usual hand-off, and the launcher cannot see the rest', ex0.client.text);
  const ex1 = T.legacyTimeline(row(), [...base, ev('client_process_observed', 'launcher', 8, { process: 'exited', exitCode: 3, observedMs: 900 }, false)]);
  check(/with code 3/.test(ex1.client.text) && /cannot tell why/.test(ex1.client.text) && ex1.client.exitCode === 3, 'another code: a number the OS gave, never a meaning', ex1.client.text);
  const sig = T.legacyTimeline(row(), [...base, ev('client_process_observed', 'launcher', 8, { process: 'exited', exitCode: null, observedMs: 900 }, false)]);
  check(/without an exit code/.test(sig.client.text), 'exited without a code (a signal): said so');
  const odd = T.legacyTimeline(row(), [ev('client_opened', 'launcher', 8, { config: 'maybe' }), ev('client_process_observed', 'launcher', 8, { process: 'crashed', exitCode: 'x' }, false)]);
  check(odd.client.config === null && odd.client.process === null && odd.client.exitCode === null && /did not report what became of the process/.test(odd.client.text), 'unlisted values are not repaired: unknown', JSON.stringify(odd.client));
  const spoof = T.legacyTimeline(row({ statusSource: 'connect_script' }), [ev('client_opened', 'connect_script', 8), ev('client_process_observed', 'connect_script', 8, { process: 'running' }, false)]);
  check(spoof.client === null, 'only the launcher\'s own events are read as its observations');
  const sc = T.legacyTimeline(row({ statusSource: 'connect_script' }), [ev('client_opened', 'connect_script', 8), ev('transport_reported', 'connect_script', 8, { reason: 'relay_unreachable' }, false)]);
  check(sc.transport[0].by === 'the Connect script' && sc.client === null, 'the Connect script\'s reports are still its own');
  const lf = T.legacyTimeline(row({ status: 'FAILED', endedAt: d(7) }), [ev('client_launch_failed', 'launcher', 7, { reason: 'client_start_failed', detail: 'x' })]);
  check(lf.failure.reason === 'client_start_failed' && lf.failure.by === 'the launcher', 'a launch failure is the launcher\'s, with its listed reason');
  const lfn = T.legacyTimeline(row({ status: 'FAILED', endedAt: d(7) }), [ev('client_launch_failed', 'launcher', 7, {})]);
  check(/The launcher reported a failure without a listed reason/.test(lfn.failure.text), '…or says it had none');
  check([run, ex0, ex1, sig, odd, spoof, sc, lf].every((t) => t.cannotSee.length === 4 && t.consent.enforced === false), 'every timeline still says what Rem0te cannot see (four) and that consent is not enforced');
  check(T.LEGACY_CANNOT_SEE.some((c) => /Connect script or launcher/.test(c)) && T.LEGACY_CANNOT_SEE.some((c) => /launcher watches the process it started for a few seconds only/.test(c)), 'what Rem0te cannot see names the launcher\'s limits');
}

section('The report DTO and the Rust launcher speak the same closed lists');
{
  check(JSON.stringify(D.LAUNCHER_REPORT_EVENTS) === JSON.stringify(['client_opened', 'client_launch_failed', 'transport_reported', 'client_process_observed']), 'four events, none of them a connection, consent or an end');
  check(JSON.stringify(T.LAUNCHER_CONFIG_STATES) === JSON.stringify(['applied', 'failed', 'timed_out', 'not_sent']) && JSON.stringify(T.LAUNCHER_PROCESS_STATES) === JSON.stringify(['running', 'exited']), 'the --config and process lists');
  const rs = readFileSync(join(ROOT, 'apps', 'launcher', 'src-tauri', 'src', 'report.rs'), 'utf8');
  const reasons = [...rs.matchAll(/reason: "([a-z_]+)"/g)].map((m) => m[1]);
  check(reasons.length > 0 && reasons.every((r) => [...T.LAUNCH_FAILURE_REASONS, ...T.TRANSPORT_REASONS].includes(r)), 'every reason report.rs sends is on the server\'s lists', reasons.join());
  check(/pub enum ConfigOutcome \{\s*Applied,\s*Failed,\s*TimedOut,\s*NotSent,\s*\}/.test(rs) && /#\[serde\(tag = "event", rename_all = "snake_case"\)\]\s*pub enum Report \{\s*ClientOpened \{[\s\S]*?ClientLaunchFailed \{[\s\S]*?TransportReported \{[\s\S]*?ClientProcessObserved \{/.test(rs),
    'its events and --config outcomes are the server\'s, by serde\'s snake_case');
  check(!/connection_confirmed|disconnected|consent/.test(rs.replace(/\/\/.*$/gm, '')), 'report.rs has no code that could say connected, ended or consent');
}

console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);

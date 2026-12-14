#!/usr/bin/env node
// Tests for remote support and agent health (0.171, §161):
//
//   - remote-health/facts.ts: three facts, each with its own state and age,
//     never one "online"; unknown and stale evidence read as Unknown, never
//     as fine; HEARTBEAT_STALE_MS is the check-in window.
//   - remote-health/repair.ts: the local repair path is chosen from facts,
//     every command comes from the closed table, the portal host is the one
//     substitution and only when it passes HOST_RE, and the table holds no
//     removal, download-and-run or protection switch.
//   - sessions/connect-timeline.ts: the Legacy Connect stages as evidence
//     allows; "Connected" only with a confirmation, labelled by who saw it;
//     reasons parsed strictly; every timeline says what Rem0te cannot see
//     and that Legacy Connect enforces no consent.
//   - The web copies (lib/remote-health.ts) agree with the API's lists, and
//     migration 0152's CHECK names the same reasons.
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-remote-health.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(API, 'dist', ...p));
const F = dist('remote-health', 'facts.js');
const R = dist('remote-health', 'repair.js');
const T = dist('sessions', 'connect-timeline.js');
const C = dist('common', 'connectivity.js');

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const NOW = Date.UTC(2026, 11, 10, 12, 0, 0);
const MIN = 60_000;

section('Check-in: the heartbeat window, its age, never "online"');
{
  check(F.HEARTBEAT_STALE_MS === C.HEARTBEAT_STALE_MS && F.HEARTBEAT_STALE_MS === 30 * MIN, 'the window is §49\'s HEARTBEAT_STALE_MS (30 min)');
  const cur = F.checkInFact(new Date(NOW - 4 * MIN), NOW);
  check(cur.state === 'current' && cur.ageMs === 4 * MIN && cur.at === new Date(NOW - 4 * MIN).toISOString(), 'four minutes ago is current, with its time and age', JSON.stringify(cur));
  const edge = F.checkInFact(new Date(NOW - 30 * MIN), NOW);
  const past = F.checkInFact(new Date(NOW - 30 * MIN - 1), NOW);
  check(edge.state === 'current' && past.state === 'stale', 'exactly the window is current, a millisecond past it is stale');
  const never = F.checkInFact(null, NOW);
  check(never.state === 'never' && never.at === null && never.ageMs === null, 'no check-in is "never", with no time');
  check(F.checkInFact('not a date', NOW).state === 'never', 'an unreadable time is never, not current');
  check(!/online/i.test(cur.label + past.label + never.label), 'no check-in label says "online"');
  check(/RustDesk/.test(past.detail), 'a stale check-in says it says nothing about RustDesk');
}

section('Relay: probed from this server, Unknown unless fresh');
{
  const ok = { configured: true, checkedAt: NOW - 30_000, rendezvous: true, relay: true };
  check(F.relayFact(ok, null, NOW).state === 'reachable', 'both ports answering is reachable');
  check(F.relayFact({ ...ok, relay: false }, null, NOW).state === 'partial' && F.relayFact({ ...ok, relay: false }, null, NOW).label === 'Relay down', 'hbbr down is partial (Relay down)');
  check(F.relayFact({ ...ok, rendezvous: false }, null, NOW).label === 'Rendezvous down', 'hbbs down is partial (Rendezvous down)');
  check(F.relayFact({ ...ok, rendezvous: false, relay: false }, null, NOW).state === 'unreachable', 'neither is unreachable');
  check(F.relayFact({ configured: false, checkedAt: null, rendezvous: null, relay: null }, null, NOW).state === 'unknown', 'not configured is Unknown');
  check(F.relayFact({ configured: true, checkedAt: null, rendezvous: null, relay: null }, null, NOW).state === 'unknown', 'never probed is Unknown');
  const old = F.relayFact({ ...ok, checkedAt: NOW - F.RELAY_FRESH_MS - 1 }, null, NOW);
  check(old.state === 'unknown' && old.at !== null, 'a probe past RELAY_FRESH_MS is Unknown, and keeps its time', JSON.stringify(old));
  check(/not from the device/.test(F.relayFact(ok, null, NOW).detail), 'a reachable relay says it is seen from the server, not the device');
  check(/answered/.test(F.relayFact(ok, { at: NOW - MIN, answered: true }, NOW).detail) && !/presence/.test(F.relayFact(ok, { at: NOW - 10 * MIN, answered: true }, NOW).detail),
    'a fresh presence answer is mentioned; an old one is not');
}

section('Transport: hbbs registration, Unknown unless asked recently');
{
  const p = (registered, ago = MIN, answered = true) => ({ at: NOW - ago, answered, registered });
  check(F.transportFact({ hasRustdeskId: true, presence: p(true), lastRegisteredAt: null }, NOW).state === 'registered', 'registered when hbbs said so recently');
  check(F.transportFact({ hasRustdeskId: true, presence: p(false), lastRegisteredAt: null }, NOW).state === 'not_registered', 'not registered when hbbs said so recently');
  check(F.transportFact({ hasRustdeskId: true, presence: p(null, MIN, false), lastRegisteredAt: null }, NOW).state === 'unknown', 'hbbs not answering is Unknown, never not registered');
  check(F.transportFact({ hasRustdeskId: true, presence: p(true, F.PRESENCE_FRESH_MS + 1), lastRegisteredAt: null }, NOW).state === 'unknown', 'an answer past PRESENCE_FRESH_MS is Unknown');
  check(F.transportFact({ hasRustdeskId: true, presence: null, lastRegisteredAt: null }, NOW).state === 'unknown', 'never asked is Unknown');
  check(F.transportFact({ hasRustdeskId: false, presence: p(true), lastRegisteredAt: null }, NOW).state === 'unknown', 'no RustDesk ID is Unknown');
  const last = new Date(NOW - 2 * 3_600_000);
  const nr = F.transportFact({ hasRustdeskId: true, presence: p(false), lastRegisteredAt: last }, NOW);
  check(/Last seen registered 2 h ago/.test(nr.detail), 'not registered says when it was last seen registered', nr.detail);
  check(/does not prove a session will connect/.test(F.transportFact({ hasRustdeskId: true, presence: p(true), lastRegisteredAt: null }, NOW).detail), 'registered says it does not prove a session would connect');
}

section('Three facts, never one');
{
  const h = F.remoteHealth({ lastSeenAt: new Date(NOW - 40 * MIN), relay: { configured: true, checkedAt: NOW, rendezvous: true, relay: true }, relayPresence: null,
    transport: { hasRustdeskId: true, presence: { at: NOW, answered: true, registered: true }, lastRegisteredAt: null } }, NOW);
  check(h.checkIn.state === 'stale' && h.transport.state === 'registered' && h.relay.state === 'reachable', 'a silent agent and a registered RustDesk are reported side by side');
  check(Object.keys(h).sort().join() === 'checkIn,computedAt,relay,transport', 'the answer has exactly the three facts and its time — no "online" field', Object.keys(h).join());
  const l = F.listFacts({ lastSeenAt: null, transport: { hasRustdeskId: true, presence: null, lastRegisteredAt: new Date(NOW - MIN) } }, NOW);
  check(l.checkIn.state === 'never' && l.transport.state === 'unknown' && l.transport.lastRegisteredAt === new Date(NOW - MIN).toISOString(), 'the list\'s two facts keep the last registration time beside an Unknown', JSON.stringify(l));
  check(JSON.stringify(F.CHECK_IN_STATES) === '["current","stale","never"]' && JSON.stringify(F.RELAY_STATES) === '["reachable","partial","unreachable","unknown"]' && JSON.stringify(F.TRANSPORT_STATES) === '["registered","not_registered","unknown"]', 'the closed state lists');
}

section('Registered, but not answering (0.198.0): a note beside the facts');
{
  const reg = F.transportFact({ hasRustdeskId: true, presence: { at: NOW - 10_000, answered: true, registered: true }, lastRegisteredAt: null }, NOW);
  const notReg = F.transportFact({ hasRustdeskId: true, presence: { at: NOW - 10_000, answered: true, registered: false }, lastRegisteredAt: null }, NOW);
  const unk = F.transportFact({ hasRustdeskId: true, presence: null, lastRegisteredAt: null }, NOW);
  const cur = F.checkInFact(new Date(NOW - 2 * MIN), NOW), stale = F.checkInFact(new Date(NOW - 40 * MIN), NOW);
  const att = (o = {}) => ({ at: new Date(NOW - 5 * MIN), clientOpenedAt: new Date(NOW - 5 * MIN), confirmedAt: null, status: 'CLIENT_OPENED', ...o });
  const n = F.connectNote(reg, cur, att(), NOW);
  check(n?.kind === 'registered_not_answering' && n.attemptAt === new Date(NOW - 5 * MIN).toISOString() && /^Registered, but not answering: your Connect 5 min ago/.test(n.text), 'registered, opened five minutes ago, unconfirmed: the note, with when', JSON.stringify(n));
  check(/send to the server/.test(n.text) && /restart the device or its RustDesk service/.test(n.text) && !/without Rem0te seeing it/.test(n.text), '…it says what registration shows, and what to do; with the agent checking in it adds nothing about confirmation');
  check(/without Rem0te seeing it/.test(F.connectNote(reg, stale, att(), NOW)?.text ?? ''), 'agent silent: it says Rem0te could not have confirmed the connection');
  check(F.connectNote(reg, cur, null, NOW) === null, 'no Connect: no note');
  check(F.connectNote(notReg, cur, att(), NOW) === null && F.connectNote(unk, cur, att(), NOW) === null, 'not registered, or unknown: no note (Transport says it)');
  check(F.connectNote(reg, cur, att({ confirmedAt: new Date(NOW - 4 * MIN) }), NOW) === null && F.connectNote(reg, cur, att({ status: 'SESSION_STARTED' }), NOW) === null, 'confirmed: no note');
  check(F.connectNote(reg, cur, att({ status: 'CANCELED' }), NOW) === null, 'cancelled by the technician: no note');
  check(F.connectNote(reg, cur, att({ clientOpenedAt: null }), NOW) === null, 'RustDesk never opened: no note (the Connect timeline says why)');
  check(F.connectNote(reg, cur, att({ clientOpenedAt: new Date(NOW - F.CONNECT_CONFIRM_GRACE_MS + 1) }), NOW) === null
    && F.connectNote(reg, cur, att({ clientOpenedAt: new Date(NOW - F.CONNECT_CONFIRM_GRACE_MS) }), NOW) !== null, 'inside the two-minute grace: too soon; at it: the note');
  check(F.connectNote(reg, cur, att({ at: new Date(NOW - F.CONNECT_NOTE_WINDOW_MS - 1) }), NOW) === null && F.CONNECT_NOTE_WINDOW_MS === 2 * 60 * MIN, 'a Connect asked for over two hours ago: no note');
  check(F.connectNote(reg, cur, att({ status: 'FAILED' }), NOW)?.kind === 'registered_not_answering' && F.connectNote(reg, cur, att({ status: 'STATUS_UNKNOWN' }), NOW)?.kind === 'registered_not_answering',
    'reported failed, or timed out unknown: the note (no confirmation came)');
  check(F.connectNote(reg, cur, att({ clientOpenedAt: 'garbage' }), NOW) === null, 'an unreadable time: no note');
  check(JSON.stringify(F.TRANSPORT_STATES) === JSON.stringify(['registered', 'not_registered', 'unknown']), 'the transport states are unchanged: the note is not a fourth');
}

section('Local repair: from facts, closed commands, display only');
{
  const base = { platform: 'windows', agent: 'standard', checkIn: 'stale', transport: 'registered', updateTrust: 'legacy_allowed', migration: null, candidateSecret: false, noDeviceSecret: false, trayPaired: true, portalHost: 'portal.example.com' };
  const ids = (p) => p.steps.map((s) => s.id);
  const ok = R.repairPlan({ ...base, checkIn: 'current' });
  check(ok.needed === false && ok.steps.length === 0, 'an agent checking in needs no repair');
  const std = R.repairPlan(base);
  check(std.needed && ids(std).join() === 'reachable_silent,task_query,task_run,tray,reinstall', 'a silent standard Windows agent with RustDesk registered', ids(std).join());
  const off = R.repairPlan({ ...base, transport: 'not_registered' });
  check(ids(off)[0] === 'power_network' && ids(off).includes('rustdesk_service'), 'not registered either: is it on, and is RustDesk running', ids(off).join());
  const unk = R.repairPlan({ ...base, transport: 'unknown' });
  check(/cannot tell/.test(unk.steps[0].detail), 'an Unknown transport is said as such, never as off');
  const so = R.repairPlan({ ...base, updateTrust: 'signed_only' });
  check(ids(so).includes('signed_only'), 'Signed only: move it to the signed agent');
  const sig = R.repairPlan({ ...base, agent: 'signed', migration: { state: 'fetched', fetched: true } });
  check(ids(sig).join() === 'reachable_silent,signed_status,task_query,migration_rescue,signed_update,tray,reinstall', 'a silent signed agent, with a fetched migration', ids(sig).join());
  const rescue = sig.steps.find((s) => s.id === 'migration_rescue').commands.find((c) => c.id === 'win_migrate_rescue');
  check(rescue.text.endsWith('--portal portal.example.com'), 'the rescue names this portal', rescue.text);
  const bad = R.repairPlan({ ...base, agent: 'signed', migration: { state: 'fetched', fetched: true }, portalHost: 'evil.example.com; rm -rf /' });
  check(bad.steps.find((s) => s.id === 'migration_rescue').commands[0].text.endsWith('--portal <portal host>'), 'a host that fails HOST_RE keeps the placeholder');
  const cand = R.repairPlan({ ...base, checkIn: 'current', candidateSecret: true });
  check(cand.needed && ids(cand)[0] === 'accept_secret' && cand.steps[0].who === 'console', 'a waiting device secret is fixed from the console, first');
  check(ids(R.repairPlan({ ...base, agent: 'none' })).join() === 'install_agent', 'no agent: install it');
  check(ids(R.repairPlan({ ...base, platform: 'linux', trayPaired: null })).join() === 'reachable_silent,linux_timer,linux_run,reinstall', 'Linux');
  check(ids(R.repairPlan({ ...base, platform: 'macos', trayPaired: null })).join() === 'reachable_silent,mac_daemon,mac_run,reinstall', 'macOS');
  const all = Object.values(R.REPAIR_COMMANDS).map((c) => c.text).join('\n');
  check(!/\b(Remove-Item|rm\s|del\s|Uninstall|Invoke-WebRequest|Invoke-Expression|iex\b|curl|wget|Set-MpPreference|Disable-|netsh|bootout|disable)/i.test(all), 'no command removes, downloads, runs downloaded code or turns protection off', all);
  const every = [base, { ...base, agent: 'signed', migration: { fetched: true } }, { ...base, platform: 'linux' }, { ...base, platform: 'macos' }, { ...base, candidateSecret: true, noDeviceSecret: true }]
    .flatMap((f) => R.repairPlan(f).steps.flatMap((s) => s.commands));
  check(every.every((c) => c.id in R.REPAIR_COMMANDS && (c.text === R.REPAIR_COMMANDS[c.id].text || c.id === 'win_migrate_rescue')), 'every command a plan names is the table\'s, word for word');
  check(every.every((c) => R.REPAIR_WHO.length === 3) && R.repairPlan(base).steps.every((s) => R.REPAIR_WHO.includes(s.who)), 'every step says who does it, from the closed list');
  check(/Rem0te runs none of these/.test(R.REPAIR_NOTE), 'the plan says Rem0te runs none of it');
  const docs = readFileSync(join(ROOT, 'docs', 'troubleshooting.md'), 'utf8');
  const missing = Object.entries(R.REPAIR_COMMANDS).filter(([, c]) => !docs.includes(c.text)).map(([k]) => k);
  check(missing.length === 0, 'every command is written in docs/troubleshooting.md word for word', missing.join(', '));
}

section('Legacy Connect timeline: evidence only');
{
  const d = (m) => new Date(NOW - m * MIN);
  const row = (o = {}) => ({ status: 'LAUNCH_REQUESTED', statusSource: 'server', createdAt: d(10), launchRequestedAt: d(10), launcherAckAt: null, clientOpenedAt: null, connectionConfirmedAt: null, endedAt: null, completedAt: null, endReason: null, endInferred: false, launcherToken: null, ...o });
  const ev = (event, source, m, metadata = null, applied = true) => ({ event, source, occurredAt: d(m), timestamp: d(m), applied, metadata });
  const steps = (t) => t.steps.map((s) => s.step).join();
  const a = T.legacyTimeline(row(), [ev('launch_requested', 'server', 10)]);
  check(steps(a) === 'requested,authorized' && a.current === 'authorized' && /nothing has opened/.test(a.status), 'requested, authorized; nothing claimed after', JSON.stringify(a.steps));
  const early = T.legacyTimeline(row({ launchRequestedAt: new Date(NOW - 10 * MIN - 2) }), []);
  check(steps(early) === 'requested,authorized', 'authorized never reads as before requested, whichever time was written first', steps(early));
  const o = T.legacyTimeline(row({ status: 'CLIENT_OPENED', launcherAckAt: d(9), clientOpenedAt: d(8) }), [ev('launcher_acknowledged', 'connect_script', 9), ev('client_opened', 'connect_script', 8)]);
  check(steps(o) === 'requested,authorized,launcher_opened,client_opened' && !o.steps.some((s) => s.step === 'connected') && /not a connection/.test(o.steps[3].note), 'an opened client is never a connection');
  const tech = T.legacyTimeline(row({ status: 'SESSION_STARTED', statusSource: 'technician', connectionConfirmedAt: d(5) }), [ev('connection_confirmed', 'technician', 5)]);
  check(/reported by the technician/.test(tech.status) && /agent has not seen/.test(tech.steps.find((s) => s.step === 'connected').note), 'a technician\'s "connected" is labelled as theirs');
  const agent = T.legacyTimeline(row({ status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: d(5) }), [ev('connection_confirmed', 'endpoint_agent', 5)]);
  check(/seen by the device/.test(agent.status), 'the agent\'s confirmation says the agent saw it');
  const fl = T.legacyTimeline(row({ status: 'FAILED', endedAt: d(3) }), [ev('client_launch_failed', 'connect_script', 3, { reason: 'client_download_failed', detail: 'x' })]);
  check(fl.current === 'failed' && fl.failure.reason === 'client_download_failed' && /download/.test(fl.status), 'a script failure carries its listed reason', JSON.stringify(fl.failure));
  const odd = T.legacyTimeline(row({ status: 'FAILED', endedAt: d(3) }), [ev('technician_failed', 'technician', 3, { reason: 'Wrong_Password' })]);
  check(odd.failure.reason === null && /without a reason/.test(odd.failure.text), 'an unlisted reason is not repaired: no reason');
  const tr = T.legacyTimeline(row(), [ev('transport_reported', 'connect_script', 9, { reason: 'relay_unreachable' }, false), ev('transport_reported', 'connect_script', 9, { reason: 'bogus' }, false)]);
  check(tr.transport.length === 1 && tr.transport[0].reason === 'relay_unreachable' && tr.current === 'transport', 'a transport report is shown; an unlisted one is dropped');
  const al = T.legacyTimeline(row(), [ev('transport_at_launch', 'server', 10, { state: 'not_registered' }, false)]);
  check(al.atLaunch?.state === 'not_registered' && /did not have/.test(al.atLaunch.text), 'what hbbs said at launch');
  check(T.legacyTimeline(row(), [ev('transport_at_launch', 'server', 10, { state: 'online!' }, false)]).atLaunch.state === 'unknown', 'an unknown at-launch state reads as unknown');
  const un = T.legacyTimeline(row({ status: 'STATUS_UNKNOWN', completedAt: d(1) }), []);
  check(un.current === 'unknown' && /nothing confirmed or failed/.test(un.status), 'timed out with no signal is Unknown, never connected or failed');
  const every = [a, o, tech, agent, fl, tr, al, un];
  check(every.every((t) => t.cannotSee.length === 4 && t.consent.enforced === false && /enforces no consent/.test(t.consent.text)), 'every timeline says what Rem0te cannot see and that consent is not enforced');
  check(T.parseReason(T.TECHNICIAN_FAILURE_REASONS, 'other') === 'other' && T.parseReason(T.TECHNICIAN_FAILURE_REASONS, ' other') === null && T.parseReason(T.TECHNICIAN_FAILURE_REASONS, 'OTHER') === null && T.parseReason(T.TECHNICIAN_FAILURE_REASONS, ['other']) === null,
    'parseReason is exact: no trim, no case folding, no arrays');
  check(T.refusalText('endpoint_unassigned') !== T.refusalText('zzz') && /zzz|not known|reason/.test(T.refusalText('zzz')), 'a refusal reason has words; an unknown one says so');
}

section('The lists agree: API, web and 0152');
{
  const ts = createRequire(join(ROOT, 'apps', 'web', 'package.json'))('typescript');
  const src = readFileSync(join(ROOT, 'apps', 'web', 'lib', 'remote-health.ts'), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  check(!/\brequire\s*\(/.test(js), 'lib/remote-health.ts imports nothing');
  const mod = { exports: {} }; new Function('module', 'exports', js)(mod, mod.exports);
  const W = mod.exports;
  check(JSON.stringify(W.TECHNICIAN_FAILURE_REASONS) === JSON.stringify(T.TECHNICIAN_FAILURE_REASONS), 'the web\'s technician reasons are the API\'s, in order');
  check(W.toneOf('reachable') === 'good' && W.toneOf('unknown') === 'unknown' && W.toneOf('anything') === 'unknown' && W.toneOf('__proto__') === 'unknown', 'the web reads an unknown state as unknown, never good');
  check(/^RustDesk unknown/.test(W.transportWords({ state: 'weird' }, NOW)) && /^RustDesk unknown · last registered/.test(W.transportWords({ state: 'unknown', lastRegisteredAt: new Date(NOW - MIN).toISOString() }, NOW)), 'the list cell says Unknown, with the last registration');
  check(W.checkInWords({ state: 'current', at: new Date(NOW - 4 * MIN).toISOString() }, NOW) === 'Checked in 4 min ago' && !/online/i.test(W.checkInWords({ state: 'current', at: null }, NOW)), 'the list cell never says online');
  const sql = readFileSync(join(API, 'prisma', 'migrations', '0152_remote_health', 'migration.sql'), 'utf8');
  for (const [ev, list] of [['client_launch_failed', T.LAUNCH_FAILURE_REASONS], ['technician_failed', T.TECHNICIAN_FAILURE_REASONS], ['transport_reported', T.TRANSPORT_REASONS]]) {
    const m = sql.match(new RegExp(`'${ev}'[^]*?IN \\(([^)]*)\\)`));
    const got = m ? m[1].split(',').map((x) => x.trim().replace(/'/g, '')) : [];
    check(JSON.stringify(got) === JSON.stringify([...list]), `0152's CHECK names ${ev}'s reasons in order`, got.join());
  }
}

console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Tests for structured alert evidence, the recovery observation and the
// out-of-order guard (0.281, mon.alert-evidence and
// cs.alert-events-durable-emit, security-invariants §288), against dist:
//
//   node apps/api/scripts/unit-alert-evidence.mjs
//
// Pure functions only: monitoring/evidence.ts, and every monitor kind raised
// through its own evaluator (engine.ts) to show that the monitor itself writes
// the evidence. The three kinds raised by a service (a site outage, a drift
// group, a network monitor) are checked in their source. The database side
// (durable emit, one event per intent, the guard's compare-and-set) is
// e2e-monitoring.mjs and e2e-integration.mjs.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { alertEventTxProblems } from '../../../scripts/lib/alert-event-tx.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const EV = require(join(dist, 'monitoring', 'evidence.js'));
const E = require(join(dist, 'monitoring', 'engine.js'));
const src = (p) => readFileSync(join(here, '..', 'src', p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = (x) => JSON.stringify(x);
const HOUR = 3_600_000, DAY = 86_400_000;
const NOW = new Date(Date.UTC(2026, 11, 20, 12, 0, 0));
const ago = (ms) => new Date(NOW.getTime() - ms);
const rule = (key, kind, params = {}) => ({ id: `r-${key}`, scopeKey: 'global', key, kind, enabled: true, severity: 'WARNING', name: key, params });

// ── The shape: P26's names, exactly ─────────────────────────────────────────
{
  const keys = Object.keys(EV.AlertEvidence.shape);
  check('evidence: P26 evidence fields first, then observed_at, source, freshness, stale_after',
    J(keys) === J(['metric', 'value', 'threshold', 'unit', 'subject', 'observed_at', 'source', 'freshness', 'stale_after']), J(keys));
  check('evidence: the units are P26\'s, exactly', J(EV.EVIDENCE_UNITS) === J(['percent', 'bytes', 'gigabytes', 'days', 'hours', 'minutes', 'count', 'ms', 'state']));
  check('recovery: P26 recovery fields, then the local basis', J(Object.keys(EV.AlertRecovery.shape)) === J(['observed_at', 'value', 'by', 'basis']));
  // The same as the proposed schema filed with ClientSt0r (§12H, proposed/alert-r5), when present in this checkout.
  let p26 = null;
  try { p26 = JSON.parse(readFileSync(join(here, '..', '..', '..', 'docs', 'contracts', 'ticket-rmm-v1', 'proposed', 'alert-r5.schema.json'), 'utf8')); } catch { /* filed on another branch */ }
  if (p26) {
    const evp = p26.properties?.evidence?.anyOf?.find((x) => x.type === 'object') ?? p26.properties?.evidence;
    check('evidence: field for field the proposed alert-r5 evidence', J(Object.keys(evp?.properties ?? {})) === J(['metric', 'value', 'threshold', 'unit', 'subject']), J(evp));
  }
  check('evidence: strict (an extra field is refused)', !EV.AlertEvidence.safeParse({ ...EV.evidence({ metric: 'a', value: 1, threshold: 1, unit: 'count', source: 'heartbeat', now: NOW }), extra: 1 }).success);
}

// ── evidence() and recovery() ───────────────────────────────────────────────
{
  const e = EV.evidence({ metric: 'disk.free_percent', value: 12.3456, threshold: 15, unit: 'percent', subject: 'C:', observedAt: ago(5 * 60_000), source: 'heartbeat', now: NOW });
  check('evidence: parses, values to two places, observed when taken', EV.AlertEvidence.safeParse(e).success && e.value === 12.35 && e.observed_at === ago(5 * 60_000).toISOString(), J(e));
  check('evidence: fresh inside its source\'s window, stale_after = observed + window', e.freshness === 'fresh' && e.stale_after === new Date(ago(5 * 60_000).getTime() + 15 * 60_000).toISOString(), J(e));
  const old = EV.evidence({ metric: 'disk.free_percent', value: 12, threshold: 15, unit: 'percent', observedAt: ago(16 * 60_000), source: 'heartbeat', now: NOW });
  check('evidence: a heartbeat reading 16 minutes old is stale when written', old.freshness === 'stale');
  const fut = EV.evidence({ metric: 'events.matched', value: 2, threshold: 1, unit: 'count', observedAt: new Date(NOW.getTime() + DAY), source: 'monitor_report', now: NOW });
  check('evidence: a device clock ahead is clamped to now (never pinned in the future)', fut.observed_at === NOW.toISOString());
  const bad = EV.evidence({ metric: 'x', value: NaN, threshold: Infinity, unit: 'count', observedAt: 'not a date', source: 'inventory', now: NOW });
  check('evidence: no number is NaN or infinite; an unreadable time is now', bad.value === null && bad.threshold === null && bad.observed_at === NOW.toISOString() && EV.AlertEvidence.safeParse(bad).success);
  const ctl = EV.evidence({ metric: 'service.running', value: 0, threshold: 1, unit: 'state', subject: 'Spool\u0000er‮\u0007', source: 'monitor_report', now: NOW });
  check('evidence: control characters never reach the subject', !/\p{Cc}/u.test(ctl.subject));
  check('freshnessNow: a fresh reading past stale_after reads stale', EV.freshnessNow(e, new Date(Date.parse(e.stale_after) + 1)) === 'stale' && EV.freshnessNow(e, NOW) === 'fresh' && EV.freshnessNow(old, NOW) === 'stale');
  check('evidenceOf: an alert raised before 0.281 has none; garbage is none', EV.evidenceOf({ freeMb: 1 }) === null && EV.evidenceOf({ evidence: { metric: 'X Y' } }) === null && EV.evidenceOf(null) === null && EV.evidenceOf({ evidence: e })?.metric === 'disk.free_percent');

  const person = EV.recovery({ by: 'person', now: NOW, value: 99 });
  check('recovery: a person\'s carries no reading', person.by === 'person' && person.basis === 'person' && person.value === null && person.observed_at === NOW.toISOString());
  const read = EV.recoveryFrom(e, NOW);
  check('recovery: from a clearing reading, observed when that reading was taken', read.by === 'monitor' && read.basis === 'reading' && read.value === 12.35 && read.observed_at === e.observed_at);
  const gone = EV.recoveryFrom(undefined, NOW);
  check('recovery: with no reading, the condition is gone and nothing was measured', gone.by === 'monitor' && gone.basis === 'condition_gone' && gone.value === null);
  check('recovery: a monitor can never claim to be a person', EV.recovery({ by: 'monitor', now: NOW, basis: 'person' }).basis === 'condition_gone');
  check('recoveryOf: parses what resolve stored', EV.recoveryOf({ x: 1, recovery: read })?.basis === 'reading' && EV.recoveryOf({ recovery: { by: 'robot' } }) === null);
}

// ── The out-of-order guard ──────────────────────────────────────────────────
{
  const at = (min) => new Date(NOW.getTime() + min * 60_000);
  const withEv = (min) => ({ evidence: EV.evidence({ metric: 'cpu.load_percent', value: 90, threshold: 80, unit: 'percent', observedAt: at(min), source: 'heartbeat', now: at(min) }) });
  const cur = { lastSeenAt: at(10), detail: withEv(10) };
  check('order: an observation older than lastSeenAt is older', EV.observationOrder(cur, { at: at(9), detail: withEv(9) }) === 'older');
  check('order: received now but observed before the evidence held is older (a delayed report)', EV.observationOrder(cur, { at: at(11), detail: withEv(5) }) === 'older');
  check('order: the same moment again applies (a tie is not older)', EV.observationOrder(cur, { at: at(10), detail: withEv(10) }) === 'apply');
  check('order: a newer one applies', EV.observationOrder(cur, { at: at(12), detail: withEv(12) }) === 'apply');
  check('order: no evidence on either side: lastSeenAt alone decides', EV.observationOrder({ lastSeenAt: at(10), detail: { x: 1 } }, { at: at(11), detail: {} }) === 'apply'
    && EV.observationOrder({ lastSeenAt: at(10), detail: {} }, { at: at(9), detail: {} }) === 'older');
  check('order: an alert raised before 0.281 (no evidence) takes the first evidence', EV.observationOrder({ lastSeenAt: at(10), detail: { percent: 90 } }, { at: at(10), detail: withEv(1) }) === 'apply');
  // The guard is applied where an open alert is bumped, with a compare-and-set on lastSeenAt.
  const mon = src('monitoring/monitoring.service.ts');
  const bump = mon.slice(mon.indexOf('const bump = async (a: MonitorAlert) => {'), mon.indexOf('const open = await this.prisma.monitorAlert.findFirst({ where: { dedupKey'));
  check('order: raise()\'s bump returns on an older observation, then writes only where lastSeenAt <= now',
    bump.indexOf("if (observationOrder(a, { at: now, detail }) === 'older') return;") > 0
      && bump.indexOf("if (observationOrder(a, { at: now, detail }) === 'older') return;") < bump.indexOf('where: { id: a.id, lastSeenAt: { lte: now } },'), bump.slice(0, 400));
  const net = src('network-monitors/network-monitors.service.ts');
  check('order: a network check and a site outage or drift group rewrite never go over a newer write',
    /updateMany\(\{ where: \{ id: open\.id, lastSeenAt: \{ lte: now \} \}/.test(net) && (mon.match(/where: \{ id: cur\.id, lastSeenAt: \{ lte: now \} \}/g) ?? []).length === 2);
}

// ── Every kind writes its own evidence ──────────────────────────────────────
const kinds = new Map();
const got = (kind, v, where = 'detail') => {
  const ev = where === 'detail' ? v?.detail?.evidence : where === 'open' ? v?.openDetail?.evidence : v?.evidence;
  kinds.set(kind, ev);
  return ev;
};
{
  const live = (o = {}) => ({ name: 'PC-1', isOnline: true, lastSeenAt: ago(60_000), cpuLoadPercent: 10, memoryTotalMb: 8192, memoryFreeMb: 4096, systemDiskTotalMb: 100_000, systemDiskFreeMb: 50_000, liveSampledAt: ago(60_000), rebootRequired: false, updatesCheckedAt: ago(HOUR), ...o });
  const st = E.EMPTY_STATE;
  got('OFFLINE', E.evaluateLive(rule('off', 'OFFLINE', { minutes: 15 }), live({ isOnline: false, lastSeenAt: ago(40 * 60_000) }), st, NOW, false));
  got('DISK_FREE', E.evaluateLive(rule('disk', 'DISK_FREE', { minFreePercent: 10 }), live({ systemDiskFreeMb: 5_000 }), st, NOW, true));
  got('CPU_HIGH', E.evaluateLive(rule('cpu', 'CPU_HIGH', { percent: 90, samples: 1 }), live({ cpuLoadPercent: 97 }), st, NOW, true));
  got('MEMORY_HIGH', E.evaluateLive(rule('mem', 'MEMORY_HIGH', { percent: 90, samples: 1 }), live({ memoryFreeMb: 100 }), st, NOW, true));
  got('AGENT_SILENT', E.evaluateLive(rule('silent', 'AGENT_SILENT', { minutes: 30 }), live({ lastSeenAt: ago(90 * 60_000) }), st, NOW, false));
  got('REBOOT_PENDING', E.evaluateLive(rule('rb', 'REBOOT_PENDING', { hours: 24 }), live({ rebootRequired: true }), { ...st, breachSince: ago(30 * HOUR) }, NOW, false));
  got('WARRANTY_EXPIRING', E.evaluateWarranty(rule('w', 'WARRANTY_EXPIRING', { daysBefore: 30 }), new Date(NOW.getTime() + 10 * DAY), 'PC-1', st, NOW));
  got('SERVICE_STOPPED', E.evaluateService(rule('spool', 'SERVICE_STOPPED', { service: 'Spooler' }), { name: 'Spooler', status: 'Stopped', startType: 'Automatic' }, 'PC-1', st, NOW));
  got('EVENT_MATCH', E.evaluateEvents(rule('ev', 'EVENT_MATCH', { log: 'System', ids: [7] }), { key: 'ev', checkedAt: ago(2 * 60_000).toISOString(), count: 2, newestAt: ago(3 * 60_000).toISOString(), sample: null, samples: [] }, 'PC-1', st, NOW));
  const drives = E.evaluateDrives(rule('drv', 'DRIVE_FREE', { minFreePercent: 10 }), { id: 'ep1', name: 'PC-1' }, { disks: [{ drive: 'D:', totalBytes: 100 * 2 ** 30, freeBytes: 5 * 2 ** 30 }], collectedAt: ago(HOUR) }, NOW);
  got('DRIVE_FREE', drives.drives?.find((d) => d.verdict === 'breach'));
  got('UPTIME_LONG', E.evaluateUptime(rule('up', 'UPTIME_LONG', { days: 30 }), { name: 'PC-1', lastBootAt: ago(45 * DAY), uptimeSeconds: null, liveSampledAt: ago(60_000) }, NOW));
  const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
  const gid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
  const upd = (n) => ({ updateId: gid(n), revision: 1, kb: `KB50${String(n).padStart(5, '0')}`, title: `Update ${n}`, classification: SEC, downloaded: false, rebootBehavior: 0, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1000 });
  const posture = (o = {}) => ({ schema: 'rem0te-patch-posture/1', scannedAt: ago(HOUR).toISOString(), updates: [], history: [], reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled', ...o });
  got('UPDATES_MISSING', E.evaluateMissingUpdates(rule('miss', 'UPDATES_MISSING', { days: 14, classes: ['security'] }), 'PC-1', posture({ updates: [upd(1)] }), { [gid(1)]: ago(20 * DAY).toISOString() }, NOW));
  got('UPDATE_FAILED', E.evaluateFailedUpdates(rule('fail', 'UPDATE_FAILED', { days: 7 }), 'PC-1', posture({ history: [{ updateId: gid(2), revision: 1, title: 'Update 2', result: 'failed', operation: 'install', date: ago(DAY).toISOString() }] }), [], NOW));
  const bh = (n) => ago(n * HOUR);
  const J1 = (o = {}) => ({ id: 'j1', startedAt: bh(3), finishedAt: bh(2), completion: 'succeeded', integrity: 'passed', restoreTest: 'not_tested', errorCode: null, ...o });
  const facts = (o = {}) => ({ firstSeenAt: bh(24 * 30), jobs: [J1()], points: [{ id: 'p1', pointAt: bh(2), location: 'offsite', jobId: 'j1' }], drills: [], objective: null, businessObjective: null, ...o });
  got('BACKUP_STALE', E.evaluateBackup(rule('bk', 'BACKUP_STALE', { hours: 26 }), 'PC · FS', facts({ jobs: [J1({ startedAt: bh(51), finishedAt: bh(50) })], points: [] }), NOW));
  got('BACKUP_FAILED', E.evaluateBackup(rule('bk', 'BACKUP_FAILED', { consecutive: 1 }), 'PC · FS', facts({ jobs: [J1({ completion: 'failed' })] }), NOW));
  const drill = { id: 'd1', startedAt: bh(5), finishedAt: bh(4), result: 'failed', simulated: false, validation: 'boot', target: 'sandbox', scope: 'full_system', elapsedSeconds: 600, recoveryPointId: null, recoveryPointAt: null, failureCode: 'x' };
  got('DRILL_FAILED', E.evaluateBackup(rule('bk', 'DRILL_FAILED', { days: 30 }), 'PC · FS', facts({ drills: [drill] }), NOW));
  got('RPO_EXCEEDED', E.evaluateBackup(rule('bk', 'RPO_EXCEEDED', { fallbackHours: 1 }), 'PC · FS', facts(), NOW));
  const PID = 'ckpolicy0000000000000001';
  got('SECURITY_POLICY_DRIFT', E.evaluatePolicyDrift(rule('drift', 'SECURITY_POLICY_DRIFT', { hours: 0 }), { name: 'PC-1', policyId: PID, state: 'not_compliant', since: ago(HOUR), revision: 1, visitedAt: ago(HOUR) }, NOW));
  got('CREDENTIAL_ROTATION', E.evaluateRotation(rule('rotation', 'CREDENTIAL_ROTATION', {}), { name: 'PC-1', pendingAt: NOW.getTime() - 30 * HOUR, deliveredAt: null, ackAt: null, disclosedAt: null, job: null, open: false, now: NOW.getTime() }));
  const series = [];
  for (let t = NOW.getTime() - 14 * DAY; t <= NOW.getTime(); t += 6 * HOUR) series.push({ t, used: Math.round((97 + 0.5 * ((t - NOW.getTime()) / DAY)) * 10) / 10 });
  const fc = E.evaluateForecast(rule('disk-forecast', 'DISK_FORECAST', {}), { id: 'ep1', name: 'PC-1' }, [{ drive: 'C:', points: series }], NOW);
  got('DISK_FORECAST', fc.drives?.[0]?.v);
  // 0.326 (§352): Windows out of support, from the inventory (a Windows 10 22H2 build, ended 2025-10-14).
  got('WINDOWS_SUPPORT', E.evaluateWindowsSupport(rule('windows-support', 'WINDOWS_SUPPORT', {}), { platform: 'windows', agentVersion: '0.325.0', osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', osRevision: 6456, inventoryAt: ago(HOUR).getTime() }, 'PC-1', [], 'off', E.EMPTY_STATE, NOW));

  for (const [kind, ev] of kinds) {
    const want = EV.EVIDENCE_BY_KIND[kind];
    const ok = !!ev && EV.AlertEvidence.safeParse(ev).success && want && ev.metric === want.metric && ev.unit === want.unit
      && [].concat(want.source).includes(ev.source);
    check(`kind ${kind}: its evaluator writes evidence (${want?.metric}, ${want?.unit})`, ok, J(ev));
  }
  check('kinds: the thresholds are the monitors\' own lines',
    kinds.get('DISK_FREE')?.threshold === 10 && kinds.get('CPU_HIGH')?.threshold === 90 && kinds.get('OFFLINE')?.threshold === 15 && kinds.get('UPTIME_LONG')?.threshold === 30 && kinds.get('BACKUP_STALE')?.threshold === 26, J([...kinds]));
  check('kinds: the subject names a volume, a service or a log, from the monitor\'s own configuration',
    kinds.get('DRIVE_FREE')?.subject === 'D:' && kinds.get('SERVICE_STOPPED')?.subject === 'Spooler' && kinds.get('EVENT_MATCH')?.subject === 'System' && kinds.get('DISK_FORECAST')?.subject === 'C:');
  check('kinds: observed when taken: the live sample, the agent\'s check, the inventory pass, the newest volume sample',
    kinds.get('CPU_HIGH')?.observed_at === ago(60_000).toISOString() && kinds.get('EVENT_MATCH')?.observed_at === ago(2 * 60_000).toISOString()
      && kinds.get('DRIVE_FREE')?.observed_at === ago(HOUR).toISOString() && kinds.get('DISK_FORECAST')?.observed_at === new Date(series.at(-1).t).toISOString());
  check('kinds: a backup provider that stopped reporting gives stale evidence (newest job 50 h ago, window 48 h)', kinds.get('BACKUP_STALE')?.freshness === 'stale' && kinds.get('BACKUP_FAILED')?.freshness === 'fresh');
  check('kinds: the evidence never names a password, a secret or a RustDesk ID', !/password|secret|rustdesk/i.test(J([...kinds.values()])));
  // Every kind the database can hold, and the three raised by a service, have an entry.
  const schema = readFileSync(join(here, '..', 'prisma', 'schema.prisma'), 'utf8');
  const enumKinds = [...(schema.match(/enum MonitorKind \{([\s\S]*?)\}/)?.[1] ?? '').matchAll(/^\s+([A-Z_]+)/gm)].map((m) => m[1]);
  const all = [...enumKinds, 'SITE_OUTAGE', 'SECURITY_POLICY_DRIFT_GROUP', 'NETWORK_MONITOR'];
  check('kinds: EVIDENCE_BY_KIND names every MonitorKind, SITE_OUTAGE, the drift group and NETWORK_MONITOR, and nothing else',
    enumKinds.length === 21 /* 0.326: WINDOWS_SUPPORT */ && J([...all].sort()) === J(Object.keys(EV.EVIDENCE_BY_KIND).sort()), J(all));
  check('kinds: every evaluator kind was raised here', enumKinds.every((k) => kinds.has(k)), J(enumKinds.filter((k) => !kinds.has(k))));
  const mon = src('monitoring/monitoring.service.ts'), net = src('network-monitors/network-monitors.service.ts');
  for (const k of ['SITE_OUTAGE', 'SECURITY_POLICY_DRIFT_GROUP']) check(`kind ${k}: the sweep writes its evidence`, mon.includes(`metric: '${EV.EVIDENCE_BY_KIND[k].metric}'`) && mon.includes(`source: '${EV.EVIDENCE_BY_KIND[k].source}'`));
  check('kind NETWORK_MONITOR: the check writes its evidence', net.includes(`metric: '${EV.EVIDENCE_BY_KIND.NETWORK_MONITOR.metric}'`) && net.includes("source: 'network_check'"));
  check('kinds: existing detail keys are kept beside the evidence (readers unchanged)',
    kinds.get('OFFLINE') && E.evaluateLive(rule('off', 'OFFLINE', { minutes: 15 }), live({ isOnline: false, lastSeenAt: ago(40 * 60_000) }), st, NOW, false).detail.minutes === 40);
}

// ── A clear carries its reading, for the recovery ───────────────────────────
{
  const live = (o = {}) => ({ name: 'PC-1', isOnline: true, lastSeenAt: ago(60_000), cpuLoadPercent: 10, memoryTotalMb: 8192, memoryFreeMb: 4096, systemDiskTotalMb: 100_000, systemDiskFreeMb: 50_000, liveSampledAt: ago(60_000), rebootRequired: false, updatesCheckedAt: ago(HOUR), ...o });
  const okCpu = E.evaluateLive(rule('cpu', 'CPU_HIGH', { percent: 90, samples: 1 }), live({ cpuLoadPercent: 12 }), { ...E.EMPTY_STATE, okCount: 1 }, NOW, true);
  check('clear: a processor back at 12% clears with its reading', okCpu.verdict === 'ok' && okCpu.clear && okCpu.evidence?.value === 12 && EV.recoveryFrom(okCpu.evidence, NOW).value === 12);
  const back = E.evaluateLive(rule('off', 'OFFLINE', { minutes: 15 }), live(), E.EMPTY_STATE, NOW, false);
  check('clear: back online clears with the minutes since it reported', back.verdict === 'ok' && back.clear && back.evidence?.value === 1);
  const svc = E.evaluateService(rule('spool', 'SERVICE_STOPPED', { service: 'Spooler' }), { name: 'Spooler', status: 'Running', startType: 'Automatic' }, 'PC-1', E.EMPTY_STATE, NOW);
  check('clear: a running service clears with running = 1', svc.verdict === 'ok' && svc.evidence?.value === 1 && svc.evidence?.subject === 'Spooler');
  const roomy = E.evaluateDrives(rule('drv', 'DRIVE_FREE', { minFreePercent: 10 }), { id: 'ep1', name: 'PC-1' }, { disks: [{ drive: 'D:', totalBytes: 100, freeBytes: 50 }], collectedAt: ago(HOUR) }, NOW);
  check('clear: a drive with room again has its reading on the detail (the recovery reads it there)', roomy.drives[0].verdict === 'ok' && EV.evidenceOf(roomy.drives[0].detail)?.value === 50);
  const passedDrill = E.evaluateBackup(rule('bk', 'DRILL_FAILED', { days: 30 }), 'PC · FS', { firstSeenAt: ago(30 * DAY), jobs: [], points: [], drills: [{ id: 'd2', startedAt: ago(2 * HOUR), finishedAt: ago(HOUR), result: 'passed', simulated: false, validation: 'boot', target: 'sandbox', scope: 'full_system', elapsedSeconds: 1, recoveryPointId: null, recoveryPointAt: null }], objective: null, businessObjective: null }, NOW);
  check('clear: a passed drill clears with passed = 1', passedDrill.verdict === 'ok' && passedDrill.evidence?.value === 1);
  const mon = src('monitoring/monitoring.service.ts');
  check('clear: apply() hands the reading to the resolve', /resolveOpen\(dedupKeyOf\(rule\.key, ep\.id\), null, 'Cleared: the monitor reads normal again\.', now, recoveryFrom\(v\.evidence, now\)\)/.test(mon));
  const res = mon.slice(mon.indexOf('  async resolve(a: MonitorAlert'), mon.indexOf('    if (!r) return null;'));
  check('resolve: a person\'s resolve is by: person; the recovery is merged into detail in the statement that resolves',
    /const rc: AlertRecovery = actorId \? recovery\(\{ by: 'person', now \}\) : rec \?\? recovery\(\{ by: 'monitor', now, basis: 'condition_gone' \}\);/.test(res)
      && /"detail" = \(CASE WHEN jsonb_typeof\("detail"\) = 'object' THEN "detail" ELSE '\{\}'::jsonb END\) \|\| jsonb_build_object\('recovery', \$\{JSON\.stringify\(rc\)\}::jsonb\)/.test(res)
      && /WHERE "id" = \$\{a\.id\} AND "state" <> 'RESOLVED'::"AlertState"/.test(res), res.slice(0, 300));
}

// ── Durable emit, in the source (the behaviour is e2e) ──────────────────────
{
  const ae = src('monitoring/alert-events.service.ts');
  // 0.292 (§298): emit() is gone; owe() records the intent inside the alert change's own transaction.
  const owe = ae.slice(ae.indexOf('  async owe('), ae.indexOf('  async flush('));
  check('owe: the intent is recorded with the caller\'s transaction, before anything is signed', owe.indexOf('await tx.alertEventIntent.create(') > 0 && !owe.includes('signAlertEvent(') && !owe.includes('this.prisma.') && ae.indexOf('tx.alertEventIntent.create(') < ae.indexOf('signAlertEvent(') && !ae.includes('  async emit('));
  check('emit: each organization\'s event carries the intent id', /signature: sig\.sig, keyId: sig\.kid, intentId \}/.test(ae));
  check('emit: no timer of its own; the retry is a step of the monitoring sweep', !/setInterval|setTimeout/.test(ae) && /this\.addSweepStep\('alert-event-retry', \(now\) => this\.events\.retryOwed\(now\)\);/.test(src('monitoring/monitoring.service.ts')));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0228_alert_event_reliability', 'migration.sql'), 'utf8');
  check('emit: the database allows one event per intent per organization', /CREATE UNIQUE INDEX "IntegrationAlertEvent_intentId_peerId_externalOrgId_key" ON "IntegrationAlertEvent"\("intentId", "peerId", "externalOrgId"\);/.test(sql));
}

// ── 0.292 (§298): every alert change owes its event inside its own transaction ──
{
  const strip = (x) => x.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const P = (code) => alertEventTxProblems('x.ts', code);
  check('§298: an acknowledgement inside a transaction that owes its event passes',
    P("await this.prisma.$transaction(async (tx) => { const u = await tx.monitorAlert.updateMany({ where: { id }, data: { state: 'ACKNOWLEDGED' } }); await this.events.owe(tx, id, 'alert.updated'); });").length === 0);
  check('§298: the 0.281 shape (the change, then emit after it) is refused',
    P("await this.prisma.monitorAlert.updateMany({ where: { id }, data: { state: 'ACKNOWLEDGED' } }); await this.events.emit(id, 'alert.updated');").length === 2);
  check('§298: a state change in a transaction that owes nothing is refused', P("await this.prisma.$transaction(async (tx) => { await tx.monitorAlert.update({ where: { id }, data: { state: 'RESOLVED' } }); });").some((x) => /does not owe its event/.test(x)));
  check('§298: a state change on the outer client inside the transaction is refused', P("await this.prisma.$transaction(async (tx) => { await this.prisma.monitorAlert.update({ where: { id }, data: { state: 'RESOLVED' } }); await this.events.owe(tx, id, 'alert.resolved'); });").some((x) => /not on its client/.test(x)));
  check('§298: a raw resolve outside a transaction is refused, and inside one that owes passes (a template with ${} inside)',
    P('const r = await this.prisma.$executeRaw`UPDATE "MonitorAlert" SET "state" = \'RESOLVED\' WHERE "id" = ${a.id}`;').length === 1
      && P('await this.prisma.$transaction(async (tx) => { const n = await tx.$executeRaw`UPDATE "MonitorAlert" SET "state" = \'RESOLVED\', "detail" = ${JSON.stringify({ a: 1 })}::jsonb WHERE "id" = ${a.id}`; await this.events.owe(tx, a.id, \'alert.resolved\'); });').length === 0);
  check('§298: owe() outside a transaction, or not given its client, is refused', P("await this.events.owe(this.prisma, id, 'alert.updated');").some((x) => /outside a \$transaction/.test(x))
    && P("await this.prisma.$transaction(async (t) => { await this.events.owe(this.prisma, id, 'alert.updated'); });").some((x) => /not passed the transaction's client/.test(x)));
  check('§298: a ticket link or an escalation claim counts as a state change; a lastSeenAt bump or a severity follow does not',
    P("await this.prisma.monitorAlert.updateMany({ where: { id }, data: { ticketId: 't' } });").length === 1 && P("await this.prisma.monitorAlert.updateMany({ where: { id }, data: { escalationLevel: 2 } });").length === 1
      && P("await this.prisma.monitorAlert.updateMany({ where: { id, lastSeenAt: { lte: now } }, data: { lastSeenAt: now, severity: 'WARNING', detail: { state: 'x' } } });").length === 0);
  const walk = (d) => readdirSync(d).flatMap((n) => { const f = join(d, n); return statSync(f).isDirectory() ? (n === 'vendor' ? [] : walk(f)) : f.endsWith('.ts') ? [f] : []; });
  const root = join(here, '..', 'src');
  const files = walk(root).map((f) => [f.slice(root.length + 1), strip(readFileSync(f, 'utf8'))]);
  const problems = files.flatMap(([f, t]) => alertEventTxProblems(f, t));
  const owes = files.reduce((n, [, t]) => n + (t.match(/\.owe\(\s*tx\s*,/g) ?? []).length, 0);
  check('§298: the API itself: no alert state change outside a transaction that owes its event, and the eleven alert changes that owe one each call owe(tx, …)', problems.length === 0 && owes === 11, `${owes} owe sites; ${problems.join('; ')}`);
}

console.log(`unit-alert-evidence: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

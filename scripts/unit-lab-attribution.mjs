#!/usr/bin/env node
// 0.192.3 (lab.diagnostics-readonly-attribution): the Windows lab's read-only
// rule. A changed configuration fact fails unless Windows' own Task Scheduler
// audit record shows another process, outside the collector's reach, changed
// that exact task in the window. Pure: no Windows needed.
import { attributeTaskChanges } from '../tools/lab/windows/readonly-attribution.mjs';

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}\n      ${d}`); } };

const T = '\\Microsoft\\Windows\\Printing\\PrintJobCleanupTask';
const disabled = [`-task|${T}|False`, `+task|${T}|True`];
const who = { pid: '100', parentPid: '50' };
const procs = { 100: { name: 'powershell.exe', parent: '50' }, 50: { name: 'node.exe', parent: '1' }, 101: { name: 'w32tm.exe', parent: '100' }, 700: { name: 'spoolsv.exe', parent: '600' }, 800: { name: 'WmiPrvSE.exe', parent: '600' }, 900: { name: 'svchost.exe', parent: '600' }, 600: { name: 'services.exe', parent: '4' } };
const ev = (o) => ({ id: 4701, at: '2026-12-12T01:37:40Z', task: T, user: 'SYSTEM', clientPid: '700', parentPid: '600', ...o });
const run = (diff, events, p = procs, w = who) => attributeTaskChanges(diff, events === null ? null : { events }, p, w);
const ok = (r) => r.unexcused.length === 0 && r.excused.length > 0;

check(ok(run(disabled, [ev()])), 'disabled by spoolsv.exe, event 4701 for that task: excused, and named');
check(/spoolsv\.exe \(process 700/.test(run(disabled, [ev()]).excused[0]?.by ?? ''), 'the excuse names the process and the event');
check(ok(run(disabled, [ev({ id: 4702 })])), 'an update event (4702) also matches a disable');
check(!ok(run(disabled, [])), 'no audit event: fails');
check(!ok(run(disabled, null)), 'audit not read: fails');
check(!ok(run(disabled, [ev({ id: 4700 })])), 'an enable event does not explain a disable: fails');
check(!ok(run(disabled, [ev({ task: '\\Microsoft\\Windows\\Other' })])), 'an event for another task: fails');
check(!ok(run(disabled, [ev({ clientPid: '' })])), 'no client process in the event: fails');
check(!ok(run(disabled, [ev({ clientPid: '100' })])), 'the runner itself: fails');
check(!ok(run(disabled, [ev({ clientPid: '101' })])), 'a child of the runner (w32tm): fails');
check(!ok(run(disabled, [ev({ clientPid: '50' })])), 'the runner\'s parent: fails');
check(!ok(run(disabled, [ev({ clientPid: '800' })])), 'the WMI provider host (the ScheduledTasks cmdlets\' path): fails');
check(!ok(run(disabled, [ev({ clientPid: '4242' })])), 'a client process nobody saw: fails');
check(!ok(run(disabled, [ev(), ev({ clientPid: '800' })])), 'one event points at the collector\'s path: fails even if another does not');
check(!ok(run(disabled, [ev()], procs, { pid: '' })), 'the runner\'s own id unknown: fails');
const deep = { ...procs, 1000: { name: 'cmd.exe', parent: '101' } };
check(!ok(run(disabled, [ev({ clientPid: '1000' })], deep)), 'a grandchild of the runner: fails');
const svc = ['-svc|Spooler|Auto', '+svc|Spooler|Manual'];
check(!ok(run(svc, [ev()])), 'a service start type change: always fails (no record names who)');
const both = run([...disabled, ...svc], [ev()]);
check(both.excused.length === 1 && both.unexcused.length === 1, 'an excused task beside a service change: the run still fails');
check(ok(run([`-task|${T}|True`, `+task|${T}|False`], [ev({ id: 4700 })])), 'enabled by another process, event 4700: excused');
check(ok(run([`+task|${T}|False`], [ev({ id: 4698 })])) && !ok(run([`+task|${T}|False`], [ev({ id: 4701 })])), 'a task that appeared needs a creation event (4698)');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

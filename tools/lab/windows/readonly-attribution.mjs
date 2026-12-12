// Lab harness (0.192.3), pure: no import, no clock, no file, no process.
// Used by diagnostics-lab.mjs and tested by scripts/unit-lab-attribution.mjs.
//
// 0.192.3 (lab.diagnostics-readonly-attribution): who changed a configuration
// fact inside a read-only window. Every changed fact still fails the read-only
// line, with one exception that rests on Windows' own record, never on a name
// list: a scheduled task's enabled state, when Task Scheduler's audit log
// holds the matching event (4700 enabled / 4701 disabled / 4702 updated, 4698
// created / 4699 deleted) for exactly that task inside the window, and its
// client process is known, is not the runner or anything the runner started,
// and is not a process the collector could have used to reach Task Scheduler
// (PowerShell, the WMI provider host behind the ScheduledTasks cmdlets, the
// one tool the palette starts). No event, no client process, or a client in
// the collector's tree: it fails, as before. Services, firewall, BitLocker,
// registry, certificates and Windows Time have no such record and always
// fail on a change. On 2026-12-12 the SYSTEM run of the Windows lab on main
// (run for d8ebe5a6) saw \Microsoft\Windows\Printing\PrintJobCleanupTask go
// from enabled to disabled while nothing in the collector touches tasks,
// printing or the spooler (§86's guard allows Get-ScheduledTask and
// Get-ScheduledTaskInfo only); this is how that is told apart from a
// collector that wrote, instead of excluding the task.
export const OTHER_OBJECT_ACCESS = '{0CCE9227-69AE-11D9-BED3-505054503030}';
const COLLECTOR_CLIENTS = new Set(['powershell.exe', 'pwsh.exe', 'wmiprvse.exe', 'w32tm.exe', 'conhost.exe']);
export function attributeTaskChanges(cfgDiff, audit, procs, who) {
  const facts = new Map();
  for (const l of cfgDiff) {
    const m = /^([-+])(task\|.*)\|(True|False)$/.exec(l);
    const key = m ? m[2] : l.slice(1).replace(/\|[^|]*$/, '');
    const f = facts.get(key) ?? { key, lines: [], task: m ? m[2].slice(5) : null };
    f.lines.push(l);
    if (m) f[m[1] === '-' ? 'before' : 'after'] = m[3];
    facts.set(key, f);
  }
  const runner = String(who?.pid ?? '');
  const inRunnerTree = (pid) => {
    for (let p = String(pid), n = 0; p && n < 64; p = procs?.[p]?.parent, n++) if (runner && p === runner) return true;
    return false;
  };
  const excused = [], unexcused = [];
  for (const f of facts.values()) {
    if (!f.task) { unexcused.push({ fact: f, why: 'no record names who changed it' }); continue; }
    const want = f.before === undefined ? [4698] : f.after === undefined ? [4699] : f.after === 'True' ? [4701, 4702] : [4700, 4702];
    const evs = [].concat(audit?.events ?? []).filter((e) => e && e.task === f.task && want.includes(Number(e.id)));
    if (!evs.length) { unexcused.push({ fact: f, why: audit ? `no Task Scheduler audit event ${want.join('/')} for it in the window${audit.error ? ` (${audit.error})` : ''}` : 'no task audit read' }); continue; }
    const judged = evs.map((e) => {
      const pid = /^\d+$/.test(String(e.clientPid ?? '')) ? String(e.clientPid) : null;
      const name = pid ? (procs?.[pid]?.name ?? null) : null;
      const bad = !pid ? 'the event names no client process'
        : !runner ? 'the runner\'s own process id is unknown'
        : inRunnerTree(pid) || pid === String(who?.parentPid ?? '') ? `client process ${pid} is the runner or started by it`
        : !name ? `client process ${pid} could not be named`
        : COLLECTOR_CLIENTS.has(name.toLowerCase()) ? `client process ${name} (${pid}) is one the collector could have used`
        : null;
      return { e, pid, name, bad };
    });
    const ok = judged.find((j) => !j.bad);
    // Every matching event must point away from the collector, not just one.
    const anyBad = judged.find((j) => j.bad);
    if (ok && !anyBad) excused.push({ fact: f, by: `${ok.name} (process ${ok.pid}, ${ok.e.user ?? 'unknown user'}; Task Scheduler event ${ok.e.id} at ${ok.e.at})` });
    else unexcused.push({ fact: f, why: (anyBad ?? judged[0]).bad });
  }
  return { excused, unexcused };
}


/**
 * A guided local repair path for a computer whose agent cannot receive work
 * (0.171, §161, docs/troubleshooting.md "The agent stopped checking in").
 *
 * **Display only.** Rem0te runs none of this: every step is for the person at
 * the computer or an administrator signed in to it, and every command is one
 * already documented (docs/troubleshooting.md, docs/inventory.md) or one of
 * the agent's own subcommands. Nothing here is sent to a computer, queued, or
 * reachable by any route that acts; the steps are text.
 *
 * Every command comes from `REPAIR_COMMANDS`, a closed table. A step names
 * commands by id, so no command is ever built from a computer's data; the one
 * substitution is the portal's own host in the migration rescue, and only a
 * host that passes `HOST_RE` (anything else leaves the `<portal host>`
 * placeholder). §161 checks the table holds no removal, no download-and-run
 * and nothing that turns protection off.
 *
 * The steps are chosen from facts the server already holds: which agent the
 * computer runs (`runsSignedAgent`, §64), its last check-in, whether hbbs has
 * its RustDesk registered (facts.ts), the portal's update-trust mode, an open
 * migration to the signed agent, a new device secret waiting to be accepted,
 * and the tray. A fact the server does not have is never guessed.
 *
 * Pure: no imports, no clock.
 */

export const REPAIR_COMMANDS = {
  // Windows, signed agent (rem0te-agent.exe's own subcommands).
  win_signed_status: { shell: 'powershell', text: '& "$env:ProgramFiles\\Rem0te\\rem0te-agent.exe" status' },
  win_signed_update: { shell: 'powershell', text: '& "$env:ProgramFiles\\Rem0te\\rem0te-agent.exe" update' },
  win_signed_log: { shell: 'powershell', text: 'Get-Content -Tail 50 C:\\ProgramData\\Rem0te\\Logs\\agent.log' },
  win_migrate_rescue: { shell: 'powershell', text: '& (Get-ChildItem C:\\ProgramData\\Rem0te-migrate-*\\rem0te-agent.exe | Select-Object -First 1).FullName migrate --portal <portal host>' },
  // Windows, both agents: the heartbeat task.
  win_task_query: { shell: 'cmd', text: 'schtasks /Query /TN Rem0teHeartbeat /V /FO LIST' },
  win_task_run: { shell: 'cmd', text: 'schtasks /Run /TN Rem0teHeartbeat' },
  win_acl_check: { shell: 'cmd', text: 'icacls C:\\ProgramData\\Rem0te /T' },
  win_install_log: { shell: 'powershell', text: 'Get-Content -Tail 50 C:\\ProgramData\\Rem0te\\Logs\\install.log' },
  win_rustdesk_service: { shell: 'powershell', text: 'Get-Service RustDesk' },
  // Linux standard agent.
  linux_timer_status: { shell: 'sh', text: 'systemctl status rem0te-agent.timer' },
  linux_journal: { shell: 'sh', text: 'sudo journalctl -u rem0te-agent -n 50' },
  linux_run_now: { shell: 'sh', text: 'sudo systemctl start rem0te-agent.service' },
  // macOS standard agent.
  mac_daemon_status: { shell: 'sh', text: 'sudo launchctl print system/com.rem0te.agent' },
  mac_log: { shell: 'sh', text: 'tail -n 50 /var/log/rem0te-agent.log' },
  mac_run_now: { shell: 'sh', text: 'sudo launchctl kickstart -k system/com.rem0te.agent' },
} as const;
export type RepairCommandId = keyof typeof REPAIR_COMMANDS;

/** A host the rescue command may name; anything else keeps the placeholder. */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, one bounded run, then an optional group starting with a literal ':' the run excludes: nothing to backtrack over
export const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{1,5})?$/;

export const REPAIR_WHO = ['console', 'person_at_computer', 'admin_at_computer'] as const;
export type RepairWho = (typeof REPAIR_WHO)[number];

export interface RepairStep {
  id: string;
  title: string;
  detail: string;
  who: RepairWho;
  commands: { id: RepairCommandId; shell: 'powershell' | 'cmd' | 'sh'; text: string }[];
}

export interface RepairFacts {
  platform: 'windows' | 'linux' | 'macos' | 'other';
  /** signed: runsSignedAgent; standard: a standard agent reported; none: never an agent report. */
  agent: 'signed' | 'standard' | 'none';
  checkIn: 'current' | 'stale' | 'never';
  transport: 'registered' | 'not_registered' | 'unknown';
  /** The portal's update-trust mode; null when it could not be read. */
  updateTrust: 'signed_only' | 'legacy_allowed' | null;
  /** An open migration to the signed agent, and whether its script was fetched. */
  migration: null | { state: string; fetched: boolean };
  /** A new device secret is being offered and waits to be accepted. */
  candidateSecret: boolean;
  /** The device has no device secret on record (enrolled before they existed). */
  noDeviceSecret: boolean;
  /** Standard Windows: the tray was paired; signed: the tray host is the agent's. Null when not applicable. */
  trayPaired: boolean | null;
  /** The portal's host, for the migration rescue command. */
  portalHost: string | null;
}

export interface RepairPlan {
  /** True when the agent is not checking in, or cannot authenticate. */
  needed: boolean;
  /** One sentence: why, or why not. */
  why: string;
  steps: RepairStep[];
  /** Said with every plan. */
  note: string;
}

const cmd = (id: RepairCommandId, host: string | null) => {
  const c = REPAIR_COMMANDS[id];
  const text = id === 'win_migrate_rescue' && host && HOST_RE.test(host) ? c.text.replace('<portal host>', host) : c.text;
  return { id, shell: c.shell, text };
};

export const REPAIR_NOTE =
  'Rem0te runs none of these. They are for someone at the computer or signed in to it. Each one reads, starts the ' +
  'agent\'s own scheduled run, or reinstalls the agent from this server\'s own release; none uninstalls anything or turns protection off.';

export function repairPlan(f: RepairFacts): RepairPlan {
  const steps: RepairStep[] = [];
  const add = (s: Omit<RepairStep, 'commands'> & { commands?: RepairCommandId[] }) =>
    steps.push({ ...s, commands: (s.commands ?? []).map((c) => cmd(c, f.portalHost)) });

  // What the console itself can fix comes first: no one needs to be at the computer.
  if (f.candidateSecret) {
    add({ id: 'accept_secret', who: 'console', title: 'Accept the new device secret',
      detail: 'The computer is checking in with a new device secret (usually an installer re-run), and its heartbeats are refused until it is accepted. Open Diagnostics on this page, check the address is where the computer really is, then Accept this device.' });
  }
  if (f.noDeviceSecret) {
    add({ id: 'no_secret', who: 'admin_at_computer', title: 'Re-run the installer from a new enrolment link',
      detail: 'This device enrolled before device secrets existed, so nothing can be delivered to it. More → Reinstall manually makes a link for this device.' });
  }

  const silent = f.checkIn !== 'current';
  if (!silent && !f.candidateSecret && !f.noDeviceSecret) {
    return { needed: false, why: 'The agent is checking in, so it can receive work at its next check-in.', steps, note: REPAIR_NOTE };
  }

  if (f.agent === 'none') {
    add({ id: 'install_agent', who: 'admin_at_computer', title: 'Install the agent',
      detail: 'No agent has ever reported from this device: it has RustDesk only. Add device makes an installer for it; on a Mac or Linux computer the installer must run with sudo.' });
    return { needed: true, why: 'This device has no agent, so it cannot receive work.', steps, note: REPAIR_NOTE };
  }

  if (silent) {
    if (f.transport === 'registered') {
      add({ id: 'reachable_silent', who: 'person_at_computer', title: 'The computer is on: its agent is not running',
        detail: 'hbbs has its RustDesk registered, so the computer is on and online and you can connect to it. The agent\'s scheduled task is what has stopped. Connect, then run the steps below as an administrator.' });
    } else {
      add({ id: 'power_network', who: 'person_at_computer', title: 'Check the computer is on and online',
        detail: f.transport === 'not_registered'
          ? 'Neither the agent nor RustDesk is reaching this server. Ask the person at the computer whether it is on, awake and on the network, then continue below.'
          : 'Rem0te cannot tell whether RustDesk reaches this server (Transport is Unknown). Ask the person at the computer whether it is on, awake and on the network, then continue below.' });
    }
  }

  if (f.platform === 'windows' && f.agent === 'signed') {
    add({ id: 'signed_status', who: 'admin_at_computer', title: 'Ask the agent what it last did',
      detail: 'Prints its trust state and last update result. Its log says why a check-in or an update failed (docs: Signed updates refused).',
      commands: ['win_signed_status', 'win_signed_log'] });
    add({ id: 'task_query', who: 'admin_at_computer', title: 'Check the heartbeat task',
      detail: 'Rem0teHeartbeat runs every three minutes. Look at Last Result: 0 is success; anything else, with the log above, says what failed.',
      commands: ['win_task_query'] });
    if (f.migration?.fetched) {
      add({ id: 'migration_rescue', who: 'admin_at_computer', title: 'Finish the upgrade it fetched',
        detail: 'It fetched its upgrade to the signed agent and went quiet. This runs the migration again from the copy it downloaded; it keeps the device\'s identity.',
        commands: ['win_migrate_rescue', 'win_install_log'] });
    }
    add({ id: 'signed_update', who: 'admin_at_computer', title: 'Reinstall the signed heartbeat',
      detail: 'Installs only what the signed release lists, reinstalls the heartbeat task and removes leftovers of the standard agent. It keeps the enrolment and the RustDesk password.',
      commands: ['win_signed_update'] });
  } else if (f.platform === 'windows') {
    add({ id: 'task_query', who: 'admin_at_computer', title: 'Check the heartbeat task',
      detail: 'Rem0teHeartbeat runs every three minutes. Last Result 0 is success. Last Result 1 with Access denied reading heartbeat.ps1 is the 0.18.22 permissions fault (docs: A device went offline right after Update or Reinstall agent).',
      commands: ['win_task_query', 'win_acl_check'] });
    add({ id: 'task_run', who: 'admin_at_computer', title: 'Run it once now',
      detail: 'Starts the same task immediately. If the device then checks in, it was a missed run; if not, reinstall.',
      commands: ['win_task_run'] });
    if (f.migration?.fetched) {
      add({ id: 'migration_rescue', who: 'admin_at_computer', title: 'Finish the upgrade it fetched',
        detail: 'It fetched its upgrade to the signed agent and went quiet. This runs the migration again from the copy it downloaded; it keeps the device\'s identity.',
        commands: ['win_migrate_rescue', 'win_install_log'] });
    }
    if (f.updateTrust === 'signed_only') {
      add({ id: 'signed_only', who: 'console', title: 'Move it to the signed agent',
        detail: 'A standard agent is read-only until it is migrated (0.202): this portal hands it no update, reinstall or password rotation, on purpose. Use Upgrade to full agent on the Agent card, or its one-line command on the computer.' });
    }
  } else if (f.platform === 'linux') {
    add({ id: 'linux_timer', who: 'admin_at_computer', title: 'Check the agent timer and its log',
      detail: 'rem0te-agent.timer runs the agent every three minutes. The journal says why the last run failed.',
      commands: ['linux_timer_status', 'linux_journal'] });
    add({ id: 'linux_run', who: 'admin_at_computer', title: 'Run it once now', detail: 'Runs the same one-shot service immediately.', commands: ['linux_run_now'] });
  } else if (f.platform === 'macos') {
    add({ id: 'mac_daemon', who: 'admin_at_computer', title: 'Check the agent daemon and its log',
      detail: 'com.rem0te.agent runs the agent every 180 seconds. Its log says why the last run failed.',
      commands: ['mac_daemon_status', 'mac_log'] });
    add({ id: 'mac_run', who: 'admin_at_computer', title: 'Run it once now', detail: 'Restarts the same daemon immediately.', commands: ['mac_run_now'] });
  }

  if (silent && f.transport !== 'registered' && f.platform === 'windows') {
    add({ id: 'rustdesk_service', who: 'admin_at_computer', title: 'Check RustDesk is running too',
      detail: 'RustDesk is not registered with this server either. If its service is stopped, start it; if it runs and still does not register, the computer cannot reach this server on 21116/udp and 21116/tcp.',
      commands: ['win_rustdesk_service'] });
  }

  if (silent && f.platform === 'windows' && f.trayPaired !== null) {
    add({ id: 'tray', who: 'person_at_computer', title: 'Expect the tray to wait for the agent',
      detail: f.agent === 'signed'
        ? 'The tray icon (chat, self-help, support requests) is started by the heartbeat. It comes back at the first check-in after the repair.'
        : f.trayPaired
          ? 'The tray is paired, but chat and self-help go through the agent: they work again once it checks in.'
          : 'The tray pairs at a check-in, so it cannot pair until the agent checks in again.' });
  }

  add({ id: 'reinstall', who: 'admin_at_computer', title: 'Last resort: re-run the installer',
    detail: 'More → Reinstall manually makes a one-time link for this device that keeps its customer, site and access. Pressing Update agent is not enough while the agent is not checking in: the heartbeat is what would act on it.' });

  return {
    needed: true,
    why: f.candidateSecret || f.noDeviceSecret
      ? 'The agent cannot authenticate, so it cannot receive work.'
      : f.checkIn === 'never' ? 'The agent has never checked in, so it cannot receive work.' : 'The agent is not checking in, so work queued for it waits.',
    steps,
    note: REPAIR_NOTE,
  };
}

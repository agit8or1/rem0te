/**
 * Monitoring profiles (0.109, UX P1-14; directive §20): optional starting
 * sets for workstations, servers and critical infrastructure.
 *
 * Pure: data and two functions of their arguments. No database, no clock.
 *
 * A profile is applied only when a person previews it and confirms exactly
 * what the preview said (`MonitoringAdminService.addProfile`), and each rule
 * then goes through `createRule` as an ordinary, audited monitor. Applying a
 * profile never changes a monitor that already exists at the scope: a key
 * that is already there is kept as it is and listed as kept, so the person
 * changes it themselves if they want the profile's value.
 *
 * Every rule uses a monitor kind that only reads what the agent or the
 * inventory already reports. No profile names an action, a script, a
 * restart, an approval or a permission, so applying one grants nothing and
 * runs nothing on a device. The keys are the recommended set's where the
 * meaning is the same (so a profile and "Add recommended" never watch the
 * same thing twice), plus three role services for critical infrastructure,
 * each `alertIfMissing: false` so a device without that role raises nothing.
 */
import { AGENT_SILENT_BOUNDS, DISK_ERRORS_PARAMS, type MonitorKind, type Severity } from './engine';

export interface ProfileRule {
  key: string;
  kind: MonitorKind;
  name: string;
  severity: Severity;
  params: Record<string, unknown>;
  /** One sentence: why this value for this kind of device. */
  why: string;
}

export interface MonitorProfile {
  id: 'workstation' | 'server' | 'critical';
  label: string;
  /** Which devices it is meant for, in plain words. */
  forWhat: string;
  /** Where to apply it, in plain words. */
  where: string;
  rules: ProfileRule[];
}

const DISK_ERRORS = { key: 'disk-errors', kind: 'EVENT_MATCH' as const, name: 'Disk errors in the System log', severity: 'CRITICAL' as const, params: DISK_ERRORS_PARAMS };

export const MONITOR_PROFILES: readonly MonitorProfile[] = [
  {
    id: 'workstation',
    label: 'Workstations',
    forWhat: 'Desktops and laptops people sign in to. They are switched off at night and travel, so being offline is normal and only worth a note after an hour.',
    where: 'A device group of workstations, or a customer that has only workstations.',
    rules: [
      { key: 'offline', kind: 'OFFLINE', name: 'Computer offline', severity: 'INFO', params: { minutes: 60 }, why: 'Workstations are shut down and carried around; an hour avoids an alert every evening.' },
      { key: 'disk-free', kind: 'DISK_FREE', name: 'System disk nearly full', severity: 'WARNING', params: { minFreePercent: 10 }, why: 'Below 10% free, Windows updates and profiles start to fail.' },
      { key: 'memory-high', kind: 'MEMORY_HIGH', name: 'Memory exhausted', severity: 'INFO', params: { percent: 95, samples: 5 }, why: 'Worth knowing when someone says it is slow, not worth waking anyone.' },
      { key: 'reboot-pending', kind: 'REBOOT_PENDING', name: 'Restart pending for 7 days', severity: 'INFO', params: { hours: 168 }, why: 'People postpone restarts; a week is when it starts to hold back updates.' },
      { ...DISK_ERRORS, why: 'A failing disk loses someone\'s work; this is the same monitor as the recommended set.' },
      { key: 'updates-missing', kind: 'UPDATES_MISSING', name: 'Security updates outstanding for 30 days', severity: 'WARNING', params: { days: 30, classes: ['security', 'critical'] }, why: 'A month is one Patch Tuesday cycle missed.' },
      { key: 'update-failed', kind: 'UPDATE_FAILED', name: 'An update failed to install', severity: 'WARNING', params: { days: 7 }, why: 'A failed update usually fails again until someone looks.' },
      { key: 'agent-silent', kind: 'AGENT_SILENT', name: 'Agent silent, RustDesk still reachable', severity: 'WARNING', params: { minutes: AGENT_SILENT_BOUNDS.def }, why: 'The device is up but its monitoring, patching and inventory have stopped.' },
    ],
  },
  {
    id: 'server',
    label: 'Servers',
    forWhat: 'Servers that should always be on: file, application and print servers.',
    where: 'A device group of servers. A customer-wide profile would also tighten its workstations.',
    rules: [
      { key: 'offline', kind: 'OFFLINE', name: 'Server offline', severity: 'CRITICAL', params: { minutes: 5 }, why: 'A server that is off is an outage for everyone who uses it.' },
      { key: 'disk-free', kind: 'DISK_FREE', name: 'System disk nearly full', severity: 'WARNING', params: { minFreePercent: 15 }, why: 'Servers fill faster (logs, updates, shadow copies); 15% gives time to act.' },
      { key: 'drive-free', kind: 'DRIVE_FREE', name: 'Data drives nearly full', severity: 'WARNING', params: { minFreePercent: 15, exceptDrives: ['C:'] }, why: 'Data drives hold shares and databases; C: is left to the system-disk monitor so it is not alerted twice.' },
      { key: 'cpu-high', kind: 'CPU_HIGH', name: 'Processor pinned', severity: 'WARNING', params: { percent: 90, samples: 10 }, why: 'Ten samples in a row rules out a scheduled job; a server pinned that long is degrading service.' },
      { key: 'memory-high', kind: 'MEMORY_HIGH', name: 'Memory exhausted', severity: 'WARNING', params: { percent: 95, samples: 5 }, why: 'A server out of memory pages to disk and slows every client.' },
      { key: 'reboot-pending', kind: 'REBOOT_PENDING', name: 'Restart pending for 3 days', severity: 'WARNING', params: { hours: 72 }, why: 'Installed updates are not in effect until the restart.' },
      { key: 'uptime-long', kind: 'UPTIME_LONG', name: 'Not restarted for 45 days', severity: 'INFO', params: { days: 45 }, why: 'More than a month and a half without a restart means at least one monthly update was never finished.' },
      { ...DISK_ERRORS, why: 'The same monitor as the recommended set.' },
      { key: 'updates-missing', kind: 'UPDATES_MISSING', name: 'Security updates outstanding for 14 days', severity: 'WARNING', params: { days: 14, classes: ['security', 'critical'] }, why: 'Servers are reachable by more people; two weeks is half a cycle.' },
      { key: 'update-failed', kind: 'UPDATE_FAILED', name: 'An update failed to install', severity: 'WARNING', params: { days: 3 }, why: 'Caught before the next maintenance window.' },
      { key: 'agent-silent', kind: 'AGENT_SILENT', name: 'Agent silent, RustDesk still reachable', severity: 'WARNING', params: { minutes: AGENT_SILENT_BOUNDS.def }, why: 'The server is up but nothing about it is being reported.' },
    ],
  },
  {
    id: 'critical',
    label: 'Critical infrastructure',
    forWhat: 'Domain controllers, DNS and DHCP servers and Hyper-V hosts: the machines everything else depends on.',
    where: 'A device group holding only those machines, with a lower priority number than the servers group so it wins for them.',
    rules: [
      { key: 'offline', kind: 'OFFLINE', name: 'Critical server offline', severity: 'CRITICAL', params: { minutes: 5 }, why: 'Sign-in, name resolution or every virtual machine stops with it.' },
      { key: 'disk-free', kind: 'DISK_FREE', name: 'System disk nearly full', severity: 'CRITICAL', params: { minFreePercent: 20 }, why: 'Active Directory stops accepting writes when its disk fills.' },
      { key: 'drive-free', kind: 'DRIVE_FREE', name: 'Data drives nearly full', severity: 'CRITICAL', params: { minFreePercent: 20, exceptDrives: ['C:'] }, why: 'A full volume under virtual machines pauses them.' },
      { key: 'cpu-high', kind: 'CPU_HIGH', name: 'Processor pinned', severity: 'WARNING', params: { percent: 90, samples: 5 }, why: 'Caught sooner than on an ordinary server.' },
      { key: 'memory-high', kind: 'MEMORY_HIGH', name: 'Memory exhausted', severity: 'WARNING', params: { percent: 90, samples: 5 }, why: 'A host short of memory cannot start or move virtual machines.' },
      { key: 'reboot-pending', kind: 'REBOOT_PENDING', name: 'Restart pending for a day', severity: 'WARNING', params: { hours: 24 }, why: 'Plan the restart of a critical machine deliberately, not by accident.' },
      { ...DISK_ERRORS, why: 'The same monitor as the recommended set.' },
      { key: 'updates-missing', kind: 'UPDATES_MISSING', name: 'Security updates outstanding for 7 days', severity: 'WARNING', params: { days: 7, classes: ['security', 'critical'] }, why: 'These are the machines an attacker wants first.' },
      { key: 'update-failed', kind: 'UPDATE_FAILED', name: 'An update failed to install', severity: 'CRITICAL', params: { days: 1 }, why: 'A failed update on a domain controller is looked at the same day.' },
      { key: 'agent-silent', kind: 'AGENT_SILENT', name: 'Agent silent, RustDesk still reachable', severity: 'CRITICAL', params: { minutes: AGENT_SILENT_BOUNDS.min }, why: 'The shortest silence the console allows.' },
      { key: 'svc-ntds', kind: 'SERVICE_STOPPED', name: 'Active Directory Domain Services stopped', severity: 'CRITICAL', params: { service: 'NTDS', alertIfMissing: false, ignoreDisabled: true }, why: 'Only on a domain controller; elsewhere the service does not exist and nothing is raised.' },
      { key: 'svc-dns', kind: 'SERVICE_STOPPED', name: 'DNS Server stopped', severity: 'CRITICAL', params: { service: 'DNS', alertIfMissing: false, ignoreDisabled: true }, why: 'Only where the DNS Server role is installed.' },
      { key: 'svc-dhcp', kind: 'SERVICE_STOPPED', name: 'DHCP Server stopped', severity: 'CRITICAL', params: { service: 'DHCPServer', alertIfMissing: false, ignoreDisabled: true }, why: 'Only where the DHCP Server role is installed.' },
      { key: 'svc-vmms', kind: 'SERVICE_STOPPED', name: 'Hyper-V Virtual Machine Management stopped', severity: 'CRITICAL', params: { service: 'vmms', alertIfMissing: false, ignoreDisabled: true }, why: 'Only on a Hyper-V host; without it no virtual machine can be started or managed.' },
    ],
  },
];

export const PROFILE_IDS = ['workstation', 'server', 'critical'] as const;

export interface ExistingRule { key: string; kind: string; name: string; severity: string; enabled: boolean; params: unknown }

export interface ProfilePlan {
  profile: MonitorProfile['id'];
  /** Added if confirmed: no monitor with this key at the scope. */
  add: ProfileRule[];
  /** Already at the scope: left exactly as it is. */
  keep: { key: string; existing: ExistingRule; profile: ProfileRule; same: boolean }[];
}

const canon = (v: unknown): string => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a.localeCompare(b))) : x));

/** What applying `profile` at a scope holding `existing` would do. Never a change to an existing key. */
export function planProfile(profile: MonitorProfile, existing: readonly ExistingRule[]): ProfilePlan {
  const have = new Map(existing.map((r) => [r.key, r]));
  const add: ProfileRule[] = [];
  const keep: ProfilePlan['keep'] = [];
  for (const r of profile.rules) {
    const e = have.get(r.key);
    if (!e) { add.push(r); continue; }
    const same = e.kind === r.kind && e.severity === r.severity && e.enabled && canon(e.params) === canon(r.params);
    keep.push({ key: r.key, existing: e, profile: r, same });
  }
  return { profile: profile.id, add, keep };
}

/** The confirmation token: exactly which keys would be added. Order-free. */
export const planKeys = (p: Pick<ProfilePlan, 'add'>): string[] => p.add.map((r) => r.key).sort();

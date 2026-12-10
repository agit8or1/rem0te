/**
 * The security facts the read-only Linux and macOS agents report (0.126,
 * sec.assessment-posix; design: docs/security-center-design.md §2, S1b).
 *
 * The agents send a flat `security` object inside their inventory result,
 * one string per fact they could read (posix-agent.ts security_fields). A
 * fact they could not read is not in it. This module is the server's one
 * reading of that object:
 *
 *   - **Closed.** Only the keys of the reporting platform are kept, and only
 *     a value from that key's list. Anything else (an unknown key, another
 *     platform's key, a value not listed, a non-string) is dropped, so it is
 *     unknown, exactly as if the agent had not sent it.
 *   - **Absent is not false.** A dropped or missing fact stays missing; no
 *     default is filled in here. The judges in controls.ts decide what a
 *     missing fact means, and it is always unknown.
 *   - **Nothing at all is null.** An agent that sent no security object (an
 *     agent before 0.126), or nothing that survived, gives null: no finding is
 *     written, and the stored ones age into unknown.
 *
 * Pure: it imports nothing and reads no clock, environment or database.
 * scripts/unit-security-posix.mjs runs exactly this, and §119 checks it.
 */

export const POSIX_PLATFORMS = ['macos', 'linux'] as const;
export type PosixPlatform = (typeof POSIX_PLATFORMS)[number];

/** Each platform's keys and the values each may take, in the agents' words. */
export const POSIX_FACTS = {
  macos: {
    fileVault: ['on', 'off', 'encrypting', 'decrypting'],
    gatekeeper: ['enabled', 'disabled'],
    sip: ['enabled', 'disabled', 'custom'],
    firewall: ['on', 'off', 'block_all'],
    suAutoCheck: ['0', '1'],
    suCritical: ['0', '1'],
    suAutoDownload: ['0', '1'],
    suAutoInstallOs: ['0', '1'],
    suManaged: ['yes'],
    // 0.145 (sec.posix-admin-group, sec.posix-antivirus, sec.posix-authority, §137).
    adminCount: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'more'],
    // 0.180 (sec.posix-admin-group-complete, §170): whether the count read every source.
    adminSources: ['all', 'partial', 'unreadable'],
    xprotectAge: ['month', 'twomonths', 'older'],
    mdmEnrolled: ['yes', 'no'],
    profilesInstalled: ['yes', 'no'],
    mpFirewall: ['yes', 'no'],
    mpGatekeeper: ['yes', 'no'],
    mpSoftwareUpdate: ['yes', 'no'],
  },
  linux: {
    ufw: ['active', 'inactive'],
    firewalld: ['running', 'not_running'],
    nftInputDrop: ['yes', 'no'],
    rootCrypt: ['yes', 'no'],
    aptUnattended: ['unset', '0', '1'],
    uuInstalled: ['yes', 'no'],
    dnfAutoTimer: ['install', 'default', 'download', 'none'],
    dnfApplyUpdates: ['yes', 'no', 'unset'],
    sshd: ['present', 'absent'],
    sshRootLogin: ['yes', 'no', 'prohibit-password', 'without-password', 'forced-commands-only', 'default'],
    sshPasswordAuth: ['yes', 'no', 'default'],
    selinux: ['enforcing', 'permissive', 'off'],
    apparmor: ['enforcing', 'complain', 'off'],
    // 0.145 (sec.posix-admin-group, sec.posix-antivirus, sec.posix-authority, §137).
    adminCount: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'more'],
    // 0.180 (sec.posix-admin-group-complete, §170): whether the count read every source.
    adminSources: ['all', 'partial', 'unreadable'],
    clamav: ['present', 'absent'],
    clamDb: ['week', 'month', 'older'],
    cmPuppet: ['yes', 'no'],
    cmChef: ['yes', 'no'],
    cmSalt: ['yes', 'no'],
    cmAnsible: ['yes', 'no'],
    cmLandscape: ['yes', 'no'],
  },
} as const satisfies Record<PosixPlatform, Record<string, readonly string[]>>;

export type PosixFacts = Readonly<Record<string, string>>;

/**
 * 0.145 (sec.posix-admin-group, §137): how many accounts besides root are in
 * the macOS admin group, or the Linux sudo and wheel groups. A count only:
 * the agents never send a name. Above ten it is "more". The same list on
 * both platforms. From 0.180 (§170) the count also takes in primary-group
 * members, sudoers grants (Linux) and nested groups (macOS), and
 * `adminSources` says whether every source was read (ADMIN_SOURCES).
 */
export const ADMIN_COUNTS = POSIX_FACTS.linux.adminCount;
/** 0.180 (§170): `all` when every source was read; otherwise the count is a floor. The same on both platforms. */
export const ADMIN_SOURCES = POSIX_FACTS.linux.adminSources;

/** At most this many facts are read from one report (the agent sends at most 24; Linux lists 22 keys, macOS 17). */
export const MAX_FACTS = 24;

/**
 * APT::Periodic::Unattended-Upgrade is a number of days between runs: any
 * positive whole number means on. It is reduced to '1' here so the value
 * list stays closed; '0' and 'unset' are kept as they are.
 */
function normalise(key: string, v: string): string {
  if (key === 'aptUnattended' && /^[0-9]{1,4}$/.test(v)) return Number(v) > 0 ? '1' : '0';
  // 0.145: a count above ten is "more"; a leading zero is not a different count.
  if (key === 'adminCount' && /^[0-9]{1,6}$/.test(v)) return Number(v) > 10 ? 'more' : String(Number(v));
  return v;
}

/** The facts of `raw` that `platform` may report, or null when there are none. */
export function parsePosixFacts(platform: PosixPlatform, raw: unknown): PosixFacts | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const spec = POSIX_FACTS[platform] as Record<string, readonly string[]>;
  const out: Record<string, string> = {};
  let n = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (n >= MAX_FACTS) break;
    n++;
    if (!Object.prototype.hasOwnProperty.call(spec, k) || typeof v !== 'string' || v.length > 32) continue;
    const value = normalise(k, v);
    if (spec[k].includes(value)) out[k] = value;
  }
  return Object.keys(out).length ? out : null;
}

/** Which assessed platform a reported Endpoint.platform is, or null (as common/platform.ts reads it). */
export function assessedPlatform(platform: string | null | undefined): 'windows' | PosixPlatform | null {
  if (!platform) return null;
  const p = platform.trim();
  if (/windows/i.test(p)) return 'windows';
  if (/^(macos|mac|darwin|osx|os x)\b/i.test(p)) return 'macos';
  if (/^linux/i.test(p)) return 'linux';
  return null;
}

/**
 * The security control catalog (0.120, sec.assessment-windows; design:
 * docs/security-center-design.md §3.1–3.2).
 *
 * A control is one row of this closed list. It names the collector key that
 * supplies its evidence and the path within the stored (sanitised) result,
 * and its `judge` turns that evidence into pass, fail, unknown or
 * not_applicable, with one line of evidence and a `basis` — the exact facts
 * it decided on, which the fingerprint is taken over.
 *
 * Pure: it imports node:crypto and two pure modules (interpret.ts and
 * catalog.ts), reads no clock (the evidence time is passed in) and
 * touches no database. The unit test (scripts/unit-security-findings.mjs)
 * runs exactly what the API runs, and §114 checks the imports.
 *
 * The rules that matter most:
 *   - **Unknown is never pass.** A value the device could not read, a check
 *     that did not run and a result too large to keep are unknown.
 *   - **Stale is unknown.** A finding older than its control's freshness
 *     limit is shown as unknown (`effectiveStatus`), whatever it said.
 *   - **A Windows default is said out loud.** Where a registry value is not
 *     set and Windows documents what it does then, the judge uses that and
 *     its evidence says "not set; Windows default …". Where Windows does not
 *     say (RunAsPPL on Windows 11), not set is unknown.
 *   - **The existing five checks are judged as the Diagnostics tab judges
 *     them** (interpret.ts): healthy is pass, warning and critical are fail,
 *     unsupported is not applicable, unknown is unknown.
 */
import { createHash } from 'node:crypto';
import { interpret, type HealthState } from '../diagnostics-catalog/interpret';
import type { RegState } from '../diagnostics-catalog/catalog';

export const CONTROL_STATUSES = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];
export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
/** The nine scoring categories (design §3.1, §3.4). */
export const CATEGORIES = ['identity', 'endpoint_protection', 'patching', 'network', 'encryption', 'hardening', 'logging', 'application', 'configuration'] as const;
export type Category = (typeof CATEGORIES)[number];
/** Who sets the value, when the device says so. */
export const MANAGED_BY = ['group_policy', 'mdm'] as const;
export type ManagedBy = (typeof MANAGED_BY)[number];
/** How the evidence was collected: the collector key's family. */
export const METHODS = ['palette_v1', 'baseline_v1'] as const;
export type Method = (typeof METHODS)[number];

/** Bumped when a judge or a threshold changes. Part of every basis, so a changed rule is a changed fingerprint. */
export const CONTROLS_VERSION = 1;
/** Every control's freshness limit: four days, so a device off over a weekend is not stale on Monday. */
export const DEFAULT_FRESHNESS_MS = 4 * 86_400_000;

export interface Judgement {
  status: ControlStatus;
  /** One line, plain words. */
  evidence: string;
  /** The exact facts decided on. Canonical JSON of [id, status, basis] is the fingerprint. */
  basis: Record<string, unknown>;
  managedBy: ManagedBy | null;
}

export interface Control {
  id: string;
  category: Category;
  severity: Severity;
  /** A failed critical control caps the posture score (design §3.4, S2). */
  critical: boolean;
  title: string;
  why: string;
  fix: string;
  /** The collector key that supplies the evidence, and the path within its stored result. */
  key: string;
  path: string;
  method: Method;
  freshnessMs: number;
  judge(result: unknown, evidenceAt: string | null): Judgement;
}

type R = Record<string, unknown>;
const obj = (v: unknown): R => (v && typeof v === 'object' && !Array.isArray(v) ? (v as R) : {});
const judged = (status: ControlStatus, evidence: string, basis: R, managedBy: ManagedBy | null = null): Judgement => ({ status, evidence, basis: { v: CONTROLS_VERSION, ...basis }, managedBy });

// ── The existing palette checks, through interpret.ts ───────────────────────

const FROM_HEALTH: Record<HealthState, ControlStatus> = { healthy: 'pass', warning: 'fail', critical: 'fail', unknown: 'unknown', unsupported: 'not_applicable' };

/** A finding of interpret()'s for `key`, picked by `pick`, as a judgement. No such finding is unknown. */
function viaInterpret(key: string, pick: (f: { id: string; label: string }) => boolean) {
  return (result: unknown, evidenceAt: string | null): Judgement => {
    const r = obj(result);
    if (r.tooLarge === true) return judged('unknown', 'The result was too large to keep.', { key, finding: null });
    const i = interpret(key, result, evidenceAt);
    const f = i?.findings.find(pick);
    if (!i || !f) return judged('unknown', 'Not reported by this check.', { key, finding: null });
    return judged(FROM_HEALTH[f.state], f.detail, { key, finding: f.id, state: f.state, detail: f.detail });
  };
}

// ── security_baseline ───────────────────────────────────────────────────────

interface Reading { state: RegState; value: number | null; policyState?: RegState; policyValue?: number | null; mdmState?: RegState }
const reading = (result: unknown, id: string): Reading => {
  const x = obj(obj(obj(result).registry)[id]);
  const st = typeof x.state === 'string' ? (x.state as RegState) : 'unreadable';
  return { state: st, value: typeof x.value === 'number' ? x.value : null, policyState: x.policyState as RegState | undefined, policyValue: typeof x.policyValue === 'number' ? x.policyValue : null, mdmState: x.mdmState as RegState | undefined };
};
const managed = (r: Reading): ManagedBy | null => (r.policyState === 'set' ? 'group_policy' : r.mdmState === 'set' ? 'mdm' : null);
/** The value Windows applies: the Group Policy value when one is set, else the local one. */
function effective(r: Reading): { kind: 'value'; value: number; source: 'policy' | 'local' } | { kind: 'absent' | 'nokey' | 'unreadable' } {
  if (r.policyState === 'set') return r.policyValue === null || r.policyValue === undefined ? { kind: 'unreadable' } : { kind: 'value', value: r.policyValue, source: 'policy' };
  if (r.policyState === 'unreadable') return { kind: 'unreadable' };
  if (r.state === 'set') return r.value === null ? { kind: 'unreadable' } : { kind: 'value', value: r.value, source: 'local' };
  return { kind: r.state === 'absent' ? 'absent' : r.state === 'nokey' ? 'nokey' : 'unreadable' };
}

interface RegRule {
  id: string;
  /** What not set means: Windows' documented default, or null when it is not known (then unknown). */
  defaultValue: number | null;
  /** The key missing altogether: a value, the same as absent ('absent'), or unknown (null). */
  nokey?: number | 'absent' | null;
  pass: (v: number) => boolean;
  says: (v: number) => string;
}
function regJudge(rule: RegRule) {
  return (result: unknown): Judgement => {
    if (obj(result).tooLarge === true) return judged('unknown', 'The result was too large to keep.', { value: rule.id, state: null });
    const r = reading(result, rule.id);
    const e = effective(r);
    const by = managed(r);
    const base = { value: rule.id, state: r.state, policyState: r.policyState ?? null };
    if (e.kind === 'unreadable') return judged('unknown', 'Could not be read on the device.', base, by);
    let v: number, source: string;
    if (e.kind === 'value') { v = e.value; source = e.source; }
    else {
      const nk = e.kind === 'nokey' ? (rule.nokey === undefined ? 'absent' : rule.nokey) : 'absent';
      if (nk === null) return judged('unknown', 'Not set, and Windows does not say what that means here.', { ...base, source: 'unset' }, by);
      if (nk === 'absent') {
        if (rule.defaultValue === null) return judged('unknown', 'Not set, and Windows does not say what that means here.', { ...base, source: 'unset' }, by);
        v = rule.defaultValue; source = 'default';
      } else { v = nk; source = 'nokey'; }
    }
    const ok = rule.pass(v);
    const words = rule.says(v);
    const evidence = source === 'default' ? `Not set; Windows' default: ${words}` : source === 'nokey' ? words : `${words}${source === 'policy' ? ' (set by Group Policy)' : ''}`;
    return judged(ok ? 'pass' : 'fail', evidence, { ...base, source, effective: v }, by);
  };
}

const sub = (result: unknown, k: string) => obj(obj(result)[k]);
const tooLarge = (result: unknown) => obj(result).tooLarge === true;

function defenderPref(field: string, hint: string, pass: (v: number) => boolean, says: (v: number) => string) {
  return (result: unknown): Judgement => {
    if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { field, read: null });
    const d = sub(result, 'defender');
    const h = obj(obj(d.hints)[hint]);
    const by: ManagedBy | null = h.policyState === 'set' ? 'group_policy' : h.mdmState === 'set' ? 'mdm' : null;
    if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { field, read: false });
    if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { field, read: true, supported: false });
    const v = d[field];
    if (typeof v !== 'number') return judged('unknown', 'Not reported by Defender.', { field, read: true, value: null }, by);
    return judged(pass(v) ? 'pass' : 'fail', says(v), { field, read: true, value: v }, by);
  };
}
const MODE: Record<number, string> = { 0: 'off', 1: 'on (block)', 2: 'audit only' };

// ── The catalog ─────────────────────────────────────────────────────────────

const F = DEFAULT_FRESHNESS_MS;
const P = 'palette_v1' as const, B = 'baseline_v1' as const;

export const CONTROLS: readonly Control[] = [
  // Endpoint protection: Defender status (interpret.ts)
  { id: 'win.defender.realtime', category: 'endpoint_protection', severity: 'critical', critical: true, title: 'Antivirus real-time protection',
    why: 'Without real-time protection, malware runs before anything looks at it.', fix: 'Turn real-time protection on in Windows Security, or check that the device\'s other antivirus is running.',
    key: 'defender_status', path: 'realTimeProtectionEnabled', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'antivirus') },
  { id: 'win.defender.tamper', category: 'endpoint_protection', severity: 'medium', critical: false, title: 'Defender tamper protection',
    why: 'Tamper protection stops malware with administrator rights from turning Defender off.', fix: 'Turn on tamper protection in Windows Security, or through Intune or Defender for Endpoint.',
    key: 'defender_status', path: 'isTamperProtected', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'tamper') },
  { id: 'win.defender.signatures', category: 'endpoint_protection', severity: 'high', critical: false, title: 'Antivirus signatures up to date',
    why: 'Old signatures miss recent malware.', fix: 'Check that the device reaches Windows Update or its update source, and update the signatures.',
    key: 'defender_status', path: 'signatureLastUpdated', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'signatures') },
  { id: 'win.defender.scan', category: 'endpoint_protection', severity: 'low', critical: false, title: 'A recent antivirus scan',
    why: 'A scheduled scan finds what real-time protection missed.', fix: 'Check that Defender\'s scheduled scan runs, or start a quick scan on the device.',
    key: 'defender_status', path: 'quickScanEndAt', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'scan') },
  // Network: firewall (interpret.ts)
  { id: 'win.firewall.profile.domain', category: 'network', severity: 'high', critical: false, title: 'Firewall on: Domain profile',
    why: 'The firewall blocks unsolicited connections on a domain network.', fix: 'Turn the Domain profile on in Windows Defender Firewall, or in the Group Policy that sets it.',
    key: 'firewall_status', path: 'profiles.Domain', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'domain') },
  { id: 'win.firewall.profile.private', category: 'network', severity: 'high', critical: false, title: 'Firewall on: Private profile',
    why: 'The firewall blocks unsolicited connections on a home or office network.', fix: 'Turn the Private profile on in Windows Defender Firewall.',
    key: 'firewall_status', path: 'profiles.Private', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'private') },
  { id: 'win.firewall.profile.public', category: 'network', severity: 'critical', critical: true, title: 'Firewall on: Public profile',
    why: 'On a public network anyone nearby can reach the device\'s open ports.', fix: 'Turn the Public profile on in Windows Defender Firewall.',
    key: 'firewall_status', path: 'profiles.Public', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'public') },
  // Encryption (interpret.ts)
  { id: 'win.bitlocker.os_volume', category: 'encryption', severity: 'critical', critical: true, title: 'Windows volume encrypted with BitLocker',
    why: 'A lost or stolen device gives away everything on an unencrypted disk.', fix: 'Turn on BitLocker for the Windows volume, and keep its recovery key where the customer can find it.',
    key: 'bitlocker_status', path: 'volumes[OperatingSystem]', method: P, freshnessMs: F,
    judge: (result, at) => {
      const r = obj(result);
      if (r.supported === true && Array.isArray(r.volumes) && !r.volumes.some((v) => obj(v).volumeType === 'OperatingSystem')) return judged('unknown', 'No Windows volume was reported.', { key: 'bitlocker_status', finding: 'os-volume' });
      return viaInterpret('bitlocker_status', (f) => f.label.endsWith('(Windows)') || f.id === 'bitlocker')(result, at);
    } },
  // Hardening: boot (interpret.ts)
  { id: 'win.secureboot.enabled', category: 'hardening', severity: 'medium', critical: false, title: 'Secure Boot on',
    why: 'Secure Boot stops a bootkit from loading before Windows.', fix: 'Turn Secure Boot on in the device\'s firmware settings.',
    key: 'secure_boot_tpm', path: 'secureBoot', method: P, freshnessMs: F, judge: viaInterpret('secure_boot_tpm', (f) => f.id === 'secure-boot') },
  { id: 'win.tpm.ready', category: 'hardening', severity: 'low', critical: false, title: 'TPM present and ready',
    why: 'BitLocker, Credential Guard and Windows 11 depend on a working TPM.', fix: 'Turn the TPM on in the firmware settings, then let Windows prepare it.',
    key: 'secure_boot_tpm', path: 'tpm', method: P, freshnessMs: F, judge: viaInterpret('secure_boot_tpm', (f) => f.id === 'tpm') },
  // Identity: administrators (interpret.ts)
  { id: 'win.admins.count', category: 'identity', severity: 'medium', critical: false, title: 'Few local administrators',
    why: 'Every administrator account is a way to take the whole device.', fix: 'Remove user accounts that do not need to be administrators from the local Administrators group.',
    key: 'local_admins', path: 'members', method: P, freshnessMs: F,
    // Only a list the agent says it read (its method) is judged; anything else is unknown, never "no administrators".
    judge: (result, at) => (['localaccounts', 'cim'].includes(String(obj(result).method)) ? viaInterpret('local_admins', (f) => f.id === 'members')(result, at) : judged('unknown', 'The Administrators group could not be read.', { key: 'local_admins', finding: null })) },

  // ── security_baseline ──
  { id: 'win.uac.enabled', category: 'hardening', severity: 'critical', critical: true, title: 'User Account Control on',
    why: 'With UAC off, every program an administrator runs has full control of the device.', fix: 'Set "Run all administrators in Admin Approval Mode" to Enabled (EnableLUA = 1), then restart.',
    key: 'security_baseline', path: 'registry.uacEnableLua', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacEnableLua', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'User Account Control is on.' : 'User Account Control is off.') }) },
  { id: 'win.uac.admin_prompt', category: 'hardening', severity: 'medium', critical: false, title: 'Administrators are asked before elevating',
    why: 'When administrators are elevated without a prompt, malware they run is elevated too.', fix: 'Set "Behavior of the elevation prompt for administrators" to prompt for consent (ConsentPromptBehaviorAdmin 1–5, not 0).',
    key: 'security_baseline', path: 'registry.uacConsentPromptBehaviorAdmin', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacConsentPromptBehaviorAdmin', defaultValue: 5, pass: (v) => v >= 1 && v <= 5, says: (v) => (v === 0 ? 'Administrators are elevated without a prompt.' : `Administrators are prompted (level ${v}).`) }) },
  { id: 'win.uac.secure_desktop', category: 'hardening', severity: 'low', critical: false, title: 'Elevation prompts on the secure desktop',
    why: 'On the secure desktop, other programs cannot click the elevation prompt for the user.', fix: 'Set "Switch to the secure desktop when prompting for elevation" to Enabled (PromptOnSecureDesktop = 1).',
    key: 'security_baseline', path: 'registry.uacPromptOnSecureDesktop', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacPromptOnSecureDesktop', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Prompts use the secure desktop.' : 'Prompts do not use the secure desktop.') }) },
  { id: 'win.smb1.server_disabled', category: 'network', severity: 'high', critical: false, title: 'SMB 1.0 server off',
    why: 'SMB 1.0 is the protocol WannaCry and NotPetya spread through.', fix: 'Turn off SMB 1.0 (Windows Features → SMB 1.0/CIFS File Sharing Support).',
    key: 'security_baseline', path: 'smb1Server.enabled', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { smb1Server: null });
      const s = sub(result, 'smb1Server');
      if (s.read !== true || typeof s.enabled !== 'boolean') return judged('unknown', 'The SMB server configuration could not be read.', { read: s.read === true, enabled: null });
      return judged(s.enabled ? 'fail' : 'pass', s.enabled ? 'The SMB 1.0 server is on.' : 'The SMB 1.0 server is off.', { read: true, enabled: s.enabled });
    } },
  { id: 'win.smb1.client_disabled', category: 'network', severity: 'medium', critical: false, title: 'SMB 1.0 client off',
    why: 'The SMB 1.0 client lets the device be tricked into talking SMB 1.0 to a malicious server.', fix: 'Remove the SMB 1.0/CIFS Client feature.',
    key: 'security_baseline', path: 'registry.smb1ClientStart', method: B, freshnessMs: F,
    judge: regJudge({ id: 'smb1ClientStart', defaultValue: null, nokey: 4, pass: (v) => v === 4, says: (v) => (v === 4 ? 'The SMB 1.0 client is off or not installed.' : `The SMB 1.0 client driver is installed and set to start (start type ${v}).`) }) },
  { id: 'win.ntlm.lm_compat', category: 'identity', severity: 'high', critical: false, title: 'Only NTLMv2 is sent',
    why: 'LM and NTLMv1 responses can be cracked quickly from a captured sign-in.', fix: 'Set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only" or stronger (LmCompatibilityLevel 3 or more).',
    key: 'security_baseline', path: 'registry.lmCompatibilityLevel', method: B, freshnessMs: F,
    judge: regJudge({ id: 'lmCompatibilityLevel', defaultValue: 3, pass: (v) => v >= 3 && v <= 5, says: (v) => (v >= 3 ? `NTLMv2 only (level ${v}).` : `LM or NTLMv1 can be sent (level ${v}).`) }) },
  { id: 'win.rdp.nla', category: 'network', severity: 'high', critical: false, title: 'Remote Desktop requires Network Level Authentication',
    why: 'Without Network Level Authentication, anyone who can reach the port gets a Windows sign-in screen before proving who they are.', fix: 'Turn on "Allow connections only from computers running Remote Desktop with Network Level Authentication".',
    key: 'security_baseline', path: 'registry.rdpUserAuthentication', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { rdp: null });
      const deny = effective(reading(result, 'rdpDenyConnections'));
      // fDenyTSConnections: 1 (the default) refuses Remote Desktop connections altogether.
      const denied = deny.kind === 'value' ? deny.value === 1 : deny.kind === 'absent' ? true : null;
      if (denied === null) return judged('unknown', 'Whether Remote Desktop is on could not be read.', { rdpDeny: deny.kind });
      if (denied) return judged('not_applicable', 'Remote Desktop is off.', { rdpDeny: deny.kind === 'value' ? deny.value : 'default' });
      return regJudge({ id: 'rdpUserAuthentication', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Remote Desktop is on and requires Network Level Authentication.' : 'Remote Desktop is on without Network Level Authentication.') })(result);
    } },
  { id: 'win.lsa.protection', category: 'identity', severity: 'high', critical: false, title: 'LSA protection (RunAsPPL) on',
    why: 'LSA protection stops tools such as Mimikatz from reading passwords and hashes out of memory.', fix: 'Turn on "Configure LSASS to run as a protected process" (RunAsPPL = 1 or 2), then restart.',
    key: 'security_baseline', path: 'registry.lsaRunAsPpl', method: B, freshnessMs: F,
    // Not set is unknown, not off: Windows 11 22H2 and later can turn it on without this value.
    judge: regJudge({ id: 'lsaRunAsPpl', defaultValue: null, nokey: null, pass: (v) => v === 1 || v === 2, says: (v) => (v === 1 || v === 2 ? `LSA protection is on (${v === 2 ? 'without a UEFI lock' : 'with a UEFI lock'}).` : 'LSA protection is off.') }) },
  { id: 'win.credential_guard.running', category: 'identity', severity: 'medium', critical: false, title: 'Credential Guard running',
    why: 'Credential Guard keeps sign-in secrets out of reach of malware with administrator rights.', fix: 'Turn on Credential Guard (Virtualization Based Security with Credential Guard) where the device and its edition support it.',
    key: 'security_baseline', path: 'deviceGuard.servicesRunning', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceGuard: null });
      const g = sub(result, 'deviceGuard');
      if (g.read !== true) return judged('unknown', 'Device Guard could not be read.', { read: false });
      const running = Array.isArray(g.servicesRunning) ? (g.servicesRunning as number[]) : [];
      return judged(running.includes(1) ? 'pass' : 'fail', running.includes(1) ? 'Credential Guard is running.' : 'Credential Guard is not running.', { read: true, servicesRunning: running });
    } },
  { id: 'win.vbs.running', category: 'hardening', severity: 'low', critical: false, title: 'Virtualization-based security running',
    why: 'Virtualization-based security isolates Windows\' own secrets and code-integrity checks from the rest of the system.', fix: 'Turn on virtualization-based security where the hardware supports it.',
    key: 'security_baseline', path: 'deviceGuard.vbsStatus', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceGuard: null });
      const g = sub(result, 'deviceGuard');
      if (g.read !== true || typeof g.vbsStatus !== 'number') return judged('unknown', 'Device Guard could not be read.', { read: g.read === true, vbsStatus: null });
      const s = g.vbsStatus as number;
      return judged(s === 2 ? 'pass' : 'fail', s === 2 ? 'Virtualization-based security is running.' : s === 1 ? 'Virtualization-based security is turned on but not running.' : 'Virtualization-based security is off.', { read: true, vbsStatus: s });
    } },
  { id: 'win.powershell.script_block_logging', category: 'logging', severity: 'medium', critical: false, title: 'PowerShell script block logging',
    why: 'Script block logging records the PowerShell that ran, which is how most attacks are traced afterwards.', fix: 'Turn on "Turn on PowerShell Script Block Logging" in Group Policy or an MDM profile.',
    key: 'security_baseline', path: 'registry.psScriptBlockLogging', method: B, freshnessMs: F,
    // A policy-only value: not set means not turned on.
    judge: regJudge({ id: 'psScriptBlockLogging', defaultValue: 0, nokey: 0, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Script block logging is on.' : 'Script block logging is off.') }) },
  { id: 'win.powershell.module_logging', category: 'logging', severity: 'low', critical: false, title: 'PowerShell module logging',
    why: 'Module logging records the commands PowerShell modules ran.', fix: 'Turn on "Turn on Module Logging" in Group Policy or an MDM profile.',
    key: 'security_baseline', path: 'registry.psModuleLogging', method: B, freshnessMs: F,
    judge: regJudge({ id: 'psModuleLogging', defaultValue: 0, nokey: 0, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Module logging is on.' : 'Module logging is off.') }) },
  { id: 'win.autorun.disabled', category: 'hardening', severity: 'medium', critical: false, title: 'AutoRun off for every drive',
    why: 'AutoRun starts programs from a USB stick or disc as soon as it is connected.', fix: 'Set "Turn off AutoPlay" to All drives (NoDriveTypeAutoRun = 255).',
    key: 'security_baseline', path: 'registry.noDriveTypeAutoRun', method: B, freshnessMs: F,
    judge: regJudge({ id: 'noDriveTypeAutoRun', defaultValue: 0x91, nokey: 'absent', pass: (v) => v === 0xff, says: (v) => (v === 0xff ? 'AutoRun is off for every drive.' : `AutoRun is still on for some drives (NoDriveTypeAutoRun ${v}).`) }) },
  { id: 'win.guest.disabled', category: 'identity', severity: 'high', critical: false, title: 'Guest account off',
    why: 'An enabled Guest account lets anyone sign in without a password of their own.', fix: 'Disable the Guest account.',
    key: 'security_baseline', path: 'guest.enabled', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { guest: null });
      const g = sub(result, 'guest');
      if (g.read !== true) return judged('unknown', 'Local accounts could not be read.', { read: false });
      if (g.found !== true || typeof g.enabled !== 'boolean') return judged('unknown', 'No Guest account was found.', { read: true, found: g.found === true });
      return judged(g.enabled ? 'fail' : 'pass', g.enabled ? 'The Guest account is enabled.' : 'The Guest account is disabled.', { read: true, found: true, enabled: g.enabled });
    } },
  { id: 'win.anonymous.sam', category: 'identity', severity: 'medium', critical: false, title: 'No anonymous listing of accounts',
    why: 'Anonymous enumeration hands an attacker the device\'s account names.', fix: 'Enable "Network access: Do not allow anonymous enumeration of SAM accounts" (RestrictAnonymousSAM = 1).',
    key: 'security_baseline', path: 'registry.restrictAnonymousSam', method: B, freshnessMs: F,
    judge: regJudge({ id: 'restrictAnonymousSam', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Anonymous listing of accounts is refused.' : 'Anonymous listing of accounts is allowed.') }) },
  { id: 'win.anonymous.shares', category: 'identity', severity: 'low', critical: false, title: 'No anonymous listing of accounts and shares',
    why: 'Anonymous enumeration of shares tells an attacker where the data is.', fix: 'Enable "Network access: Do not allow anonymous enumeration of SAM accounts and shares" (RestrictAnonymous = 1).',
    key: 'security_baseline', path: 'registry.restrictAnonymous', method: B, freshnessMs: F,
    judge: regJudge({ id: 'restrictAnonymous', defaultValue: 0, pass: (v) => v >= 1, says: (v) => (v >= 1 ? 'Anonymous listing of shares is refused.' : 'Anonymous listing of shares is allowed.') }) },
  { id: 'win.defender.asr', category: 'endpoint_protection', severity: 'medium', critical: false, title: 'Attack surface reduction rules in block mode',
    why: 'Attack surface reduction rules stop common malware behaviour, such as Office starting scripts.', fix: 'Turn on attack surface reduction rules in block mode, through Intune, Group Policy or Defender for Endpoint.',
    key: 'security_baseline', path: 'defender.asrRules', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { asr: null });
      const d = sub(result, 'defender');
      const h = obj(obj(d.hints).asr);
      const by: ManagedBy | null = h.policyState === 'set' ? 'group_policy' : h.mdmState === 'set' ? 'mdm' : null;
      if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { read: false });
      if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { read: true, supported: false });
      const rules = (Array.isArray(d.asrRules) ? d.asrRules : []).map(obj);
      const blocking = rules.filter((r) => r.action === 1 || r.action === 6).length;
      const audit = rules.filter((r) => r.action === 2).length;
      return judged(blocking > 0 ? 'pass' : 'fail', blocking > 0 ? `${blocking} rule${blocking === 1 ? '' : 's'} in block or warn mode${audit ? `, ${audit} in audit` : ''}.` : rules.length ? `No rule in block mode (${audit} in audit).` : 'No attack surface reduction rule is set.', { read: true, blocking, audit, total: rules.length }, by);
    } },
  { id: 'win.defender.pua', category: 'endpoint_protection', severity: 'low', critical: false, title: 'Potentially unwanted apps blocked',
    why: 'Bundled adware and unwanted installers are a common first step.', fix: 'Turn on potentially unwanted app blocking (PUAProtection = 1).',
    key: 'security_baseline', path: 'defender.puaProtection', method: B, freshnessMs: F,
    judge: defenderPref('puaProtection', 'pua', (v) => v === 1, (v) => `PUA protection is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.cloud', category: 'endpoint_protection', severity: 'medium', critical: false, title: 'Cloud-delivered protection',
    why: 'Cloud protection catches new malware within minutes instead of at the next signature update.', fix: 'Turn on cloud-delivered protection (MAPS reporting basic or advanced).',
    key: 'security_baseline', path: 'defender.mapsReporting', method: B, freshnessMs: F,
    judge: defenderPref('mapsReporting', 'cloud', (v) => v >= 1, (v) => (v >= 1 ? `Cloud-delivered protection is on (${v === 2 ? 'advanced' : 'basic'}).` : 'Cloud-delivered protection is off.')) },
  { id: 'win.defender.network_protection', category: 'network', severity: 'low', critical: false, title: 'Defender network protection',
    why: 'Network protection blocks connections to known malicious sites from any program.', fix: 'Turn on network protection in block mode (EnableNetworkProtection = 1).',
    key: 'security_baseline', path: 'defender.networkProtection', method: B, freshnessMs: F,
    judge: defenderPref('networkProtection', 'networkProtection', (v) => v === 1, (v) => `Network protection is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.controlled_folders', category: 'endpoint_protection', severity: 'low', critical: false, title: 'Controlled Folder Access',
    why: 'Controlled Folder Access stops unknown programs from changing documents, which is what ransomware does.', fix: 'Turn on Controlled Folder Access in block mode, and allow the programs the customer needs.',
    key: 'security_baseline', path: 'defender.controlledFolderAccess', method: B, freshnessMs: F,
    judge: defenderPref('controlledFolderAccess', 'controlledFolderAccess', (v) => v === 1, (v) => `Controlled Folder Access is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.exclusions', category: 'endpoint_protection', severity: 'low', critical: false, title: 'No Defender exclusions',
    why: 'Malware hides in excluded folders, and an exclusion is easy to forget.', fix: 'Review Defender\'s exclusions on the device and remove the ones that are not needed.',
    key: 'security_baseline', path: 'defender.exclusionCounts', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { exclusions: null });
      const d = sub(result, 'defender');
      if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { read: false });
      if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { read: true, supported: false });
      const c = obj(d.exclusionCounts);
      const n = [c.path, c.extension, c.process];
      if (n.some((x) => typeof x !== 'number')) return judged('unknown', 'Windows did not show this account the exclusions.', { read: true, counts: n });
      const total = (n as number[]).reduce((a, b) => a + b, 0);
      return judged(total === 0 ? 'pass' : 'fail', total === 0 ? 'No exclusions.' : `${total} exclusion${total === 1 ? '' : 's'} (${c.path} path, ${c.extension} extension, ${c.process} process).`, { read: true, counts: n });
    } },
];

const BY_ID = new Map(CONTROLS.map((c) => [c.id, c]));
export function controlById(id: string): Control | undefined { return BY_ID.get(id); }
export function controlsForKey(key: string): Control[] { return CONTROLS.filter((c) => c.key === key); }
/** The collector keys that feed findings. */
export const ASSESSED_KEYS = [...new Set(CONTROLS.map((c) => c.key))];

// ── Freshness, coverage, fingerprint ────────────────────────────────────────

/** Stale counts as unknown. `now` and `checkedAt` are passed in; an unparsable time is stale. */
export function isStale(control: Pick<Control, 'freshnessMs'>, checkedAt: Date | string | null, now: number): boolean {
  if (!checkedAt) return true;
  const t = new Date(checkedAt).getTime();
  return !Number.isFinite(t) || now - t > control.freshnessMs;
}
export function effectiveStatus(control: Pick<Control, 'freshnessMs'>, status: string, checkedAt: Date | string | null, now: number): ControlStatus {
  if (!(CONTROL_STATUSES as readonly string[]).includes(status)) return 'unknown';
  if (status === 'not_applicable') return isStale(control, checkedAt, now) ? 'unknown' : 'not_applicable';
  return isStale(control, checkedAt, now) ? 'unknown' : (status as ControlStatus);
}

/** Decided ÷ applicable, over effective statuses. Unknown is applicable and undecided; not applicable is neither. */
export function coverageOf(statuses: ControlStatus[]): { decided: number; applicable: number; passed: number; failed: number; unknown: number; notApplicable: number } {
  const passed = statuses.filter((s) => s === 'pass').length, failed = statuses.filter((s) => s === 'fail').length;
  const unknown = statuses.filter((s) => s === 'unknown').length, notApplicable = statuses.filter((s) => s === 'not_applicable').length;
  return { decided: passed + failed, applicable: passed + failed + unknown, passed, failed, unknown, notApplicable };
}

function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v as R).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as R)[k])}`).join(',')}}`;
}
/** sha256 over the canonical [control id, status, basis], as host-security's fingerprintOf. */
export function fingerprintOf(controlId: string, status: ControlStatus, basis: unknown): string {
  return createHash('sha256').update(canonical([controlId, status, basis])).digest('hex');
}

/**
 * The Diagnostics tab's reading of a security_baseline result: its controls
 * as items, in the shape interpret.ts gives the other palette keys. Pass is
 * Healthy, fail is Warning (Critical for a critical control), unknown is
 * Unknown and not applicable is Unsupported.
 */
export function baselineInterpretation(result: unknown, evidenceAt: string | null) {
  const findings = controlsForKey('security_baseline').map((c) => {
    const j = c.judge(result, evidenceAt);
    const state: HealthState = j.status === 'pass' ? 'healthy' : j.status === 'fail' ? (c.critical || c.severity === 'critical' ? 'critical' : 'warning') : j.status === 'unknown' ? 'unknown' : 'unsupported';
    return { id: c.id, label: c.title, state, detail: j.managedBy ? `${j.evidence} Set by ${j.managedBy === 'mdm' ? 'an MDM' : 'Group Policy'}.` : j.evidence, evidenceAt };
  });
  const rank: Record<HealthState, number> = { critical: 4, warning: 3, unknown: 2, unsupported: 1, healthy: 0 };
  const overall = findings.length ? findings.reduce<HealthState>((a, f) => (rank[f.state] > rank[a] ? f.state : a), 'healthy') : 'unknown';
  return { version: CONTROLS_VERSION, overall, findings };
}

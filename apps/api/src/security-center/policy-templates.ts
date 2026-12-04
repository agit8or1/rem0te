/**
 * Security policy templates (0.127, sec.policy-engine, §120; design:
 * docs/security-center-design.md §3.15).
 *
 * A template is a revision shipped as data: a starting point a person
 * copies into a new policy of their own, which they may change before they
 * save it. Pure data with one type import; nothing here is ever assigned
 * by itself.
 *
 * Written in Rem0te's own words. Each one says which public Microsoft (and,
 * for macOS and Linux, Apple and distribution) guidance its settings are
 * aligned with. No template reproduces benchmark text or numbering, and none
 * claims that a device meeting it holds any certification or regulatory
 * standing (design D7: licensed benchmark content stays out until agreed).
 */
import type { SettingValue } from './policies';

export interface PolicyTemplate {
  id: string;
  name: string;
  summary: string;
  /** Public guidance the settings are aligned with: a title and its address, as text. */
  guidance: readonly { title: string; url: string }[];
  settings: readonly { control: string; value: SettingValue }[];
}

const R = 'required' as const;
const req = (...ids: string[]) => ids.map((control) => ({ control, value: R }));

const BASIC = req(
  // Windows: antivirus, firewall, disk encryption, UAC, SMB 1.0, Guest, Secure Boot.
  'win.defender.realtime', 'win.defender.tamper', 'win.defender.cloud',
  'win.firewall.profile.domain', 'win.firewall.profile.private', 'win.firewall.profile.public',
  'win.bitlocker.os_volume', 'win.uac.enabled', 'win.smb1.server_disabled', 'win.guest.disabled', 'win.secureboot.enabled',
  // macOS: disk encryption, firewall, Gatekeeper.
  'mac.filevault.enabled', 'mac.firewall.enabled', 'mac.gatekeeper.enabled',
  // Linux: disk encryption, firewall.
  'linux.disk.root_encrypted', 'linux.firewall.active',
);

const STANDARD = [
  ...BASIC,
  ...req(
    'win.uac.admin_prompt', 'win.uac.secure_desktop', 'win.smb1.client_disabled', 'win.ntlm.lm_compat', 'win.rdp.nla',
    'win.lsa.protection', 'win.autorun.disabled', 'win.anonymous.sam', 'win.anonymous.shares',
    'win.defender.pua', 'win.defender.network_protection', 'win.defender.asr', 'win.powershell.script_block_logging',
    'mac.sip.enabled', 'mac.updates.automatic',
    'linux.updates.automatic', 'linux.ssh.root_login', 'linux.ssh.password_auth',
  ),
];

const MS_BASELINES = { title: 'Microsoft Learn: Windows security baselines', url: 'https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines' };
const MS_DEFENDER = { title: 'Microsoft Learn: Microsoft Defender Antivirus in Windows', url: 'https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-windows' };
const MS_FIREWALL = { title: 'Microsoft Learn: Windows Firewall overview', url: 'https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/' };
const MS_BITLOCKER = { title: 'Microsoft Learn: BitLocker overview', url: 'https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/' };
const MS_SMB1 = { title: 'Microsoft Learn: How to detect, enable and disable SMBv1, SMBv2, and SMBv3 in Windows', url: 'https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3' };
const MS_LSA = { title: 'Microsoft Learn: Configure added LSA protection', url: 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection' };
const MS_ASR = { title: 'Microsoft Learn: Attack surface reduction rules overview', url: 'https://learn.microsoft.com/defender-endpoint/attack-surface-reduction' };
const APPLE_SECURITY = { title: 'Apple Platform Security guide', url: 'https://support.apple.com/guide/security/welcome/web' };

export const POLICY_TEMPLATES: readonly PolicyTemplate[] = [
  {
    id: 'basic-endpoint-security',
    name: 'Basic Endpoint Security',
    summary: 'The few settings every device should have: antivirus on and protected from tampering, the firewall on for every network, the system disk encrypted, User Account Control on, SMB 1.0 off and no Guest account. On macOS and Linux: disk encryption and the firewall, and Gatekeeper on a Mac.',
    guidance: [MS_BASELINES, MS_DEFENDER, MS_FIREWALL, MS_BITLOCKER, MS_SMB1, APPLE_SECURITY],
    settings: BASIC,
  },
  {
    id: 'standard-business-workstation',
    name: 'Standard Business Workstation',
    summary: 'Basic Endpoint Security, plus the settings a managed office computer usually has: administrators prompted on the secure desktop, NTLMv2 only, Remote Desktop with Network Level Authentication, LSA protection, AutoRun off, no anonymous listing, Defender\'s network protection, unwanted-app blocking and attack surface reduction rules, and PowerShell script block logging. On a Mac, System Integrity Protection and automatic security updates; on Linux, automatic security updates and SSH without root or password sign-in.',
    guidance: [MS_BASELINES, MS_DEFENDER, MS_LSA, MS_ASR, MS_SMB1, APPLE_SECURITY],
    settings: STANDARD,
  },
];

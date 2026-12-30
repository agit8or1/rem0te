/**
 * The one-click read-only diagnostics catalog (0.31).
 *
 * Plain module — no Nest, no Prisma — so the unit test and the static
 * invariant check read exactly what the API runs.
 *
 * **The catalog is closed.** A request names a key from this list and
 * nothing else: no parameters, no free text. The standard agent maps the key
 * to a fixed, read-only script block compiled into heartbeat.ps1
 * (public/windows-script.ts, "Diagnostics catalog (0.31)") and refuses any
 * key it does not know. The server refuses unknown keys at the request, at
 * delivery, at the result, and the database refuses them with a CHECK
 * constraint (migration 0031). Adding a diagnostic therefore means changing
 * all four, which is the point: nothing a console user types can reach a
 * SYSTEM shell.
 *
 * **Results are evidence, not trust.** Everything the agent reports is
 * re-shaped here field by field (unknown fields dropped, strings clamped and
 * redacted, numbers range-checked, lists cut) and then capped at
 * MAX_RESULT_BYTES before it is stored. The keys are snake_case and stable,
 * because INTEGRATION_COORDINATION.md §5 P1/P2 proposes advertising this
 * catalog to ClientSt0r as `diagnostics_readonly`.
 */

// ── security_baseline (0.120, §114) ──────────────────────────────────────────
/**
 * The security_baseline collector: the closed list of what it reads, shared
 * by the three places that must agree. It lives in this file because the
 * catalog stays import-free (the web's unit test transpiles it alone).
 *
 *   - the agent's block (public/windows-script.ts, Get-Rem0tePalBaseline)
 *     holds psSpecLines()'s output written out, so it reads exactly these
 *     values and no other. It is written out rather than imported because
 *     windows-script.ts must import nothing (build-signed-installer.mjs
 *     --from-source and the Windows lab load it alone);
 *     unit-security-findings.mjs fails when the two disagree;
 *   - the server's sanitiser (catalog.ts, sanitizeResult) keeps exactly
 *     these ids and drops anything else;
 *   - the controls (security-center/controls.ts) judge them.
 *
 * Read-only: every entry is a registry value
 * that is read, never written, and the block runs under §86's guard.
 *
 * **Unread is never a default.** Each value comes back in one of four
 * states: `set` (with its number), `absent` (the key exists, the value is
 * not set, so Windows uses its own default), `nokey` (the key does not
 * exist) and `unreadable` (reading failed). Only a control decides what
 * `absent` or `nokey` means, and says so in its evidence; `unreadable` is
 * always Unknown.
 *
 * **Who manages it.** `policy` names the HKLM\SOFTWARE\Policies value that
 * Group Policy writes and that Windows applies over the local one, where one
 * exists; `mdm` names the PolicyManager (Intune and other MDM) value under
 * HKLM\SOFTWARE\Microsoft\PolicyManager\current\device. Both are hints: the
 * value read wins, and the hint only says which authority set it.
 */

export type RegState = 'set' | 'absent' | 'nokey' | 'unreadable';
export const REG_STATES: readonly RegState[] = ['set', 'absent', 'nokey', 'unreadable'];

/**
 * 0.140 (sec.certificates, §132): the computer's own certificates, read by
 * security_baseline. Only the LocalMachine stores in CERT_STORES, by fixed
 * path; never a current user's store, never a private key. Personal (My) is
 * what is reported, one row per certificate with exactly CERT_FIELDS: its
 * thumbprint, expiry and issuer, whether a private key is attached (a flag,
 * the key is never opened), how its issuer chain ends (CERT_CHAINS) and
 * whether a later certificate for the same subject and issuer replaces it.
 * The subject is compared on the device and never sent. Trusted Root,
 * Third-Party Root and Intermediate are read only to trace issuers by name,
 * and only their counts leave the device.
 *
 * The chain is traced by name only: no signature, revocation list or
 * download is checked, so a certificate whose issuer is not on the device
 * is `issuer_not_found` (Windows may still fetch it when the certificate is
 * used), which the controls treat as unknown, never as trusted.
 */
export const CERT_STORES = ['My', 'Root', 'AuthRoot', 'CA'] as const;
export const CERT_FIELDS = ['thumbprint', 'notAfter', 'issuer', 'hasPrivateKey', 'chain', 'renewed'] as const;
export const CERT_CHAINS = ['root', 'self_signed', 'untrusted_root', 'issuer_not_found', 'too_deep'] as const;
export type CertChain = (typeof CERT_CHAINS)[number];
/** At most this many Personal certificates are reported: the untrusted first, then the soonest to expire, renewed ones last. */
export const MAX_CERTS = 50;
/** A certificate's issuer is kept to this many characters. */
export const CERT_ISSUER_MAX = 160;
/** A SHA-1 thumbprint, as Windows shows it. */
export const CERT_THUMBPRINT_RE = /^[0-9A-F]{40}$/;
/** The heartbeat release that added the certificate read: an older one sends none, and its certificate controls are unknown. */
export const CERTS_MIN_AGENT = '0.140.0';

export interface RegValueSpec {
  /** Stable id, the key in the result. */
  id: string;
  /** HKLM: path and value name read on the device. */
  path: string;
  name: string;
  /** The Group Policy value Windows applies over the local one, if any. */
  policy?: { path: string; name: string };
  /** The MDM PolicyManager area and value name, if any. */
  mdm?: { area: string; name: string };
}

const SYS_POL = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';
const LSA = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
const TS = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server';
const TS_POL = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services';
const SECOPT = 'LocalPoliciesSecurityOptions';

/** Every registry value security_baseline reads, in order. Adding one is a new agent block (a heartbeat-script release). */
export const REG_VALUES: readonly RegValueSpec[] = [
  { id: 'uacEnableLua', path: SYS_POL, name: 'EnableLUA', mdm: { area: SECOPT, name: 'UserAccountControl_RunAllAdministratorsInAdminApprovalMode' } },
  { id: 'uacConsentPromptBehaviorAdmin', path: SYS_POL, name: 'ConsentPromptBehaviorAdmin', mdm: { area: SECOPT, name: 'UserAccountControl_BehaviorOfTheElevationPromptForAdministrators' } },
  { id: 'uacPromptOnSecureDesktop', path: SYS_POL, name: 'PromptOnSecureDesktop', mdm: { area: SECOPT, name: 'UserAccountControl_SwitchToTheSecureDesktopWhenPromptingForElevation' } },
  { id: 'smb1ClientStart', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10', name: 'Start' },
  { id: 'lmCompatibilityLevel', path: LSA, name: 'LmCompatibilityLevel', mdm: { area: SECOPT, name: 'NetworkSecurity_LANManagerAuthenticationLevel' } },
  { id: 'restrictSendingNtlm', path: `${LSA}\\MSV1_0`, name: 'RestrictSendingNTLMTraffic', mdm: { area: SECOPT, name: 'NetworkSecurity_RestrictNTLM_OutgoingNTLMTrafficToRemoteServers' } },
  { id: 'rdpDenyConnections', path: TS, name: 'fDenyTSConnections', policy: { path: TS_POL, name: 'fDenyTSConnections' } },
  { id: 'rdpUserAuthentication', path: `${TS}\\WinStations\\RDP-Tcp`, name: 'UserAuthentication', policy: { path: TS_POL, name: 'UserAuthentication' } },
  { id: 'lsaRunAsPpl', path: LSA, name: 'RunAsPPL', mdm: { area: 'LocalSecurityAuthority', name: 'ConfigureLsaProtectedProcess' } },
  { id: 'psScriptBlockLogging', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging', name: 'EnableScriptBlockLogging' },
  { id: 'psModuleLogging', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging', name: 'EnableModuleLogging' },
  { id: 'noDriveTypeAutoRun', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer', name: 'NoDriveTypeAutoRun', mdm: { area: 'Autoplay', name: 'SetDefaultAutoRunBehavior' } },
  { id: 'restrictAnonymous', path: LSA, name: 'RestrictAnonymous', mdm: { area: SECOPT, name: 'NetworkAccess_DoNotAllowAnonymousEnumerationOfSamAccountsAndShares' } },
  { id: 'restrictAnonymousSam', path: LSA, name: 'RestrictAnonymousSAM', mdm: { area: SECOPT, name: 'NetworkAccess_DoNotAllowAnonymousEnumerationOfSAMAccounts' } },
];
export const REG_VALUE_IDS = REG_VALUES.map((v) => v.id);

/** The PolicyManager root the agent reads hints under. */
export const MDM_ROOT = 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device';

/** Attack surface reduction rule ids: a GUID. Actions: 0 off, 1 block, 2 audit, 5 not configured, 6 warn. */
export const ASR_ID_RE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
export const ASR_ACTIONS = [0, 1, 2, 5, 6] as const;
/** At most this many ASR rules and listening sockets are kept. */
export const MAX_ASR_RULES = 32;
export const MAX_LISTENERS = 100;
/** A listening process's name, never a path: the agent checks the same characters (PROCESS_NAME_PS). */
export const PROCESS_NAME_RE = /^[A-Za-z0-9 ._()+-]{1,64}$/;
export const PROCESS_NAME_PS = '^[A-Za-z0-9 ._()+-]{1,64}$';

/**
 * Who configures each Defender preference the collector reads: the Group
 * Policy value and the MDM (Defender CSP) value, read for their presence only.
 */
export interface DefenderHintSpec { id: string; policy: { path: string; name: string }; mdm: { area: string; name: string } }
const DEF_POL = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender';
const DEF_EG = `${DEF_POL}\\Windows Defender Exploit Guard`;
export const DEFENDER_HINTS: readonly DefenderHintSpec[] = [
  { id: 'asr', policy: { path: `${DEF_EG}\\ASR`, name: 'ExploitGuard_ASR_Rules' }, mdm: { area: 'Defender', name: 'AttackSurfaceReductionRules' } },
  { id: 'pua', policy: { path: DEF_POL, name: 'PUAProtection' }, mdm: { area: 'Defender', name: 'PUAProtection' } },
  { id: 'cloud', policy: { path: `${DEF_POL}\\Spynet`, name: 'SpynetReporting' }, mdm: { area: 'Defender', name: 'AllowCloudProtection' } },
  { id: 'networkProtection', policy: { path: `${DEF_EG}\\Network Protection`, name: 'EnableNetworkProtection' }, mdm: { area: 'Defender', name: 'EnableNetworkProtection' } },
  { id: 'controlledFolderAccess', policy: { path: `${DEF_EG}\\Controlled Folder Access`, name: 'EnableControlledFolderAccess' }, mdm: { area: 'Defender', name: 'EnableControlledFolderAccess' } },
];
export const DEFENDER_HINT_IDS = DEFENDER_HINTS.map((h) => h.id);

/**
 * 0.128 (sec.policy-authority, §121): who else manages a setting the other
 * security checks read (the firewall profiles, Defender's real-time
 * protection, BitLocker, Device Guard, PowerShell logging). Each entry names
 * the Group Policy value (under HKLM\SOFTWARE\Policies) and the MDM value
 * (PolicyManager, or the Firewall CSP's own MDM store) whose **presence**
 * says an authority sets it. The agent reads only whether each value
 * exists (Get-Rem0tePalPresent): never its content, and never a SID, a
 * user, a path a value holds, or a command line.
 */
export interface AuthorityHintSpec { id: string; policy: { path: string; name: string }; mdm: { path: string; name: string } }
const MDM_DEV = 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device';
const FW_POL = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall';
const FW_MDM = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm';
const DG_POL = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard';
const PS_POL = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell';
/** Every presence read for authority, in order. Adding one is a new agent block (a heartbeat-script release). */
export const AUTHORITY_HINTS: readonly AuthorityHintSpec[] = [
  { id: 'defenderRealtime', policy: { path: `${DEF_POL}\\Real-Time Protection`, name: 'DisableRealtimeMonitoring' }, mdm: { path: `${MDM_DEV}\\Defender`, name: 'AllowRealtimeMonitoring' } },
  { id: 'firewallDomain', policy: { path: `${FW_POL}\\DomainProfile`, name: 'EnableFirewall' }, mdm: { path: `${FW_MDM}\\DomainProfile`, name: 'EnableFirewall' } },
  { id: 'firewallPrivate', policy: { path: `${FW_POL}\\PrivateProfile`, name: 'EnableFirewall' }, mdm: { path: `${FW_MDM}\\PrivateProfile`, name: 'EnableFirewall' } },
  { id: 'firewallPublic', policy: { path: `${FW_POL}\\PublicProfile`, name: 'EnableFirewall' }, mdm: { path: `${FW_MDM}\\PublicProfile`, name: 'EnableFirewall' } },
  { id: 'bitlockerOs', policy: { path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\FVE', name: 'EncryptionMethodWithXtsOs' }, mdm: { path: `${MDM_DEV}\\BitLocker`, name: 'RequireDeviceEncryption' } },
  { id: 'credentialGuard', policy: { path: DG_POL, name: 'LsaCfgFlags' }, mdm: { path: `${MDM_DEV}\\DeviceGuard`, name: 'LsaCfgFlags' } },
  { id: 'vbs', policy: { path: DG_POL, name: 'EnableVirtualizationBasedSecurity' }, mdm: { path: `${MDM_DEV}\\DeviceGuard`, name: 'EnableVirtualizationBasedSecurity' } },
  { id: 'psScriptBlockLogging', policy: { path: `${PS_POL}\\ScriptBlockLogging`, name: 'EnableScriptBlockLogging' }, mdm: { path: `${MDM_DEV}\\WindowsPowerShell`, name: 'TurnOnPowerShellScriptBlockLogging' } },
  { id: 'psModuleLogging', policy: { path: `${PS_POL}\\ModuleLogging`, name: 'EnableModuleLogging' }, mdm: { path: `${MDM_DEV}\\ADMX_PowerShellExecutionPolicy`, name: 'EnableModuleLogging' } },
];
export const AUTHORITY_HINT_IDS = AUTHORITY_HINTS.map((h) => h.id);
/**
 * Where Defender says its tamper protection was set (Get-MpComputerStatus
 * TamperProtectionSource), as a closed list. Anything else is `other`;
 * not read is null. security-center/controls.ts maps it to an authority.
 */
export const TAMPER_SOURCES = ['UI', 'Intune', 'ATP', 'ConfigMgr', 'Signatures', 'Unknown', 'other'] as const;

/**
 * 0.147 (sec.authority-enrolment-read, §139): MDM enrolment, read directly,
 * presence only. The agent's Get-Rem0tePalEnrolment looks at each enrolment
 * under this key whose name is a GUID (at most `max`) and asks
 * Get-Rem0tePalPresent whether `marker` exists there: never its content, and
 * never the UPN, the provider, the enrolment's id or any other value. It
 * reports one REG_STATES word: `set` (enrolled), `absent` (enrolments, none
 * an MDM's), `nokey` (never enrolled) or `unreadable`. An agent before 0.147
 * sends nothing, which reads as `unreadable`: unknown, never "not enrolled".
 */
export const MDM_ENROLLMENT = { path: 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments', marker: 'DiscoveryServiceFullURL', max: 64 } as const;

/**
 * 0.282 (mdm.endpoint-correlation, §289): who the computer is to Entra and to
 * its MDM, read ON THE DEVICE by security_baseline's Get-Rem0tePalIdentity so
 * that Rem0te never asks Microsoft Graph or Intune. dsregcmd.exe from System32
 * with `/status` only (the palette's second fixed process line); four fields
 * of its output by exact label. Then, under MDM_ENROLLMENT's key, the first
 * enrolment with both values named here (ProviderID, then EntDMID under
 * DMClient\<ProviderID>): its key name and those two, nothing else (never the
 * discovery address or the UPN). Every value is
 * checked again by sanitizeIdentity below.
 */
export const DEVICE_IDENTITY = { process: 'dsregcmd.exe', argument: '/status', maxLines: 200, fields: ['AzureAdJoined', 'DomainJoined', 'WorkplaceJoined', 'DeviceId'], values: ['ProviderID', 'EntDMID'] } as const;
const IDENTITY_GUID_RE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
const MDM_PROVIDER_RE = /^[A-Za-z0-9 ._-]{1,64}$/;

/**
 * 0.243 (sec.device-control, §239): removable-storage policy and application
 * control, read by security_baseline and **reported only**. Rem0te changes
 * none of it; no route, action or script sets it.
 *
 * Removable storage: the machine Group Policy values of "Removable Storage
 * Access" (HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices):
 * `Deny_All` (all classes) and each class's Deny_Read / Deny_Write /
 * Deny_Execute, by the class GUIDs RemovableStorage.admx uses; the MDM
 * Storage policy RemovableDiskDenyWriteAccess; and the USB mass-storage
 * driver's start type (USBSTOR Start, 4 = disabled). Each is one Get-Rem0tePalReg
 * reading (set, absent, nokey, unreadable), so unread is never a default.
 * Not read: the per-user (HKCU) copies of these policies, the Custom Classes
 * lists, the second WPD class key, Defender for Endpoint device control and
 * any third-party tool. A device that one of those restricts can still read
 * here as "not set".
 *
 * Application control: AppLocker's effective policy (Get-AppLockerPolicy
 * -Effective -Xml): per rule collection only its type, enforcement mode and
 * rule count — never a rule, path, publisher, hash or user; the
 * Application Identity service (AppIDSvc) that AppLocker needs to enforce;
 * and App Control for Business (WDAC) through Win32_DeviceGuard's
 * CodeIntegrityPolicyEnforcementStatus and
 * UsermodeCodeIntegrityPolicyEnforcementStatus (0 off, 1 audit, 2 enforced).
 * From 0.321 (sec.device-control-citool, §86) CiTool's list of policies is
 * read too, by its own function (CITOOL_MIN_AGENT, sanitizeCiPolicies).
 */
export const DC_RS_ROOT = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices';
export const DC_ACCESS = ['read', 'write', 'execute'] as const;
export type DcAccessKind = (typeof DC_ACCESS)[number];
export interface DcClassSpec { id: string; label: string; guid: string; access: readonly DcAccessKind[] }
/** The removable-storage classes read, with the access rights RemovableStorage.admx can deny for each. */
export const DC_CLASSES: readonly DcClassSpec[] = [
  { id: 'removableDisks', label: 'Removable disks (USB drives, memory cards)', guid: '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', access: ['read', 'write', 'execute'] },
  { id: 'cdDvd', label: 'CD and DVD', guid: '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', access: ['read', 'write', 'execute'] },
  { id: 'wpd', label: 'Phones, cameras and media players (WPD)', guid: '{6AC27878-A6FA-4155-BA85-F98F491D4F33}', access: ['read', 'write'] },
  { id: 'tape', label: 'Tape drives', guid: '{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', access: ['read', 'write', 'execute'] },
  { id: 'floppy', label: 'Floppy drives', guid: '{53f56311-b6bf-11d0-94f2-00a0c91efb8b}', access: ['read', 'write', 'execute'] },
];
const DC_VALUE_NAME: Record<DcAccessKind, string> = { read: 'Deny_Read', write: 'Deny_Write', execute: 'Deny_Execute' };
/** The id of one class's Deny_* reading in the result, e.g. removableDisksWrite. */
export const dcValueId = (cls: string, a: DcAccessKind) => `${cls}${a[0].toUpperCase()}${a.slice(1)}`;
/** Every registry value the device-control read takes, in order. Adding one is a new agent block (a heartbeat-script release). */
export const DEVICE_CONTROL_VALUES: readonly { id: string; path: string; name: string }[] = [
  { id: 'denyAll', path: DC_RS_ROOT, name: 'Deny_All' },
  ...DC_CLASSES.flatMap((c) => c.access.map((a) => ({ id: dcValueId(c.id, a), path: `${DC_RS_ROOT}\\${c.guid}`, name: DC_VALUE_NAME[a] }))),
  { id: 'mdmRemovableDiskDenyWrite', path: 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Storage', name: 'RemovableDiskDenyWriteAccess' },
  { id: 'usbstorStart', path: 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR', name: 'Start' },
];
export const DEVICE_CONTROL_VALUE_IDS = DEVICE_CONTROL_VALUES.map((v) => v.id);
/** AppLocker's rule collections and enforcement modes, as Get-AppLockerPolicy writes them. Anything else is dropped (a collection) or null (a mode). */
export const APPLOCKER_COLLECTIONS = ['Exe', 'Msi', 'Script', 'Dll', 'Appx'] as const;
export const APPLOCKER_MODES = ['NotConfigured', 'AuditOnly', 'Enabled'] as const;
/** The heartbeat release that added the device-control read: an older one sends none, and its two controls are unknown. */
export const DEVICE_CONTROL_MIN_AGENT = '0.243.0';

/**
 * 0.313 (sec.device-control-sources, §239): the sources 0.243 did not read,
 * in the same read-only function, as `deviceControl.sources`. Machine values,
 * each one Get-Rem0tePalReg reading: the second WPD class key (the WPD policy
 * writes both keys), the Custom Classes switches, and Defender for Endpoint
 * device control's Group Policy / Defender CSP values (DeviceControlEnabled;
 * DefaultEnforcement 1 allow, 2 deny; its policy groups and rules are not
 * read). The Custom Classes lists (`…\Custom\Deny_Read\List`,
 * `…\Custom\Deny_Write\List`) give class GUIDs only. The per-user policy
 * is read from each signed-in account's loaded hive under HKEY_USERS (at most
 * 20): Deny_All and Removable Disks Deny write, as counts of accounts, never
 * an account. Still not read: third-party tools. (CiTool's App Control
 * policy list is read from 0.321 by its own function, sanitizeCiPolicies.)
 */
export const DEVICE_CONTROL_SOURCE_VALUES: readonly { id: string; path: string; name: string }[] = [
  { id: 'wpdSecondRead', path: `${DC_RS_ROOT}\\{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}`, name: 'Deny_Read' },
  { id: 'wpdSecondWrite', path: `${DC_RS_ROOT}\\{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}`, name: 'Deny_Write' },
  { id: 'customDenyRead', path: `${DC_RS_ROOT}\\Custom\\Deny_Read`, name: 'Deny_Read' },
  { id: 'customDenyWrite', path: `${DC_RS_ROOT}\\Custom\\Deny_Write`, name: 'Deny_Write' },
  { id: 'defenderDcEnabled', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager', name: 'DeviceControlEnabled' },
  { id: 'defenderDcDefault', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager', name: 'DefaultEnforcement' },
];
export const DC_CUSTOM_LISTS = { denyRead: `${DC_RS_ROOT}\\Custom\\Deny_Read\\List`, denyWrite: `${DC_RS_ROOT}\\Custom\\Deny_Write\\List` } as const;
/** How many signed-in accounts' hives the per-user read looks at. */
export const DC_PER_USER_MAX = 20;
/** The heartbeat release that added these reads: an older one sends no `sources`, and they read as not read. */
export const DEVICE_CONTROL_SOURCES_MIN_AGENT = '0.313.0';

/**
 * 0.321 (sec.device-control-citool, §86; the owner's decision of 2026-12-29):
 * App Control for Business policies from System32's `CiTool.exe -lp -json`,
 * read by security_baseline's Get-Rem0tePalCiPolicies as
 * `appControlPolicies` (bounded to 15 seconds and 256 KB on the device). Per
 * policy only its id and its base policy's id (GUIDs), whether it is signed,
 * a system policy, on disk, in effect (`enforced`, CiTool's IsEnforced: the
 * policy is active, whatever its mode) and authorized, and from its options
 * audit mode and user-mode code integrity (UMCI); never its name, version or
 * any other option. At most CITOOL_MAX_POLICIES. A value CiTool did not give
 * is null, which the judges read as unknown.
 */
export const CITOOL_MIN_AGENT = '0.321.0';
export const CITOOL_MAX_POLICIES = 64;
const CI_GUID_RE = /^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$/;
const DC_GUID_RE = /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/;

/**
 * 0.268 (sec.local-admin-passwords, §271): whether Windows LAPS or legacy
 * Microsoft LAPS manages local administrator passwords, read by
 * security_baseline and **reported only**: each Windows LAPS policy root's
 * BackupDirectory (CSP, Group Policy, local configuration, in Windows' own
 * order of precedence; 1 Entra ID, 2 Active Directory, 0 off) and legacy
 * LAPS's AdmPwdEnabled. One Get-Rem0tePalReg reading each (set, absent,
 * nokey, unreadable), so unread is never "not configured". No password,
 * account or attribute is read. The rotation action reads the same roots
 * on the device before it changes anything, and refuses where either
 * manages the password (localadmin.go); this read only tells the console
 * beforehand.
 */
export const LAPS_VALUES: readonly { id: string; path: string; name: string }[] = [
  { id: 'cspBackupDirectory', path: 'HKLM:\\SOFTWARE\\Microsoft\\Policies\\LAPS', name: 'BackupDirectory' },
  { id: 'gpoBackupDirectory', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS', name: 'BackupDirectory' },
  { id: 'localBackupDirectory', path: 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config', name: 'BackupDirectory' },
  { id: 'legacyAdmPwdEnabled', path: 'HKLM:\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd', name: 'AdmPwdEnabled' },
];
/** The heartbeat release that added the LAPS read: an older one sends none, which reads as unknown. */
export const LAPS_READ_MIN_AGENT = '0.268.0';

/**
 * The spec lines of the agent's block, rendered from REG_VALUES,
 * DEFENDER_HINTS and (0.128) AUTHORITY_HINTS: id, path, name, policy path,
 * policy name, MDM area or path, MDM name — single-quoted PowerShell
 * strings, so no field may hold a quote.
 */
export function psSpecLines(): { reg: string; hints: string; authority: string; deviceControl: string; deviceControlSources: string } {
  const q = (s: string | undefined) => {
    const v = s ?? '';
    if (/['\r\n`$]/.test(v)) throw new Error(`security_baseline: a spec field holds a character it must not: ${v}`);
    return `'${v}'`;
  };
  const reg = REG_VALUES.map((v) => `    ,@(${[v.id, v.path, v.name, v.policy?.path, v.policy?.name, v.mdm?.area, v.mdm?.name].map(q).join(', ')})`).join('\n');
  const hints = DEFENDER_HINTS.map((h) => `    ,@(${[h.id, h.policy.path, h.policy.name, h.mdm.area, h.mdm.name].map(q).join(', ')})`).join('\n');
  const authority = AUTHORITY_HINTS.map((h) => `    ,@(${[h.id, h.policy.path, h.policy.name, h.mdm.path, h.mdm.name].map(q).join(', ')})`).join('\n');
  // 0.243 (§239): id, path, value.
  const deviceControl = DEVICE_CONTROL_VALUES.map((v) => `    ,@(${[v.id, v.path, v.name].map(q).join(', ')})`).join('\n');
  // 0.313 (sec.device-control-sources): the same, for the sources 0.243 did not read.
  const deviceControlSources = DEVICE_CONTROL_SOURCE_VALUES.map((v) => `    ,@(${[v.id, v.path, v.name].map(q).join(', ')})`).join('\n');
  return { reg, hints, authority, deviceControl, deviceControlSources };
}


export const DIAGNOSTIC_KEYS = [
  'refresh_inventory',
  'disk_space',
  'service_health',
  'recent_system_errors',
  'top_processes',
  'network_connectivity',
  'dns_resolution',
  'pending_updates',
  'reboot_status',
  // 0.33: full snapshots, shown on the device workspace's Processes, Services
  // and Network tabs rather than in the Diagnostics list (see SNAPSHOT_KEYS).
  'process_list',
  'service_list',
  'network_adapters',
  // 0.76: the read-only palette — security posture, networking, maintenance.
  'defender_status',
  'firewall_status',
  'bitlocker_status',
  'secure_boot_tpm',
  'local_admins',
  'dns_lookup',
  'tcp_port',
  'route_table',
  'time_sync',
  'windows_activation',
  'unexpected_shutdowns',
  'scheduled_tasks',
  'signed_in_sessions',
  // 0.120: the Windows security baseline (sec.assessment-windows, §114).
  'security_baseline',
  // 0.269: application control's audit read (sec.application-control, §272).
  'app_control_audit',
] as const;
export type DiagnosticKey = (typeof DIAGNOSTIC_KEYS)[number];

export type DurationCategory = 'seconds' | 'minute' | 'minutes';

export interface CatalogEntry {
  key: DiagnosticKey;
  label: string;
  description: string;
  /**
   * The capability a requester needs — and the one needed to read the result.
   * 0.76: dns_lookup and tcp_port need computers:connect, because they make
   * the computer reach a host the requester names, on its own network: what
   * a remote session already gives, and View computers alone does not.
   */
  capability: 'computers:view' | 'computers:event_logs' | 'computers:connect';
  /** Why that capability, for the docs and the UI tooltip. */
  capabilityReason: string;
  supportedOs: readonly ['windows'];
  duration: DurationCategory;
  risk: 'read_only';
  expectedImpact: 'none';
  approvals: 'none (read-only)';
  /**
   * 0.33: the device workspace tab that shows this key's latest result as a
   * snapshot (with its age and a Refresh). Snapshot keys are left out of the
   * Diagnostics list, which would only repeat the tab.
   */
  tab?: 'processes' | 'services' | 'network';
  /** 0.76: the Diagnostics tab's group. Snapshot keys have their tab instead. */
  group: DiagnosticGroup;
  /**
   * 0.76: the oldest agent that carries this key's block. The standard agent
   * reports the portal release it was installed from; the signed agent its
   * own release, so a signed computer has the palette after the first signed
   * publish at or after 0.76.0. An older agent is refused at the request
   * (DIAGNOSTIC_NEEDS_NEWER_AGENT) rather than handed a key it would refuse.
   */
  minAgent?: string;
  /** 0.76: the closed parameter schema, for the two keys that take one (PARAM_SCHEMAS). */
  params?: 'dns_lookup' | 'tcp_port';
  /** 0.76: where it has run for real. Every palette key: GitHub's Windows Server runner only, until fleet evidence exists. 0.120's security_baseline: stubs only. */
  evidence?: 'lab_windows_server' | 'simulated_only';
}

export type DiagnosticGroup = 'general' | 'security' | 'networking' | 'maintenance';
export const DIAGNOSTIC_GROUPS: readonly { id: DiagnosticGroup; label: string }[] = [
  { id: 'security', label: 'Security' },
  { id: 'networking', label: 'Networking' },
  { id: 'maintenance', label: 'Maintenance' },
  { id: 'general', label: 'General' },
];
/** The release that added the palette keys. */
export const PALETTE_MIN_AGENT = '0.76.0';
/** The release that added security_baseline (0.120). */
export const BASELINE_MIN_AGENT = '0.120.0';
/** The release that added app_control_audit (0.269, §272). */
export const APP_CONTROL_MIN_AGENT = '0.269.0';
/** "Run all security checks" runs exactly these, in this order. 0.120 added security_baseline. */
export const SECURITY_KEYS = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'] as const;

const W = ['windows'] as const;
const RO = { risk: 'read_only', expectedImpact: 'none', approvals: 'none (read-only)', supportedOs: W } as const;
const VIEW = 'computers:view' as const;
const PAL = { minAgent: PALETTE_MIN_AGENT, evidence: 'lab_windows_server' } as const;

export const CATALOG: readonly CatalogEntry[] = [
  {
    key: 'refresh_inventory', label: 'Refresh inventory', ...RO, group: 'general', capability: VIEW, duration: 'minute',
    description: 'Re-collect hardware, operating system, disks, network adapters and installed software, and update the Specs tab.',
    capabilityReason: 'The same data, and the same capability, as the Specs tab and its Refresh button.',
  },
  {
    key: 'disk_space', label: 'Disk space', ...RO, group: 'general', capability: VIEW, duration: 'seconds',
    description: 'Size and free space of every fixed volume, with the percentage free.',
    capabilityReason: 'Already part of the inventory anyone who can see the device can read.',
  },
  {
    key: 'service_health', label: 'Service health', ...RO, group: 'general', capability: VIEW, duration: 'seconds',
    description: 'Services set to start automatically that are not running, and the state of every service a monitor watches on this device.',
    capabilityReason: 'Service names and states only — the same as the service monitors report. No paths or accounts.',
  },
  {
    key: 'recent_system_errors', label: 'Recent system errors', ...RO, group: 'general', capability: 'computers:event_logs', duration: 'seconds',
    description: 'Critical and Error events from the System and Application logs in the last 24 hours, grouped by source and event id with a count, first and last time, and a shortened message.',
    capabilityReason: 'It returns event-log message text, which is what computers:event_logs gates on the Event Log tab.',
  },
  {
    key: 'top_processes', label: 'Top processes', ...RO, group: 'general', capability: VIEW, duration: 'seconds',
    description: 'The ten processes using the most processor time and the ten using the most memory: name, process id, CPU seconds and working set. No command lines, paths or users.',
    capabilityReason: 'Process names are no more than the installed-software list already shows.',
  },
  {
    key: 'network_connectivity', label: 'Network connectivity', ...RO, group: 'networking', capability: VIEW, duration: 'seconds',
    description: 'Whether this device can open a TCP connection to the rem0te server it already reports to, and which network adapters are up or down with their addresses.',
    capabilityReason: 'Adapters and addresses are already in the inventory; the reach test is to this server only.',
  },
  {
    key: 'dns_resolution', label: 'DNS resolution', ...RO, group: 'networking', capability: VIEW, duration: 'seconds',
    description: 'Resolve the rem0te server name and one fixed public name (dns.msftncsi.com), reporting the DNS servers in use, the answers and how long each took.',
    capabilityReason: 'Names are fixed by the agent, not chosen by the requester; nothing about the user is read.',
  },
  {
    key: 'pending_updates', label: 'Pending updates', ...RO, group: 'maintenance', capability: VIEW, duration: 'minutes',
    description: 'Ask Windows Update which updates are available but not installed (the existing update scan), and update the Patches tab. Installs nothing.',
    capabilityReason: 'The same scan, and the same capability, as the inventory Refresh button.',
  },
  {
    key: 'reboot_status', label: 'Reboot status', ...RO, group: 'maintenance', capability: VIEW, duration: 'seconds',
    description: 'Whether Windows is waiting for a restart, and which of the standard signals say so (component servicing, Windows Update, pending file renames, the update agent), with the last boot time.',
    capabilityReason: 'Flags and the boot time only; the rename list itself (which holds paths) is never read.',
  },
  {
    key: 'process_list', label: 'Processes', ...RO, group: 'general', capability: VIEW, duration: 'seconds', tab: 'processes',
    description: 'Every running process: name, process id, processor time, working set, the user it runs as where Windows lets the agent read it, and when it started. No command lines, paths, modules or environment.',
    capabilityReason: 'Process names and owners are no more than the console already shows (installed software, the signed-in user). Command lines, which can carry secrets, are never collected.',
  },
  {
    key: 'service_list', label: 'Services', ...RO, group: 'general', capability: VIEW, duration: 'seconds', tab: 'services',
    description: 'Every installed Windows service: name, display name, state, start mode and the account it runs as. No binary paths or arguments.',
    capabilityReason: 'The same service names and states the monitors read, plus the run-as account name. Binary paths and arguments are never collected.',
  },
  {
    key: 'network_adapters', label: 'Network adapters', ...RO, group: 'networking', capability: VIEW, duration: 'seconds', tab: 'network',
    description: 'Every network connection Windows lists: status, speed, MAC address, IPv4 and IPv6 addresses, gateways, DNS servers and suffix, and DHCP (server and lease).',
    capabilityReason: 'Adapters, MAC and addresses are already in the inventory on the Specs tab; this adds gateways, DNS and DHCP detail.',
  },

  // ── 0.76: the read-only palette ──
  {
    key: 'defender_status', label: 'Microsoft Defender', ...RO, ...PAL, group: 'security', capability: VIEW, duration: 'seconds',
    description: 'Real-time protection, tamper protection, signature age and the last quick and full scan (Get-MpComputerStatus), and the antivirus, antispyware and firewall products registered with Windows Security Center (name and reported state; not available on Windows Server). Starts no scan and updates nothing.',
    capabilityReason: 'Protection states and dates only; no detections, file names or exclusions are read.',
  },
  {
    key: 'firewall_status', label: 'Windows Firewall', ...RO, ...PAL, group: 'security', capability: VIEW, duration: 'seconds',
    description: 'Each firewall profile (Domain, Private, Public) as Windows applies it: on or off and the default inbound and outbound action, the categories of the networks connected now, and the firewall service.',
    capabilityReason: 'Profile states only; no rules, ports or programs are listed.',
  },
  {
    key: 'bitlocker_status', label: 'BitLocker', ...RO, ...PAL, group: 'security', capability: VIEW, duration: 'seconds',
    description: 'Every volume BitLocker knows: protection on or off, encryption status and percentage, the method, and which kinds of protector it has (TPM, recovery password…). Recovery keys and protector ids are never read.',
    capabilityReason: 'States and protector kinds only. A recovery key would unlock the disk, so the agent never reads one and the server keeps only a closed list of protector kinds.',
  },
  {
    key: 'secure_boot_tpm', label: 'Secure Boot and TPM', ...RO, ...PAL, group: 'security', capability: VIEW, duration: 'seconds',
    description: 'Whether Secure Boot is on (or the firmware is legacy BIOS, which cannot say), and whether a TPM is present, enabled, activated and ready, with its manufacturer and specification version.',
    capabilityReason: 'Firmware and TPM states only; nothing is cleared, provisioned or changed.',
  },
  {
    key: 'local_admins', label: 'Local administrators', ...RO, ...PAL, group: 'security', capability: VIEW, duration: 'seconds',
    description: 'Who is in the local Administrators group (found by its well-known SID): each member’s account name, whether it is a user or a group, where it comes from (local, Active Directory, Entra ID, Microsoft account) and which one is the built-in Administrator.',
    capabilityReason: 'Account names, as the Processes tab already shows its owners. No SIDs, passwords, profile paths or group policy are read.',
  },
  {
    key: 'dns_lookup', label: 'DNS lookup', ...RO, ...PAL, group: 'networking', capability: 'computers:connect', duration: 'seconds', params: 'dns_lookup',
    description: 'Resolve a host name you give through this device’s own resolver (hosts file, cache, then DNS), with the addresses, how long it took and the DNS servers in use. Waits at most ten seconds.',
    capabilityReason: 'You choose the name, and the device asks its own network about it — what a remote session already lets you do. A name is checked against one strict rule on the portal, in the database and on the device.',
  },
  {
    key: 'tcp_port', label: 'TCP port test', ...RO, ...PAL, group: 'networking', capability: 'computers:connect', duration: 'seconds', params: 'tcp_port',
    description: 'Whether this device can open a TCP connection to a host and port you give, within a timeout you pick (1–10 seconds): open, refused, no answer, or the name did not resolve. It connects and closes; no data is sent.',
    capabilityReason: 'You choose where the device connects, on its own network — what a remote session already lets you do. The host, port and timeout are checked against closed rules on the portal, in the database and on the device.',
  },
  {
    key: 'route_table', label: 'Routes', ...RO, ...PAL, group: 'networking', capability: VIEW, duration: 'seconds',
    description: 'The IPv4 and IPv6 routing table: destination, next hop, interface and metric, leaving out the multicast and broadcast routes every device has. Up to 200 routes.',
    capabilityReason: 'Addresses and gateways the Network tab already shows, in routing-table form.',
  },
  {
    key: 'time_sync', label: 'Time sync', ...RO, ...PAL, group: 'maintenance', capability: VIEW, duration: 'seconds',
    description: 'The Windows Time service: its state, where it gets the time (domain or NTP server), and its own report of the last successful sync, source and stratum (w32tm /query /status). Asks for no resync.',
    capabilityReason: 'Time-service settings and status only.',
  },
  {
    key: 'windows_activation', label: 'Windows activation', ...RO, ...PAL, group: 'maintenance', capability: VIEW, duration: 'minute',
    description: 'Whether Windows is activated, in a grace period or unlicensed, with the licence channel and the grace time left. The product key is never read.',
    capabilityReason: 'The licence status Windows shows in Settings → Activation; no key, not even its last five characters.',
  },
  {
    key: 'unexpected_shutdowns', label: 'Unexpected shutdowns', ...RO, ...PAL, group: 'maintenance', capability: VIEW, duration: 'seconds',
    description: 'Restarts without a clean shutdown (Kernel-Power 41, EventLog 6008) and blue screens (BugCheck 1001) in the last 30 days, with the time and the bugcheck code. No message text.',
    capabilityReason: 'Event times, ids and the bugcheck code only — not event-log text, so View devices is enough.',
  },
  {
    key: 'scheduled_tasks', label: 'Scheduled tasks', ...RO, ...PAL, group: 'maintenance', capability: VIEW, duration: 'minute',
    description: 'The scheduled tasks outside Windows’ own \\Microsoft\\ folder: name, folder, state, author, the account it runs as, and its last and next run with the last result. What a task runs, and its arguments, are never read.',
    capabilityReason: 'Names, states and times. A task’s command line can carry secrets, so its actions are never collected.',
  },
  {
    key: 'signed_in_sessions', label: 'Signed-in users', ...RO, ...PAL, group: 'maintenance', capability: VIEW, duration: 'seconds',
    description: 'Who is signed in to Windows now: one row per session with a desktop (the owner of its Explorer), with the session number and since when.',
    capabilityReason: 'The signed-in account names the Processes tab already shows as process owners.',
  },
  // ── 0.120: the Windows security baseline (sec.assessment-windows) ──
  {
    key: 'security_baseline', label: 'Security settings', ...RO, minAgent: BASELINE_MIN_AGENT, evidence: 'simulated_only', group: 'security', capability: VIEW, duration: 'seconds',
    description: 'User Account Control, SMB 1.0, NTLM level, Remote Desktop and its Network Level Authentication, LSA protection, Credential Guard and virtualization-based security, PowerShell logging, AutoRun, the Guest account, anonymous enumeration, Defender preferences (attack surface reduction rules, PUA, cloud protection, network protection, Controlled Folder Access, how many exclusions), the listening TCP ports with their process names, each with whether Group Policy or an MDM sets it, and (0.140) the computer’s own certificates in its Personal store: thumbprint, expiry, issuer and whether each traces to a trusted root. Reads only. Exclusions are counted on the computer and their paths never leave it; command lines are never read; a certificate’s private key is never opened and its subject never leaves the computer. From 0.243 it also reports device control, reading only: the removable-storage Group Policy and MDM values and the USB storage driver’s start type, AppLocker’s effective rule collections (type, enforcement mode and rule count; never a rule) with the Application Identity service, and App Control (WDAC) code integrity enforcement from Device Guard.',
    capabilityReason: 'Settings and their states, port numbers and process names: what the Services and Processes tabs already show, and the computer’s certificate thumbprints, expiry dates and issuers. No exclusion path, command line, account, private key, user certificate or secret is collected.',
  },
  // ── 0.269: application control's audit read (sec.application-control, §272) ──
  {
    key: 'app_control_audit', label: 'Application control audit', ...RO, minAgent: APP_CONTROL_MIN_AGENT, evidence: 'simulated_only', group: 'security', capability: 'computers:event_logs', duration: 'seconds',
    description: 'Who sets AppLocker on this device and what it would have blocked: the local and the effective AppLocker policy per rule collection (type, mode, how many rules, how many are Rem0te\'s), whether an MDM or a domain Group Policy sets it, the Application Identity service, and the AppLocker audit and block events of the last 30 days (8003/8004, 8006/8007, 8021/8022) grouped by file, signer and hash with a count. Reads only.',
    capabilityReason: 'It returns event-log content (the path, signer and hash of each program AppLocker logged), which is what computers:event_logs gates on the Event Log tab. A user\'s folder name in a path is replaced on the device and again here; the user is never read.',
  },
];

// ── Typed parameters (0.76) ─────────────────────────────────────────────────
//
// Two keys take parameters, and only these. The schema is closed: exactly the
// listed fields, each checked here at the request, again in migration 0092's
// CHECK, and again by the agent's own copy of the rule (Test-Rem0tePalHost,
// Test-Rem0tePalKeys) before anything is resolved or dialled. Every other key
// takes none, and a request that sends any is refused.

/**
 * A host name or an IPv4 address: labels of letters, digits and hyphens, not
 * starting or ending with a hyphen, at most 63 characters each, joined by
 * single dots, at most 253 in all. No scheme, port, path, user, wildcard,
 * space, underscore or trailing dot. The same source text is the agent's
 * (windows-script.ts PALETTE_HOSTNAME_RE) and the database's (0092).
 */
export const HOSTNAME_RE_SOURCE = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$';
// nosemgrep: semgrep-rules.regex-dos -- bounded label lengths; the input is capped at 253 characters first (0.187)
const HOSTNAME_RE = new RegExp(HOSTNAME_RE_SOURCE);
export const HOSTNAME_MAX = 253;
/** The closed list of TCP test timeouts, seconds. */
export const TCP_TIMEOUTS = [1, 2, 3, 5, 10] as const;
export const DEFAULT_TCP_TIMEOUT = 5;
/** The fields each schema has, exactly. */
export const PARAM_FIELDS = { dns_lookup: ['name'], tcp_port: ['host', 'port', 'timeoutSeconds'] } as const;

export function isHostName(v: unknown): v is string {
  return typeof v === 'string' && v.length >= 1 && v.length <= HOSTNAME_MAX && !/[\r\n]/.test(v) && HOSTNAME_RE.test(v);
}

export type DiagnosticParams = { name: string } | { host: string; port: number; timeoutSeconds: number };
export type ParamsResult = { ok: true; params: DiagnosticParams | null } | { ok: false; error: string };

/**
 * The one parameter check. For a key without a schema, anything but
 * undefined or null is refused. For dns_lookup and tcp_port, a plain object
 * with exactly the schema's fields (tcp_port's timeoutSeconds may be left out
 * and is then the default), each valid; the canonical object is returned and
 * is what is stored, delivered and audited.
 */
export function parseDiagnosticParams(key: string, raw: unknown): ParamsResult {
  const entry = BY_KEY.get(key);
  if (!entry) return { ok: false, error: 'Not a catalog diagnostic.' };
  if (!entry.params) return raw === undefined || raw === null ? { ok: true, params: null } : { ok: false, error: `${entry.label} takes no parameters.` };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.getPrototypeOf(raw) !== Object.prototype) return { ok: false, error: `${entry.label} needs its parameters.` };
  const r = raw as Record<string, unknown>;
  const fields: readonly string[] = PARAM_FIELDS[entry.params];
  const extra = Object.keys(r).filter((k) => !fields.includes(k));
  if (extra.length) return { ok: false, error: `Unknown parameter: ${extra.slice(0, 3).join(', ').slice(0, 80)}.` };
  if (entry.params === 'dns_lookup') {
    if (!isHostName(r.name)) return { ok: false, error: 'The name must be a host name or IPv4 address: letters, digits, hyphens and dots, at most 253 characters.' };
    return { ok: true, params: { name: r.name } };
  }
  if (!isHostName(r.host)) return { ok: false, error: 'The host must be a host name or IPv4 address: letters, digits, hyphens and dots, at most 253 characters.' };
  if (typeof r.port !== 'number' || !Number.isInteger(r.port) || r.port < 1 || r.port > 65535) return { ok: false, error: 'The port must be a whole number from 1 to 65535.' };
  const to = r.timeoutSeconds === undefined ? DEFAULT_TCP_TIMEOUT : r.timeoutSeconds;
  if (typeof to !== 'number' || !(TCP_TIMEOUTS as readonly number[]).includes(to)) return { ok: false, error: `The timeout must be one of ${TCP_TIMEOUTS.join(', ')} seconds.` };
  return { ok: true, params: { host: r.host, port: r.port, timeoutSeconds: to } };
}

/** a.b.c compared as numbers; null when either is not a version. */
export function compareVersions(a: string, b: string): number | null {
  const p = (v: string) => (/^\d+\.\d+\.\d+/.test(v) ? v.split(/[.+-]/).slice(0, 3).map(Number) : null);
  const x = p(a), y = p(b);
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

/** Whether an agent that reports `agentVersion` is known to be too old for `entry`. Unknown versions are not refused. */
export function agentTooOld(entry: { minAgent?: string }, agentVersion: string | null | undefined): boolean {
  if (!entry.minAgent || !agentVersion) return false;
  const c = compareVersions(agentVersion, entry.minAgent);
  return c !== null && c < 0;
}

/** The keys shown as workspace snapshots (0.33), and the tab each belongs to. */
export const SNAPSHOT_KEYS = ['process_list', 'service_list', 'network_adapters'] as const;
export type SnapshotKey = (typeof SNAPSHOT_KEYS)[number];
export function isSnapshotKey(k: unknown): k is SnapshotKey {
  return typeof k === 'string' && (SNAPSHOT_KEYS as readonly string[]).includes(k);
}

const BY_KEY = new Map<string, CatalogEntry>(CATALOG.map((e) => [e.key, e]));

export function isCatalogKey(k: unknown): k is DiagnosticKey {
  return typeof k === 'string' && BY_KEY.has(k);
}
export function catalogEntry(k: string): CatalogEntry | undefined {
  return BY_KEY.get(k);
}

// ── Lifecycle timing ─────────────────────────────────────────────────────────

/** A run not handed to the computer by then is EXPIRED: it did not check in. */
export const PICKUP_TTL_MINUTES = 15;
/** Delivered, but the agent never said it started: it predates the catalog. */
export const START_TTL_MINUTES = 10;
/** Started, and no result by then. Per duration category. */
export const RUN_TTL_MINUTES: Record<DurationCategory, number> = { seconds: 5, minute: 10, minutes: 30 };
/** Runs handed out per heartbeat. */
export const RUNS_PER_HEARTBEAT = 3;

// ── Rate limits ──────────────────────────────────────────────────────────────

export const RATE_WINDOW_MINUTES = 10;
export const MAX_RUNS_PER_DEVICE = 20;
export const MAX_RUNS_PER_USER = 40;

// ── Result bounds ────────────────────────────────────────────────────────────

/** Stored result size cap, bytes of JSON. The database CHECK is the backstop at 64 KB. */
export const MAX_RESULT_BYTES = 32_768;
/**
 * Snapshot keys (0.33) list everything rather than a top ten, so they get a
 * larger cap: 1,000 processes at ~140 bytes each would not fit in 32 KB. The
 * database backstop for them is 256 KB (migration 0042).
 */
export const MAX_SNAPSHOT_BYTES = 131_072;
/** Rows a snapshot may hold, on the agent and again here. */
export const SNAPSHOT_ROWS = { process_list: 1000, service_list: 1000, network_adapters: 32 } as const;
/** The stored cap for one key. */
export function resultCapFor(key: string): number {
  return isSnapshotKey(key) ? MAX_SNAPSHOT_BYTES : MAX_RESULT_BYTES;
}
/** What the agent may post for one result (refresh_inventory carries the whole inventory). */
export const MAX_AGENT_RESULT_CHARS = 600_000;
export const MAX_MESSAGE_CHARS = 300;

// ── Sanitising ───────────────────────────────────────────────────────────────

// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;
// A Windows user-profile path names a person. Inventory never reports one,
// so neither may a diagnostic: C:\Users\alice\… → %USERPROFILE%\…
const PROFILE = /[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\\s"'<>|]+/gi;
// Long opaque tokens (hex, base64, base64url): keys, hashes, bearer tokens.
const TOKEN = /\b[A-Za-z0-9+/_-]{40,}={0,2}/g;

/** Clamp, strip control characters, and redact profile paths and long tokens. */
export function redact(s: string): string {
  return s.replace(CONTROL, ' ').replace(PROFILE, '%USERPROFILE%').replace(TOKEN, '[redacted]');
}

function str(v: unknown, max: number): string | null {
  if (typeof v !== 'string' && typeof v !== 'number') return null;
  const s = redact(String(v)).trim();
  return s ? s.slice(0, max) : null;
}
function num(v: unknown, min: number, max: number): number | null {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  if (!Number.isFinite(n) || n < min || n > max) return null;
  return n;
}
function int(v: unknown, min: number, max: number): number | null {
  const n = num(v, min, max);
  return n === null ? null : Math.round(n);
}
function bool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : v === 'true' ? true : v === 'false' ? false : null;
}
function iso(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return null;
  const y = d.getUTCFullYear();
  return y < 1990 || y > 2100 ? null : d.toISOString();
}
function list(v: unknown, max: number): Record<string, unknown>[] {
  return (Array.isArray(v) ? v.slice(0, max) : []).filter((x): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x));
}
const IP_RE = /^[0-9a-fA-F:.%]{2,64}$/;
function ips(v: unknown, max: number): string[] {
  return (Array.isArray(v) ? v : []).filter((x): x is string => typeof x === 'string' && IP_RE.test(x)).slice(0, max);
}
const HOST_RE = /^[A-Za-z0-9.-]{1,253}$/;
const SVC_RE = /^[A-Za-z0-9_.$ -]{1,128}$/;
// A Windows account as a service or process reports it: LocalSystem,
// NT AUTHORITY\LocalService, .\backup, CORP\svc-sql, svc@corp.example.
const ACCOUNT_RE = /^[A-Za-z0-9 _.$@\\-]{1,128}$/;
// Six to eight hex pairs split by ':' or '-' (EUI-48, or EUI-64 on some virtual adapters).
const isMac = (m: string) => /^[0-9A-Fa-f:-]{17,23}$/.test(m) && /^(6|7|8)$/.test(String(m.split(/[:-]/).length)) && m.split(/[:-]/).every((p) => /^[0-9A-Fa-f]{2}$/.test(p));
const LOGS = ['System', 'Application'] as const;
export const REBOOT_SOURCES = ['component_servicing', 'windows_update', 'pending_file_rename', 'update_agent'] as const;
const STATES = ['Running', 'Stopped', 'Paused', 'StartPending', 'StopPending', 'ContinuePending', 'PausePending', 'Missing', 'Unknown'] as const;
const START = ['Automatic', 'AutomaticDelayedStart', 'Manual', 'Disabled', 'Boot', 'System', 'Unknown'] as const;
const oneOf = <T extends string>(v: unknown, allowed: readonly T[], dflt: T): T =>
  typeof v === 'string' && (allowed as readonly string[]).includes(v) ? (v as T) : dflt;

/** A dual-mode socket names an IPv4 peer ::ffff:a.b.c.d; keep the IPv4 form. */
function unmapV4(v: string): string {
  const rest = v.slice(7);
  return v.slice(0, 7).toLowerCase() === '::ffff:' && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(rest) ? rest : v;
}
const oneOfOrNull = <T extends string>(v: unknown, allowed: readonly T[]): T | null =>
  typeof v === 'string' && (allowed as readonly string[]).includes(v) ? (v as T) : null;

/**
 * 0.254 (sec.edr-integrations, §256): the products Windows Security Center
 * lists (root/SecurityCenter2 AntiVirusProduct, AntiSpywareProduct and
 * FirewallProduct), as Get-Rem0tePalSecurityCenter reports them: a display
 * name and the productState number, nothing else (no path, no GUID, no
 * time). The state says whether the list was read: `not_available` is an
 * edition without Security Center (Windows Server), never "none installed".
 * productState is decoded on read (interpret.ts decodeProductState).
 */
export const WSC_STATES = ['read', 'not_available', 'unreadable'] as const;
const wscProducts = (v: unknown) => list(v, 8).map((a) => ({ name: str(a.name, 128), productState: int(a.productState, 0, 0xFFFFFF) })).filter((a) => a.name);
function securityCenterOf(v: unknown) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const s = v as Record<string, unknown>;
  const state = oneOf(s.state, WSC_STATES, 'unreadable');
  return {
    state, error: state === 'unreadable' ? str(s.error, 200) : null,
    antivirus: state === 'read' ? wscProducts(s.antivirus) : [],
    antispyware: state === 'read' ? wscProducts(s.antispyware) : [],
    firewall: state === 'read' ? wscProducts(s.firewall) : [],
  };
}
/**
 * 0.302 (sec.third-party-av-server): the antivirus products whose Windows service defender_status reads on
 * Windows Server, where there is no Security Center: service name → product. A closed list; the agent's
 * Get-Rem0tePalAvServices names exactly these (unit-diagnostics-palette.mjs checks they agree). A service
 * that is running is the product's process, not proof that it protects: nothing says whether its
 * real-time protection is on or its signatures are current, and a product not on the list is not seen.
 */
export const SERVER_AV_SERVICES: Readonly<Record<string, string>> = Object.freeze({
  CSFalconService: 'CrowdStrike Falcon',
  SentinelAgent: 'SentinelOne',
  SepMasterService: 'Symantec Endpoint Protection',
  ekrn: 'ESET',
  EPSecurityService: 'Bitdefender Endpoint Security',
  ntrtscan: 'Trend Micro Apex One',
  ds_agent: 'Trend Micro Deep Security',
  SAVService: 'Sophos Anti-Virus',
  SEDService: 'Sophos Endpoint Defense',
  mfemms: 'Trellix (McAfee) Endpoint Security',
  WRSVC: 'Webroot SecureAnywhere',
  MBAMService: 'Malwarebytes',
  CylanceSvc: 'Cylance PROTECT',
  CbDefense: 'Carbon Black Cloud',
  cyserver: 'Palo Alto Networks Cortex XDR',
});
const avServicesOf = (v: unknown) => list(v, 16)
  .map((a) => (typeof a.service === 'string' && Object.prototype.hasOwnProperty.call(SERVER_AV_SERVICES, a.service) ? { service: a.service, product: SERVER_AV_SERVICES[a.service], status: oneOfOrNull(a.status, STATES) } : null))
  .filter((a): a is { service: string; product: string; status: (typeof STATES)[number] | null } => !!a)
  .filter((a, i, all) => all.findIndex((b) => b.service === a.service) === i);

/** 0.302 (sec.third-party-firewall-judgement): firewall_status's Security Center reading, the firewall list alone. */
function firewallCenterOf(v: unknown) {
  const s = securityCenterOf(v);
  return s ? { state: s.state, error: s.error, firewall: s.firewall } : null;
}
const matchOrNull = (v: unknown, re: RegExp): string | null => {
  const s = str(v, 256);
  return s && re.test(s) ? s : null;
};
// 0.76 palette: every enumerated field is one of a closed list, or null.
const DEFENDER_MODES = ['Normal', 'Passive Mode', 'SxS Passive Mode', 'EDR Block Mode', 'Not running'] as const;
const FIREWALL_PROFILES = ['Domain', 'Private', 'Public'] as const;
const FIREWALL_ACTIONS = ['Allow', 'Block', 'NotConfigured'] as const;
export const NETWORK_CATEGORIES = ['Public', 'Private', 'DomainAuthenticated'] as const;
const MOUNT_RE = /^([A-Za-z]:|\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\)$/;
const BL_VOLUME_TYPES = ['OperatingSystem', 'Data', 'FixedData', 'Removable'] as const;
const BL_PROTECTION = ['On', 'Off', 'Unknown'] as const;
const BL_VOLUME_STATUS = ['FullyDecrypted', 'FullyEncrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionSuspended', 'DecryptionSuspended', 'FullyEncryptedWipeInProgress', 'FullyEncryptedWipeSuspended'] as const;
const BL_METHODS = ['None', 'Aes128', 'Aes256', 'Aes128Diffuser', 'Aes256Diffuser', 'XtsAes128', 'XtsAes256', 'Hardware', 'Unknown'] as const;
/** Protector KINDS. A protector's id and its recovery password are never collected; only one of these names is kept. */
export const BL_PROTECTORS = ['Tpm', 'RecoveryPassword', 'ExternalKey', 'NumericPassword', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey', 'PublicKey', 'Password', 'TpmNetworkKey', 'AdAccountOrGroup', 'Unknown'] as const;
const PRINCIPAL_SOURCES = ['Local', 'ActiveDirectory', 'AzureAD', 'MicrosoftAccount', 'Unknown'] as const;
export const TCP_OUTCOMES = ['open', 'refused', 'timeout', 'not_resolved', 'unreachable', 'error'] as const;
const CIDR_RE = /^[0-9a-fA-F:.%]{2,64}\/[0-9]{1,3}$/;
const W32TIME_TYPES = ['NT5DS', 'NTP', 'NoSync', 'AllSync'] as const;
export const SHUTDOWN_KINDS = ['kernel_power', 'unexpected_shutdown', 'bugcheck'] as const;
const SHUTDOWN_IDS: Record<(typeof SHUTDOWN_KINDS)[number], number> = { kernel_power: 41, unexpected_shutdown: 6008, bugcheck: 1001 };
const TASK_STATES = ['Ready', 'Running', 'Disabled', 'Queued', 'Unknown'] as const;

// 0.120 security_baseline: a registry reading in one of four states. A
// missing or malformed one is `unreadable`, never a default (REG_VALUES above).
const regState = (v: unknown): RegState => oneOf(v, REG_STATES, 'unreadable');
function regReading(v: unknown, withPolicy: boolean, withMdm: boolean) {
  const x = (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;
  const state = regState(x.state);
  const out: Record<string, unknown> = { state, value: state === 'set' ? int(x.value, -2_147_483_648, 4_294_967_295) : null };
  if (withPolicy) {
    const ps = regState(x.policyState);
    out.policyState = ps;
    out.policyValue = ps === 'set' ? int(x.policyValue, -2_147_483_648, 4_294_967_295) : null;
  }
  if (withMdm) out.mdmState = regState(x.mdmState);
  return out;
}
const intList = (v: unknown, min: number, max: number, cap: number) =>
  [...new Set((Array.isArray(v) ? v : []).map((n) => int(n, min, max)).filter((n): n is number => n !== null))].slice(0, cap).sort((a, b) => a - b);

// 0.140 security_baseline certificates (sec.certificates, §132). A date up to
// the year 9999 is kept (a certificate may outlive iso()'s 2100); anything
// else is null, which the controls read as unknown.
function certDate(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return null;
  const y = d.getUTCFullYear();
  return y < 1950 || y > 9999 ? null : d.toISOString();
}
/**
 * 0.243 (sec.device-control, §239): the device-control section. Exactly the
 * DEVICE_CONTROL_VALUES readings (a missing or malformed one is
 * `unreadable`); per AppLocker rule collection only a listed type, a listed
 * mode (anything else null, which reads as unknown) and a rule count; the
 * Application Identity service's state from a closed list; Code Integrity's
 * two enforcement states 0–2 or null. An agent before 0.243 sends none:
 * `reported` is false and every reading is unreadable, never "not set".
 */
function sanitizeLaps(v: unknown) {
  const reported = !!v && typeof v === 'object' && !Array.isArray(v);
  const x = (reported ? v : {}) as Record<string, unknown>;
  const values: Record<string, unknown> = {};
  for (const s of LAPS_VALUES) values[s.id] = regReading(reported ? x[s.id] : undefined, false, false);
  return { reported, values };
}

function sanitizeDeviceControl(v: unknown) {
  const o = (x: unknown) => (x && typeof x === 'object' && !Array.isArray(x) ? x : {}) as Record<string, unknown>;
  const reported = !!v && typeof v === 'object' && !Array.isArray(v);
  const x = o(v);
  const rsIn = o(x.removableStorage);
  const removableStorage: Record<string, unknown> = {};
  for (const s of DEVICE_CONTROL_VALUES) removableStorage[s.id] = regReading(reported ? rsIn[s.id] : undefined, false, false);
  const al = o(x.appLocker), svc = o(x.appIdService), ci = o(x.codeIntegrity);
  const alRead = reported && bool(al.read) === true;
  const svcRead = reported && bool(svc.read) === true;
  const ciRead = reported && bool(ci.read) === true;
  const seen = new Set<string>();
  return {
    reported,
    removableStorage,
    appLocker: {
      read: alRead,
      collections: alRead ? list(al.collections, 16).map((c) => ({
        type: oneOfOrNull(c.type, APPLOCKER_COLLECTIONS),
        mode: oneOfOrNull(c.mode, APPLOCKER_MODES),
        rules: int(c.rules, 0, 1_000_000),
      })).filter((c) => c.type !== null && !seen.has(c.type) && !!seen.add(c.type)) : [],
      error: reported ? str(al.error, 200) : null,
    },
    appIdService: {
      read: svcRead,
      status: svcRead ? oneOf(svc.status, STATES, 'Unknown') : null,
      startType: svcRead ? oneOf(svc.startType, START, 'Unknown') : null,
      error: reported ? str(svc.error, 200) : null,
    },
    codeIntegrity: {
      read: ciRead,
      kernel: ciRead ? int(ci.kernel, 0, 2) : null,
      usermode: ciRead ? int(ci.usermode, 0, 2) : null,
      error: reported ? str(ci.error, 200) : null,
    },
    // 0.313 (sec.device-control-sources): an agent before 0.313 sends none: { reported: false }.
    sources: sanitizeDcSources(reported ? x.sources : undefined),
  };
}

/**
 * 0.321 (sec.device-control-citool, §86): CiTool's policy list, kept to the
 * closed fields. An agent before 0.321 sends none: { reported: false }. A
 * policy without a GUID id is dropped; `base` is decided here (its id equals
 * its base policy's id), never taken from the device.
 */
export function sanitizeCiPolicies(v: unknown) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { reported: false as const };
  const x = v as Record<string, unknown>;
  const read = bool(x.read) === true;
  const guid = (g: unknown) => (typeof g === 'string' && CI_GUID_RE.test(g.toUpperCase()) ? g.toUpperCase() : null);
  const seen = new Set<string>();
  const policies = read ? list(x.policies, CITOOL_MAX_POLICIES).map((p) => {
    const id = guid(p.id), baseId = guid(p.baseId);
    return {
      id, baseId, base: id !== null && baseId !== null ? id === baseId : null,
      signed: bool(p.signed), system: bool(p.system), onDisk: bool(p.onDisk), enforced: bool(p.enforced), authorized: bool(p.authorized),
      audit: bool(p.audit), umci: bool(p.umci),
    };
  }).filter((p): p is typeof p & { id: string } => p.id !== null && !seen.has(p.id) && !!seen.add(p.id)) : [];
  return {
    reported: true as const,
    read,
    ran: bool(x.ran) === true,
    exitCode: int(x.exitCode, -2_147_483_648, 4_294_967_295),
    total: read ? Math.max(int(x.total, 0, 100_000) ?? 0, policies.length) : 0,
    policies,
    error: str(x.error, 200),
  };
}

/** 0.313 (§239): the listed values, the two lists as class GUIDs only, the per-user counts; nothing else. */
function sanitizeDcSources(v: unknown) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { reported: false as const };
  const o = (x: unknown) => (x && typeof x === 'object' && !Array.isArray(x) ? x : {}) as Record<string, unknown>;
  const x = o(v), vals = o(x.values), lists = o(x.customLists), pu = o(x.perUser);
  const values: Record<string, unknown> = {};
  for (const s of DEVICE_CONTROL_SOURCE_VALUES) values[s.id] = regReading(vals[s.id], false, false);
  const guidList = (l: unknown) => {
    const y = o(l);
    const state = y.state === 'set' || y.state === 'nokey' ? y.state : 'unreadable';
    const guids = state === 'set' ? [...new Set((Array.isArray(y.guids) ? y.guids : []).filter((g): g is string => typeof g === 'string').map((g) => g.toUpperCase()).filter((g) => DC_GUID_RE.test(g)))].slice(0, 32) : [];
    return { state, guids };
  };
  const puRead = bool(pu.read) === true;
  const n = (k: string) => (puRead ? int(pu[k], 0, DC_PER_USER_MAX) ?? 0 : 0);
  return {
    reported: true as const,
    values,
    customLists: { denyRead: guidList(lists.denyRead), denyWrite: guidList(lists.denyWrite) },
    perUser: { read: puRead, accounts: n('accounts'), unreadable: n('unreadable'), denyAll: n('denyAll'), diskWrite: n('diskWrite'), denied: n('denied'), error: str(pu.error, 200) },
  };
}

/**
 * The certificate section: exactly CERT_FIELDS per row, a thumbprint only when
 * it is one, a chain only from CERT_CHAINS and only when the trust stores
 * were read. An agent before 0.140 sends none: `reported` is false.
 */
function sanitizeCertificates(v: unknown) {
  const reported = !!v && typeof v === 'object' && !Array.isArray(v);
  const x = (reported ? v : {}) as Record<string, unknown>;
  const read = reported && bool(x.read) === true;
  const anchorsRead = read && bool(x.anchorsRead) === true;
  const an = (x.anchors && typeof x.anchors === 'object' && !Array.isArray(x.anchors) ? x.anchors : {}) as Record<string, unknown>;
  return {
    reported,
    read,
    anchorsRead,
    count: read ? int(x.count, 0, 1_000_000) : null,
    items: read ? list(x.items, MAX_CERTS).map((i) => {
      const tp = typeof i.thumbprint === 'string' ? i.thumbprint.toUpperCase() : '';
      return {
        thumbprint: CERT_THUMBPRINT_RE.test(tp) ? tp : null,
        notAfter: certDate(i.notAfter),
        issuer: str(i.issuer, CERT_ISSUER_MAX),
        hasPrivateKey: bool(i.hasPrivateKey),
        chain: anchorsRead ? oneOfOrNull(i.chain, CERT_CHAINS) : null,
        renewed: bool(i.renewed) === true,
      };
    }).filter((i) => i.thumbprint !== null) : [],
    anchors: { root: anchorsRead ? int(an.root, 0, 100_000) : null, authRoot: anchorsRead ? int(an.authRoot, 0, 100_000) : null, ca: anchorsRead ? int(an.ca, 0, 100_000) : null },
    error: str(x.error, 200),
  };
}

const procRow = (p: Record<string, unknown>) => {
  // Process names, not paths: anything after a separator is dropped.
  const raw = str(p.name, 128);
  const name = raw ? raw.split(/[\\/]/).pop()!.slice(0, 64) : null;
  return name ? { name, pid: int(p.pid, 0, 4_294_967_295), cpuSeconds: num(p.cpuSeconds, 0, 1e9), workingSetBytes: int(p.workingSetBytes, 0, Number.MAX_SAFE_INTEGER) } : null;
};

/**
 * Shape what the agent reported for `key` into what is stored.
 * Returns null when the key is unknown — the caller refuses the result.
 * refresh_inventory and pending_updates are handled by the caller (they feed
 * the inventory service) and arrive here as their stored summaries.
 */
export function sanitizeResult(key: string, raw: unknown): Record<string, unknown> | null {
  const r = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  switch (key) {
    case 'disk_space':
      return {
        disks: list(r.disks, 32).map((d) => {
          const total = int(d.totalBytes, 0, Number.MAX_SAFE_INTEGER), free = int(d.freeBytes, 0, Number.MAX_SAFE_INTEGER);
          return {
            drive: str(d.drive, 8), label: str(d.label, 64), fsType: str(d.fsType, 16), totalBytes: total, freeBytes: free,
            // Computed here rather than trusted, so a badge cannot read 90 % free over a full disk.
            percentFree: total && free !== null && free <= total ? Math.round((free / total) * 1000) / 10 : null,
          };
        }).filter((d) => d.drive),
      };
    case 'service_health': {
      const svc = (s: Record<string, unknown>) => {
        const name = str(s.name, 128);
        if (!name || !SVC_RE.test(name)) return null;
        return { name, displayName: str(s.displayName, 128), status: oneOf(s.status, STATES, 'Unknown'), startType: oneOf(s.startType, START, 'Unknown') };
      };
      return {
        totalServices: int(r.totalServices, 0, 100_000),
        stoppedAutomatic: list(r.stoppedAutomatic, 100).map(svc).filter(Boolean),
        monitored: list(r.monitored, 32).map(svc).filter(Boolean),
      };
    }
    case 'recent_system_errors':
      return {
        windowHours: 24,
        scanned: int(r.scanned, 0, 1_000_000),
        capped: bool(r.capped) ?? false,
        groups: list(r.groups, 50).map((g) => ({
          log: oneOf(g.log, LOGS, 'System'),
          provider: str(g.provider, 128),
          eventId: int(g.eventId, 0, 4_294_967_295),
          level: int(g.level, 1, 2),
          count: int(g.count, 1, 1_000_000),
          firstAt: iso(g.firstAt),
          lastAt: iso(g.lastAt),
          message: str(g.message, MAX_MESSAGE_CHARS),
        })).filter((g) => g.eventId !== null && g.count !== null),
      };
    case 'top_processes':
      return {
        processCount: int(r.processCount, 0, 1_000_000),
        byCpu: list(r.byCpu, 10).map(procRow).filter(Boolean),
        byMemory: list(r.byMemory, 10).map(procRow).filter(Boolean),
      };
    case 'network_connectivity': {
      const t = (r.target && typeof r.target === 'object' ? r.target : {}) as Record<string, unknown>;
      const host = str(t.host, 253);
      return {
        target: {
          host: host && HOST_RE.test(host) ? host : null,
          port: int(t.port, 1, 65535),
          reachable: bool(t.reachable) ?? false,
          latencyMs: int(t.latencyMs, 0, 600_000),
          error: str(t.error, 200),
        },
        adapters: list(r.adapters, 16).map((a) => ({
          name: str(a.name, 128),
          connectionId: str(a.connectionId, 128),
          up: bool(a.up) ?? false,
          status: str(a.status, 32),
          mac: str(a.mac, 32),
          ipv4: ips(a.ipv4, 8),
          ipv6: ips(a.ipv6, 8),
          gateway: ips(a.gateway, 4),
        })).filter((a) => a.name),
      };
    }
    case 'dns_resolution':
      return {
        resolvers: ips(r.resolvers, 8),
        lookups: list(r.lookups, 2).map((l) => {
          const name = str(l.name, 253);
          return { name: name && HOST_RE.test(name) ? name : null, ok: bool(l.ok) ?? false, addresses: ips(l.addresses, 8), latencyMs: int(l.latencyMs, 0, 600_000), error: str(l.error, 200) };
        }).filter((l) => l.name),
      };
    case 'reboot_status': {
      const sources = (Array.isArray(r.sources) ? r.sources : []).filter((s): s is string => typeof s === 'string' && (REBOOT_SOURCES as readonly string[]).includes(s));
      const uniq = [...new Set(sources)].sort();
      return {
        // Derived from the signals, not trusted from a separate flag.
        pending: uniq.length > 0,
        // 0.76: whether a signal list came back at all (an empty one is "none pending").
        read: Array.isArray(r.sources),
        sources: uniq,
        lastBootAt: iso(r.lastBootAt),
        uptimeSeconds: int(r.uptimeSeconds, 0, 60 * 60 * 24 * 3650),
      };
    }
    case 'refresh_inventory':
      return {
        collected: bool(r.collected) ?? false,
        osCaption: str(r.osCaption, 128), osBuild: str(r.osBuild, 64),
        disks: int(r.disks, 0, 1000), networks: int(r.networks, 0, 1000), software: int(r.software, 0, 100_000),
      };
    case 'pending_updates':
      return {
        rebootRequired: bool(r.rebootRequired),
        count: int(r.count, 0, 1000),
        pending: list(r.pending, 100).map((u) => ({ title: str(u.title, 300), kb: str(u.kb, 32), severity: str(u.severity, 32), sizeBytes: int(u.sizeBytes, 0, Number.MAX_SAFE_INTEGER) })).filter((u) => u.title),
      };
    case 'process_list': {
      const rows = list(r.processes, SNAPSHOT_ROWS.process_list).map((p) => {
        const base = procRow(p);
        if (!base) return null;
        // A user name only if it looks like one (DOMAIN\\user, NT AUTHORITY\\SYSTEM, user@domain).
        const u = str(p.user, 128);
        return { ...base, user: u && ACCOUNT_RE.test(u) ? u : null, startedAt: iso(p.startedAt) };
      }).filter(Boolean);
      return {
        processCount: int(r.processCount, 0, 1_000_000),
        userNamesRead: bool(r.userNamesRead) ?? false,
        processes: rows,
      };
    }
    case 'service_list': {
      const rows = list(r.services, SNAPSHOT_ROWS.service_list).map((v) => {
        const name = str(v.name, 128);
        if (!name || !SVC_RE.test(name)) return null;
        const acct = str(v.account, 128);
        return {
          name, displayName: str(v.displayName, 256),
          state: oneOf(v.state, STATES, 'Unknown'), startMode: oneOf(v.startMode, START, 'Unknown'),
          account: acct && ACCOUNT_RE.test(acct) ? acct : null,
        };
      }).filter(Boolean);
      return { serviceCount: int(r.serviceCount, 0, 100_000), services: rows };
    }
    case 'network_adapters':
      return {
        adapters: list(r.adapters, SNAPSHOT_ROWS.network_adapters).map((a) => {
          const mac = str(a.mac, 32);
          const dhcpServer = str(a.dhcpServer, 64);
          const suffix = str(a.dnsSuffix, 253);
          return {
            name: str(a.name, 128),
            connectionId: str(a.connectionId, 128),
            status: str(a.status, 32),
            up: bool(a.up) ?? false,
            mac: mac && isMac(mac) ? mac.toUpperCase().replace(/-/g, ':') : null,
            speedBps: int(a.speedBps, 0, 1e13),
            ipv4: ips(a.ipv4, 16),
            ipv6: ips(a.ipv6, 16),
            gateway: ips(a.gateway, 8),
            dnsServers: ips(a.dnsServers, 8),
            dnsSuffix: suffix && HOST_RE.test(suffix) ? suffix : null,
            dhcpEnabled: bool(a.dhcpEnabled),
            dhcpServer: dhcpServer && IP_RE.test(dhcpServer) ? dhcpServer : null,
            dhcpLeaseObtainedAt: iso(a.dhcpLeaseObtainedAt),
            dhcpLeaseExpiresAt: iso(a.dhcpLeaseExpiresAt),
          };
        }).filter((a) => a.name),
      };
    // ── 0.76: the read-only palette ──
    case 'defender_status': {
      // 0.254 (sec.edr-integrations, §256): what Windows Security Center lists, read whether or not Defender answers.
      const sc = securityCenterOf(r.securityCenter);
      const wsc = {
        securityCenter: sc,
        securityCenterRead: sc ? sc.state === 'read' : bool(r.securityCenterRead) ?? false,
        registeredAntivirus: sc ? sc.antivirus : wscProducts(r.registeredAntivirus),
        // 0.302 (sec.third-party-av-server): only where Security Center is not available (Windows Server).
        ...(sc?.state === 'not_available' && Array.isArray(r.avServices) ? { avServices: avServicesOf(r.avServices) } : {}),
      };
      if (bool(r.supported) !== true) return { supported: false, reason: oneOf(r.reason, ['not_installed', 'not_running'] as const, 'not_installed'), error: str(r.error, 200), ...wsc };
      return {
        supported: true,
        amServiceEnabled: bool(r.amServiceEnabled), antivirusEnabled: bool(r.antivirusEnabled),
        realTimeProtectionEnabled: bool(r.realTimeProtectionEnabled), behaviorMonitorEnabled: bool(r.behaviorMonitorEnabled),
        isTamperProtected: bool(r.isTamperProtected),
        runningMode: oneOfOrNull(r.runningMode, DEFENDER_MODES),
        signatureVersion: matchOrNull(r.signatureVersion, /^[0-9.]{1,32}$/),
        signatureLastUpdated: iso(r.signatureLastUpdated),
        signatureAgeDays: int(r.signatureAgeDays, 0, 65535),
        quickScanEndAt: iso(r.quickScanEndAt), fullScanEndAt: iso(r.fullScanEndAt),
        ...wsc,
      };
    }
    case 'firewall_status':
      return {
        profiles: list(r.profiles, 3).map((p) => ({
          name: oneOfOrNull(p.name, FIREWALL_PROFILES),
          enabled: bool(p.enabled),
          defaultInbound: oneOfOrNull(p.defaultInbound, FIREWALL_ACTIONS),
          defaultOutbound: oneOfOrNull(p.defaultOutbound, FIREWALL_ACTIONS),
        })).filter((p) => p.name),
        activeCategories: [...new Set((Array.isArray(r.activeCategories) ? r.activeCategories : []).filter((c): c is string => typeof c === 'string' && (NETWORK_CATEGORIES as readonly string[]).includes(c)))],
        serviceState: oneOfOrNull(r.serviceState, STATES),
        // 0.302 (sec.third-party-firewall-judgement): Security Center's firewall list only, when the agent sent it.
        ...(r.securityCenter && typeof r.securityCenter === 'object' ? { securityCenter: firewallCenterOf(r.securityCenter) } : {}),
      };
    case 'bitlocker_status': {
      if (bool(r.supported) !== true) return { supported: false, reason: oneOf(r.reason, ['not_installed', 'not_available'] as const, 'not_installed'), error: str(r.error, 200) };
      return {
        supported: true,
        volumes: list(r.volumes, 26).map((v) => {
          const mp = str(v.mountPoint, 64);
          return {
            mountPoint: mp && MOUNT_RE.test(mp) ? mp : null,
            volumeType: oneOfOrNull(v.volumeType, BL_VOLUME_TYPES),
            protectionStatus: oneOfOrNull(v.protectionStatus, BL_PROTECTION),
            volumeStatus: oneOfOrNull(v.volumeStatus, BL_VOLUME_STATUS),
            lockStatus: oneOfOrNull(v.lockStatus, ['Locked', 'Unlocked'] as const),
            encryptionMethod: oneOfOrNull(v.encryptionMethod, BL_METHODS),
            encryptionPercentage: int(v.encryptionPercentage, 0, 100),
            // Kinds only, from a closed list: never a protector's id or secret.
            protectorTypes: [...new Set((Array.isArray(v.protectorTypes) ? v.protectorTypes : []).filter((t): t is string => typeof t === 'string' && (BL_PROTECTORS as readonly string[]).includes(t)))].sort(),
          };
        }).filter((v) => v.mountPoint),
      };
    }
    case 'secure_boot_tpm': {
      const t = (r.tpm && typeof r.tpm === 'object' && !Array.isArray(r.tpm) ? r.tpm : {}) as Record<string, unknown>;
      return {
        secureBoot: oneOf(r.secureBoot, ['on', 'off', 'unsupported', 'unknown'] as const, 'unknown'),
        secureBootError: str(r.secureBootError, 200),
        tpm: {
          read: bool(t.read) ?? false,
          present: bool(t.present), ready: bool(t.ready), enabled: bool(t.enabled), activated: bool(t.activated),
          manufacturer: matchOrNull(t.manufacturer, /^[A-Za-z0-9 ._-]{1,32}$/),
          specVersion: matchOrNull(t.specVersion, /^[0-9., ]{1,32}$/),
          error: str(t.error, 200),
        },
      };
    }
    case 'local_admins':
      return {
        method: oneOf(r.method, ['localaccounts', 'cim', 'none'] as const, 'none'),
        error: str(r.error, 200),
        members: list(r.members, 100).map((m) => {
          const name = str(m.name, 128);
          return {
            name: name && ACCOUNT_RE.test(name) ? name : null,
            kind: oneOf(m.kind, ['User', 'Group', 'Unknown'] as const, 'Unknown'),
            source: oneOfOrNull(m.source, PRINCIPAL_SOURCES),
            builtinAdministrator: bool(m.builtinAdministrator) ?? false,
          };
        }),
      };
    case 'dns_lookup': {
      const l = (r.lookup && typeof r.lookup === 'object' && !Array.isArray(r.lookup) ? r.lookup : {}) as Record<string, unknown>;
      return {
        resolvers: ips(r.resolvers, 8),
        lookup: {
          name: isHostName(l.name) ? l.name : null,
          ok: bool(l.ok) ?? false,
          addresses: ips(l.addresses, 16),
          latencyMs: int(l.latencyMs, 0, 600_000),
          timedOut: bool(l.timedOut) ?? false,
          error: str(l.error, 200),
        },
      };
    }
    case 'tcp_port':
      return {
        host: isHostName(r.host) ? r.host : null,
        port: int(r.port, 1, 65535),
        timeoutSeconds: int(r.timeoutSeconds, 1, 10),
        outcome: oneOf(r.outcome, TCP_OUTCOMES, 'error'),
        latencyMs: int(r.latencyMs, 0, 600_000),
        // A dual-mode socket reports an IPv4 peer as ::ffff:a.b.c.d; keep the IPv4 form.
        remoteAddress: typeof r.remoteAddress === 'string' && IP_RE.test(r.remoteAddress) ? unmapV4(r.remoteAddress) : null,
        socketError: int(r.socketError, 0, 100_000),
        error: str(r.error, 200),
      };
    case 'route_table':
      return {
        read: Array.isArray(r.routes),
        routeCount: int(r.routeCount, 0, 100_000),
        routes: list(r.routes, 200).map((x) => {
          const d = str(x.destination, 70), hop = str(x.nextHop, 64), alias = str(x.interfaceAlias, 128);
          return {
            destination: d && CIDR_RE.test(d) ? d : null,
            nextHop: hop && IP_RE.test(hop) ? hop : null,
            interfaceAlias: alias,
            routeMetric: int(x.routeMetric, 0, 10_000_000),
            addressFamily: oneOfOrNull(x.addressFamily, ['IPv4', 'IPv6'] as const),
          };
        }).filter((x) => x.destination),
      };
    case 'time_sync': {
      const q = (r.status && typeof r.status === 'object' && !Array.isArray(r.status) ? r.status : {}) as Record<string, unknown>;
      return {
        type: oneOfOrNull(r.type, W32TIME_TYPES),
        ntpServer: matchOrNull(r.ntpServer, /^[A-Za-z0-9.,: -]{1,256}$/),
        serviceState: oneOfOrNull(r.serviceState, STATES),
        serviceStart: oneOfOrNull(r.serviceStart, START),
        status: {
          ran: bool(q.ran) ?? false,
          exitCode: int(q.exitCode, -2_147_483_648, 4_294_967_295),
          leapIndicator: int(q.leapIndicator, 0, 3),
          stratum: int(q.stratum, 0, 16),
          lastSyncAt: iso(q.lastSyncAt),
          source: matchOrNull(q.source, /^[A-Za-z0-9 .,:()_-]{1,128}$/),
          pollSeconds: int(q.pollSeconds, 0, 10_000_000),
        },
      };
    }
    case 'windows_activation':
      return {
        products: list(r.products, 4).map((p) => ({
          name: str(p.name, 128),
          channel: matchOrNull(p.channel, /^[A-Za-z0-9_:. -]{1,32}$/),
          licenseStatus: int(p.licenseStatus, 0, 6),
          graceMinutes: int(p.graceMinutes, 0, 10_000_000),
        })).filter((p) => p.name),
      };
    case 'unexpected_shutdowns':
      return {
        windowDays: 30,
        // Whether the agent sent a list at all: an empty one is "none", a missing one is "not read".
        read: Array.isArray(r.events),
        events: list(r.events, 50).map((e) => ({
          at: iso(e.at),
          kind: oneOfOrNull(e.kind, SHUTDOWN_KINDS),
          eventId: int(e.eventId, 0, 65535),
          bugcheckCode: matchOrNull(e.bugcheckCode, /^0x[0-9A-F]{8}$/),
        })).filter((e) => e.kind && e.at && SHUTDOWN_IDS[e.kind] === e.eventId),
      };
    case 'scheduled_tasks':
      return {
        read: Array.isArray(r.tasks),
        taskCount: int(r.taskCount, 0, 100_000),
        microsoftTasks: int(r.microsoftTasks, 0, 100_000),
        tasks: list(r.tasks, 300).map((t) => {
          const runAs = str(t.runAs, 128);
          const last = iso(t.lastRunAt), next = iso(t.nextRunAt);
          return {
            path: str(t.path, 256),
            name: str(t.name, 256),
            state: oneOf(t.state, TASK_STATES, 'Unknown'),
            author: str(t.author, 128),
            runAs: runAs && ACCOUNT_RE.test(runAs) ? runAs : null,
            // Task Scheduler's "never" is 1999-11-30; anything before 2000 is no date.
            lastRunAt: last && last >= '2000' ? last : null,
            lastResult: int(t.lastResult, -2_147_483_648, 4_294_967_295),
            nextRunAt: next && next >= '2000' ? next : null,
          };
        }).filter((t) => t.name),
      };
    case 'signed_in_sessions':
      return {
        method: 'explorer',
        read: Array.isArray(r.sessions),
        userNamesRead: bool(r.userNamesRead) ?? false,
        sessions: list(r.sessions, 64).map((x) => {
          const u = str(x.user, 128);
          return { sessionId: int(x.sessionId, 0, 65535), user: u && ACCOUNT_RE.test(u) ? u : null, since: iso(x.since) };
        }).filter((x) => x.sessionId !== null),
      };
    case 'security_baseline': {
      const reg = (r.registry && typeof r.registry === 'object' && !Array.isArray(r.registry) ? r.registry : {}) as Record<string, unknown>;
      const registry: Record<string, unknown> = {};
      for (const spec of REG_VALUES) registry[spec.id] = regReading(reg[spec.id], !!spec.policy, !!spec.mdm);
      const sub = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;
      const smb = sub(r.smb1Server), dg = sub(r.deviceGuard), g = sub(r.guest), d = sub(r.defender), l = sub(r.listeners);
      const dRead = bool(d.read) === true, dSupported = dRead && bool(d.supported) === true;
      const hintsIn = sub(d.hints);
      const hints: Record<string, unknown> = {};
      for (const h of DEFENDER_HINTS) { const x = sub(hintsIn[h.id]); hints[h.id] = { policyState: regState(x.policyState), mdmState: regState(x.mdmState) }; }
      const ex = sub(d.exclusionCounts);
      const lRead = bool(l.read) === true;
      // 0.128 (§121): presence only, from AUTHORITY_HINTS. An agent before 0.128 sends none: every state is unreadable, never absent.
      const au = sub(r.authority), auIn = sub(au.hints);
      const authorityHints: Record<string, unknown> = {};
      for (const h of AUTHORITY_HINTS) { const x = sub(auIn[h.id]); authorityHints[h.id] = { policyState: regState(x.policyState), mdmState: regState(x.mdmState) }; }
      const ts = typeof au.tamperSource === 'string' ? au.tamperSource : null;
      return {
        authority: {
          read: bool(au.read) === true,
          hints: authorityHints,
          tamperSource: ts === null ? null : oneOf(ts, TAMPER_SOURCES, 'other'),
          // 0.147 (§139): one closed word; an agent before 0.147 sends none, which is unreadable (unknown), never absent.
          mdmEnrollment: regState(au.mdmEnrollment),
        },
        // 0.282 (§289): an agent before 0.282 sends none, which is read: false (nothing is overwritten).
        identity: sanitizeIdentity(sub(r.identity)),
        registry,
        smb1Server: { read: bool(smb.read) === true, enabled: bool(smb.read) === true ? bool(smb.enabled) : null, error: str(smb.error, 200) },
        deviceGuard: {
          read: bool(dg.read) === true,
          vbsStatus: bool(dg.read) === true ? int(dg.vbsStatus, 0, 2) : null,
          servicesRunning: intList(dg.servicesRunning, 0, 16, 8),
          servicesConfigured: intList(dg.servicesConfigured, 0, 16, 8),
          error: str(dg.error, 200),
        },
        guest: { read: bool(g.read) === true, found: bool(g.read) === true && bool(g.found) === true, enabled: bool(g.read) === true && bool(g.found) === true ? bool(g.enabled) : null, error: str(g.error, 200) },
        defender: {
          read: dRead,
          supported: dSupported,
          asrRules: dSupported ? list(d.asrRules, MAX_ASR_RULES).map((a) => {
            const id = str(a.id, 36);
            const action = int(a.action, 0, 6);
            return { id: id && ASR_ID_RE.test(id) ? id.toLowerCase() : null, action: action !== null && (ASR_ACTIONS as readonly number[]).includes(action) ? action : null };
          }).filter((a) => a.id) : [],
          puaProtection: dSupported ? int(d.puaProtection, 0, 2) : null,
          mapsReporting: dSupported ? int(d.mapsReporting, 0, 2) : null,
          networkProtection: dSupported ? int(d.networkProtection, 0, 2) : null,
          controlledFolderAccess: dSupported ? int(d.controlledFolderAccess, 0, 6) : null,
          // Counts only: an exclusion's path, extension or process never reaches the server.
          exclusionCounts: { path: dSupported ? int(ex.path, 0, 100_000) : null, extension: dSupported ? int(ex.extension, 0, 100_000) : null, process: dSupported ? int(ex.process, 0, 100_000) : null },
          hints,
          error: str(d.error, 200),
        },
        listeners: {
          read: lRead,
          count: lRead ? int(l.count, 0, 1_000_000) : null,
          ports: lRead ? list(l.ports, MAX_LISTENERS).map((x) => {
            const a = str(x.address, 64), pn = str(x.process, 64);
            return { address: a && IP_RE.test(a) ? a : null, port: int(x.port, 0, 65535), process: pn && PROCESS_NAME_RE.test(pn) ? pn : null };
          }).filter((x) => x.port !== null) : [],
          error: str(l.error, 200),
        },
        // 0.140 (sec.certificates, §132).
        certificates: sanitizeCertificates(r.certificates),
        // 0.243 (sec.device-control, §239).
        deviceControl: sanitizeDeviceControl(r.deviceControl),
        // 0.268 (sec.local-admin-passwords, §271).
        laps: sanitizeLaps(r.laps),
        // 0.321 (sec.device-control-citool, §86): CiTool's App Control policy list.
        appControlPolicies: sanitizeCiPolicies(r.appControlPolicies),
      };
    }
    case 'app_control_audit':
      return sanitizeAppControlAudit(r);
    default:
      return null;
  }
}

// ── app_control_audit (0.269, §272) ─────────────────────────────────────────

/** AppLocker's event ids this read collects, and what each means. */
export const APP_CONTROL_EVENT_IDS = { 8003: 'audit', 8004: 'blocked', 8006: 'audit', 8007: 'blocked', 8021: 'audit', 8022: 'blocked' } as const;
/** The collection names AppLocker's events use. */
export const APP_CONTROL_EVENT_COLLECTIONS = ['EXE', 'DLL', 'MSI', 'SCRIPT', 'APPX'] as const;
const AL_HASH_IN = /^(?:0x)?([0-9A-Fa-f]{64})$/;
const AL_PROFILE_IN = /\\(?:USERS|DOCUMENTS AND SETTINGS)\\(?!%USERNAME%\\)[^\\]+\\/gi;

function alPolicyRead(v: unknown) {
  const p = (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;
  const read = bool(p.read) === true;
  return {
    read,
    collections: read ? list(p.collections, 8).map((c) => ({
      type: oneOfOrNull(c.type, APPLOCKER_COLLECTIONS),
      mode: oneOfOrNull(c.mode, APPLOCKER_MODES),
      rules: int(c.rules, 0, 100_000),
      rem0teRules: int(c.rem0teRules, 0, 100_000),
    })).filter((c) => c.type) : [],
    error: str(p.error, 200),
  };
}

/**
 * The audit read as stored: closed words, bounded numbers and lists. A path
 * keeps its folder but never a user's folder name (the device replaces it,
 * and this again); a hash is 64 hex digits or nothing; a signer is text the
 * server parses again before it becomes a rule (applocker-policy.ts parseFqbn).
 */
/** 0.282 (§289): security_baseline's identity section, closed. Ids only in GUID shape, lower-cased; the provider in its charset. */
export function sanitizeIdentity(x: Record<string, unknown>): Record<string, unknown> {
  const sub = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;
  const g = (v: unknown) => (typeof v === 'string' && IDENTITY_GUID_RE.test(v) ? v.toLowerCase() : null);
  const d = sub(x.dsreg), m = sub(x.mdm);
  const ran = bool(d.ran) === true;
  const state = regState(m.state);
  const set = state === 'set';
  return {
    read: bool(x.read) === true,
    dsreg: {
      ran,
      exitCode: ran ? int(d.exitCode, -2_147_483_648, 4_294_967_295) : null,
      azureAdJoined: ran ? bool(d.azureAdJoined) : null,
      domainJoined: ran ? bool(d.domainJoined) : null,
      workplaceJoined: ran ? bool(d.workplaceJoined) : null,
      deviceId: ran ? g(d.deviceId) : null,
    },
    mdm: {
      state,
      enrollmentId: set ? g(m.enrollmentId) : null,
      provider: set && typeof m.provider === 'string' && MDM_PROVIDER_RE.test(m.provider) ? m.provider : null,
      deviceId: set ? g(m.deviceId) : null,
      count: int(m.count, 0, 64),
    },
  };
}

export function sanitizeAppControlAudit(r: Record<string, unknown>): Record<string, unknown> {
  const sub = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, unknown>;
  const svc = sub(r.appIdService), mdm = sub(r.mdm), gpo = sub(r.domainGpo), ev = sub(r.events);
  const svcRead = bool(svc.read) === true, mdmRead = bool(mdm.read) === true, gpoRead = bool(gpo.read) === true, evRead = bool(ev.read) === true;
  return {
    appLockerAvailable: bool(r.appLockerAvailable) === true,
    local: alPolicyRead(r.local),
    effective: alPolicyRead(r.effective),
    appIdService: { read: svcRead, status: svcRead ? oneOf(svc.status, STATES, 'Unknown') : null, startType: svcRead ? oneOf(svc.startType, START, 'Unknown') : null, error: str(svc.error, 200) },
    mdm: { read: mdmRead, groupings: mdmRead ? int(mdm.groupings, 0, 64) : null, error: str(mdm.error, 200) },
    domainGpo: { read: gpoRead, domain: gpoRead ? int(gpo.domain, 0, 64) : null, error: str(gpo.error, 200) },
    events: {
      read: evRead,
      error: str(ev.error, 200),
      sinceDays: 30,
      scanned: int(ev.scanned, 0, 1_000_000),
      capped: bool(ev.capped) === true,
      groups: evRead ? list(ev.groups, 100).map((g) => {
        const id = int(g.eventId, 0, 65535);
        const hash = typeof g.fileHash === 'string' ? AL_HASH_IN.exec(g.fileHash)?.[1]?.toUpperCase() ?? null : null;
        const rawPath = typeof g.filePath === 'string' ? g.filePath.replace(AL_PROFILE_IN, '\\USERS\\%USERNAME%\\') : null;
        const fqbn = typeof g.fqbn === 'string' ? g.fqbn.replace(CONTROL, ' ').trim().slice(0, 600) : null;
        return {
          eventId: id !== null && Object.prototype.hasOwnProperty.call(APP_CONTROL_EVENT_IDS, id) ? id : null,
          collection: oneOfOrNull(typeof g.collection === 'string' ? g.collection.toUpperCase() : null, APP_CONTROL_EVENT_COLLECTIONS),
          filePath: rawPath ? str(rawPath, 400) : null,
          fqbn: fqbn && fqbn !== '-' ? fqbn : null,
          fileHash: hash ? `0x${hash}` : null,
          count: int(g.count, 1, 1_000_000),
          firstAt: iso(g.firstAt),
          lastAt: iso(g.lastAt),
        };
      }).filter((g) => g.eventId !== null && g.count !== null) : [],
    },
  };
}

const bytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), 'utf8');

/**
 * Fit a sanitised result under MAX_RESULT_BYTES by halving its longest list
 * until it fits. `truncated` says lists were cut. A result that still does
 * not fit (it cannot, after sanitising, but the cap must not depend on that)
 * is replaced by a marker rather than stored.
 */
export function capResult(result: Record<string, unknown>, cap = MAX_RESULT_BYTES): { result: Record<string, unknown>; bytes: number; truncated: boolean } {
  const out = JSON.parse(JSON.stringify(result)) as Record<string, unknown>;
  let truncated = false;
  for (let i = 0; i < 64 && bytes(out) > cap; i++) {
    let longest: unknown[] | null = null;
    const visit = (o: unknown) => {
      if (Array.isArray(o)) { if (!longest || o.length > longest.length) longest = o; o.forEach(visit); }
      else if (o && typeof o === 'object') Object.values(o).forEach(visit);
    };
    visit(out);
    const l = longest as unknown[] | null;
    if (!l || l.length === 0) break;
    l.splice(Math.max(0, Math.floor(l.length / 2)));
    truncated = true;
  }
  if (bytes(out) > cap) return { result: { tooLarge: true }, bytes: bytes({ tooLarge: true }), truncated: true };
  return { result: out, bytes: bytes(out), truncated };
}

/** The catalog as served to the console (and, later, to ClientSt0r under P1). */
export function publicCatalog() {
  return CATALOG.map((e) => ({ ...e, supportedOs: [...e.supportedOs] }));
}

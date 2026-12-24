/**
 * 0.286 (§293, dm.device-class-suggest): what kind of machine a computer looks
 * like, from what it already reported — a suggestion an administrator may
 * accept, never a classification applied on its own.
 *
 * `Endpoint.deviceClass` (0.23) is set by a Platform Admin; protected classes
 * (domain controller, hypervisor, backup server, the RMM host) are
 * default-deny for interactive and elevated access, and leaving one needs an
 * independent review (PolicyAdminService.setDeviceClass). This module only
 * reads facts and answers; it writes nothing, and:
 *
 *   - it never suggests leaving a protected class (a suggestion may only move
 *     a computer from UNKNOWN, or towards more protection);
 *   - it never suggests RMM_HOST (only an administrator knows that);
 *   - with too little to go on it suggests nothing: unknown stays unknown.
 *
 * `p24DeviceClassOf` maps a class (and whether the hardware is virtual) to the
 * closed values proposal P24 names for ClientSt0r (`workstation | server |
 * virtual_machine | mobile | other | unknown`), so the snapshot members built
 * elsewhere use one rule. Nothing here sends anything.
 *
 * Pure: no database, no clock. Unit-tested by scripts/unit-local-feeds.mjs.
 */

export const DEVICE_CLASSES = ['UNKNOWN', 'WORKSTATION', 'SERVER', 'DOMAIN_CONTROLLER', 'HYPERVISOR', 'BACKUP_SERVER', 'RMM_HOST'] as const;
export type DeviceClassValue = (typeof DEVICE_CLASSES)[number];
/** The classes that are default-deny unless a policy says otherwise (security-controls presets' protectedClasses default). */
export const PROTECTED_BY_DEFAULT: readonly DeviceClassValue[] = ['DOMAIN_CONTROLLER', 'HYPERVISOR', 'BACKUP_SERVER', 'RMM_HOST'];
/** Never suggested: only an administrator knows a computer is this server. */
export const NEVER_SUGGESTED: readonly DeviceClassValue[] = ['RMM_HOST', 'UNKNOWN'];

export const P24_DEVICE_CLASSES = ['workstation', 'server', 'virtual_machine', 'mobile', 'other', 'unknown'] as const;
export type P24DeviceClass = (typeof P24_DEVICE_CLASSES)[number];

export interface ClassFacts {
  platform: string | null;
  osCaption: string | null;
  chassisType: string | null;
  manufacturer: string | null;
  model: string | null;
  /** Service names the monitor report lists (monitorReport.services[].name). */
  services: readonly string[];
  /** Installed program names (software[].name), for a backup server. */
  software: readonly string[];
}

export interface ClassSuggestion {
  suggested: DeviceClassValue;
  /** The facts it decided on, in words a person reads. */
  basis: string[];
  /** Whether the hardware reads as a virtual machine (informational; not a class of its own here). */
  virtual: boolean;
}

const VIRTUAL_HW = /\b(vmware|virtualbox|qemu|kvm|xen|hyper-v|parallels|bochs|virtual machine|proxmox|bhyve|amazon ec2|google compute engine)\b/i;
const LAPTOP_DESKTOP = /\b(laptop|notebook|desktop|tower|mini ?tower|all in one|portable|convertible|detachable|tablet|sub ?notebook|hand ?held|lunch ?box|space-saving|low profile desktop|mini pc|stick pc)\b/i;
const SERVER_CHASSIS = /\b(rack mount|rack|blade|multi-system|main server|expansion chassis)\b/i;

const has = (list: readonly string[], re: RegExp) => list.some((s) => re.test(s));

export function isVirtualHardware(f: Pick<ClassFacts, 'manufacturer' | 'model'>): boolean {
  return VIRTUAL_HW.test(`${f.manufacturer ?? ''} ${f.model ?? ''}`);
}

/** The class the facts point to, or null when they do not point anywhere. */
export function suggestDeviceClass(f: ClassFacts): ClassSuggestion | null {
  const caption = (f.osCaption ?? '').trim();
  const platform = (f.platform ?? '').toLowerCase();
  const virtual = isVirtualHardware(f);
  const basis: string[] = [];
  if (virtual) basis.push(`hardware reports as a virtual machine (${[f.manufacturer, f.model].filter(Boolean).join(' ').slice(0, 80)})`);
  const windows = platform.startsWith('win') || /^microsoft windows/i.test(caption);
  const windowsServer = windows && /\bserver\b/i.test(caption);

  // Roles first: each one only from a service or a product the computer itself reported.
  if (windowsServer && has(f.services, /^ntds$/i)) return { suggested: 'DOMAIN_CONTROLLER', basis: [...basis, `${caption}; the Active Directory Domain Services service (NTDS) is installed`], virtual };
  if (/proxmox/i.test(caption)) return { suggested: 'HYPERVISOR', basis: [...basis, `operating system: ${caption}`], virtual };
  if (windowsServer && has(f.services, /^vmms$/i)) return { suggested: 'HYPERVISOR', basis: [...basis, `${caption}; the Hyper-V Virtual Machine Management service (vmms) is installed`], virtual };
  if (windowsServer && (has(f.services, /^veeam ?backup ?svc$/i) || has(f.software, /^veeam backup & replication\b/i))) {
    return { suggested: 'BACKUP_SERVER', basis: [...basis, `${caption}; Veeam Backup & Replication is installed`], virtual };
  }
  if (windowsServer) return { suggested: 'SERVER', basis: [...basis, `operating system: ${caption}`], virtual };
  if (windows && caption) return { suggested: 'WORKSTATION', basis: [...basis, `operating system: ${caption}`], virtual };
  if (platform === 'macos' || /^mac ?os|^os x/i.test(caption)) {
    return /\bserver\b/i.test(caption) ? { suggested: 'SERVER', basis: [...basis, `operating system: ${caption}`], virtual } : { suggested: 'WORKSTATION', basis: [...basis, `operating system: ${caption || 'macOS'}`], virtual };
  }
  if (platform === 'linux' || /linux|ubuntu|debian|red hat|rhel|centos|rocky|alma|fedora|suse/i.test(caption)) {
    // A Linux caption alone says nothing about the role: the chassis decides, and without one there is no suggestion.
    if (f.chassisType && LAPTOP_DESKTOP.test(f.chassisType)) return { suggested: 'WORKSTATION', basis: [...basis, `${caption || 'Linux'} on a ${f.chassisType.toLowerCase()} chassis`], virtual };
    if (f.chassisType && SERVER_CHASSIS.test(f.chassisType)) return { suggested: 'SERVER', basis: [...basis, `${caption || 'Linux'} on a ${f.chassisType.toLowerCase()} chassis`], virtual };
    if (virtual) return { suggested: 'SERVER', basis: [...basis, `${caption || 'Linux'} with no desktop chassis`], virtual };
    return null;
  }
  return null;
}

/**
 * What an administrator is offered for a computer now classed `current`, or
 * null. Only from UNKNOWN, or towards a protected class the computer is not in
 * yet; never out of a protected class, never to the class it already has.
 */
export function offeredSuggestion(current: string, s: ClassSuggestion | null, protectedClasses: readonly string[] = PROTECTED_BY_DEFAULT): ClassSuggestion | null {
  if (!s || NEVER_SUGGESTED.includes(s.suggested) || s.suggested === current) return null;
  if (protectedClasses.includes(current)) return null;
  if (current === 'UNKNOWN') return s;
  return protectedClasses.includes(s.suggested) ? s : null;
}

/** P24's closed device_class for a computer (INTEGRATION_COORDINATION.md §12F). */
export function p24DeviceClassOf(deviceClass: string, virtual: boolean, platform: string | null): P24DeviceClass {
  const p = (platform ?? '').toLowerCase();
  if (p === 'ios' || p === 'ipados' || p === 'android') return 'mobile';
  if (virtual && deviceClass !== 'UNKNOWN') return 'virtual_machine';
  switch (deviceClass) {
    case 'WORKSTATION': return 'workstation';
    case 'SERVER': case 'DOMAIN_CONTROLLER': case 'HYPERVISOR': case 'BACKUP_SERVER': case 'RMM_HOST': return 'server';
    case 'UNKNOWN': return 'unknown';
    default: return 'other';
  }
}

/**
 * Templates and starting presets (0.109, UX P1-14; directive §20).
 *
 * Pure: no import, no clock, no request. The Templates page draws it as it
 * is. It is a map, not a mechanism:
 *
 *  - CATEGORIES is the directive's seventeen template areas, in its order,
 *    each saying honestly whether Rem0te has a template for it today, where,
 *    and if not, why. Nothing here is applied from this page: a template
 *    lives on the page that owns the setting, with that page's own preview,
 *    confirmation, approval and audit.
 *  - STARTING_PRESETS are the directive's five kinds of organisation, each a
 *    short reading list of those pages. A starting preset changes nothing.
 *
 * Neither names a capability, a role or an approval mode, so nothing here can
 * grant privilege or bypass approval (§20: "never automatically grant
 * privileged execution or bypass approval by applying a template").
 */

export type CategoryStatus = 'available' | 'not_yet' | 'no_feature';

export interface TemplateCategory {
  id: string;
  label: string;
  status: CategoryStatus;
  /** What exists (available), or what is set by hand instead (not_yet), or why there is nothing to template (no_feature). */
  text: string;
  /** The page that holds it. */
  href?: string;
  where?: string;
}

export const STATUS_LABEL: Record<CategoryStatus, string> = {
  available: 'Template available',
  not_yet: 'No template yet',
  no_feature: 'Nothing to template',
};

export const CATEGORIES: readonly TemplateCategory[] = [
  { id: 'technician-roles', label: 'Technician roles', status: 'available', href: '/settings/security/technician-access', where: 'Security → Technician access',
    text: 'Access presets: named sets of what a technician may do, chosen when they are assigned. No preset can give standing remote control or standing elevation, and unattended access is off in every one.' },
  { id: 'device-groups', label: 'Device groups', status: 'available', href: '/endpoints', where: 'Devices → Save filters as a rule group',
    text: 'Seven rule group templates (servers, workstations, not seen for a week, updates or a restart pending, an out-of-date agent, warranty ending). They fill in the list\'s filters and a name; the group belongs to the customer the list is filtered to.' },
  { id: 'workstation-monitoring', label: 'Workstation monitoring', status: 'available', href: '/settings/monitoring', where: 'Monitoring policies → Monitoring profiles',
    text: 'The Workstations profile: offline after an hour, disk, memory, a week of pending restart, disk errors, outstanding and failed updates, a silent agent.' },
  { id: 'server-monitoring', label: 'Server monitoring', status: 'available', href: '/settings/monitoring', where: 'Monitoring policies → Monitoring profiles',
    text: 'The Servers profile: offline after five minutes, system and data drives, processor, memory, pending restart, long uptime, disk errors, updates, a silent agent.' },
  { id: 'critical-monitoring', label: 'Critical infrastructure monitoring', status: 'available', href: '/settings/monitoring', where: 'Monitoring policies → Monitoring profiles',
    text: 'The Critical infrastructure profile: tighter thresholds, plus the Active Directory, DNS, DHCP and Hyper-V services where those roles are installed.' },
  { id: 'patch-policies', label: 'Patch policies', status: 'available', href: '/patching', where: 'Patching → New policy',
    text: 'Workstations and Servers templates in the policy form. They fill in classes, severities, staging and the window; they never pick devices, set a restart or create the policy.' },
  { id: 'restart-windows', label: 'Restart windows', status: 'available', href: '/businesses', where: 'A customer, group or device → Restart window',
    text: 'Nightly, weekend and the Sunday after Patch Tuesday. Each restarts only when Windows says it is needed; none sets the RustDesk exception, and a window is still approved like any other.' },
  { id: 'maintenance-windows', label: 'Maintenance windows', status: 'available', href: '/settings/monitoring', where: 'Monitoring policies → Maintenance windows',
    text: 'Planned server work, patch night and a network change: a reason, a length and the monitors held. You choose when it starts.' },
  { id: 'notifications', label: 'Notifications', status: 'available', href: '/settings/monitoring', where: 'Monitoring policies → Notifications',
    text: 'Three ways to escalate: levels of minutes and severity, each with an empty destination. Nobody is told until you name who, with a confirmed recipient for email.' },
  { id: 'alert-escalation', label: 'Alert escalation', status: 'no_feature',
    text: 'Rem0te has no escalation chain to fill in: an alert notifies its policy\'s destinations and can open a PSA ticket. Escalation belongs to the PSA when one is connected.' },
  { id: 'customer-onboarding', label: 'Customer onboarding', status: 'available', href: '/businesses', where: 'A customer → Overview',
    text: 'The onboarding checklist on every customer: site, groups, a deployment key and the first inventory, each ticked from what the server sees.' },
  { id: 'customer-offboarding', label: 'Customer offboarding', status: 'no_feature', href: '/offboarding', where: 'Offboarding (people, not customers)',
    text: 'There is no customer offboarding flow to template yet. Offboarding today is for people leaving: it removes their access.' },
  { id: 'software-deployment', label: 'Software deployment', status: 'available', href: '/automation/software', where: 'Automation → Software → winget catalog',
    text: 'Four bundles (workstation basics, meetings and chat, runtimes, technician tools) tick their packages in the winget catalog. Nothing is added until you use Add selected, which reads each one\'s installer and hash from winget-pkgs.' },
  { id: 'approved-scripts', label: 'Approved scripts', status: 'available', href: '/automation/scripts', where: 'Automation → Scripts → master catalog',
    text: 'The master catalog ships a starter set (DNS, print queue, temporary files, Group Policy, clock, disk health). Each arrives in review: your own reviewer approves it, someone at L3 or above enables it, and the approval signer still decides before anything runs.' },
  { id: 'reports', label: 'Reports', status: 'available', href: '/reports', where: 'Reports',
    text: 'Ready-made reports: Device health, patch compliance, agent coverage, alert frequency, offline time, software and warranty. Patch compliance, agent coverage, alert frequency and offline time can also be sent on a schedule.' },
  { id: 'noc-wallboards', label: 'NOC wallboards', status: 'no_feature',
    text: 'There are no wallboards yet; they are planned for a later phase (P2).' },
  { id: 'security-reporting', label: 'Security reporting', status: 'available', href: '/security', where: 'Security centre',
    text: 'The Security centre: sign-in protection, the approval signer, signed agents, containment and the audit chain on one page, from the server\'s own reads.' },
];

export interface PresetStep { text: string; href?: string; category?: string }

export interface StartingPreset {
  id: 'solo' | 'small-msp' | 'medium-msp' | 'internal-it' | 'large-msp';
  label: string;
  who: string;
  steps: PresetStep[];
}

export const STARTING_PRESETS: readonly StartingPreset[] = [
  {
    id: 'solo', label: 'Solo IT professional',
    who: 'One person looking after a handful of small offices or families.',
    steps: [
      { text: 'Work through guided setup; every optional step can be skipped.', href: '/setup' },
      { text: 'Add the Workstations monitoring profile to each customer.', href: '/settings/monitoring', category: 'workstation-monitoring' },
      { text: 'Start a patch policy from the Workstations template.', href: '/patching', category: 'patch-policies' },
      { text: 'Look at the Device health report once a month.', href: '/reports/endpoint-health', category: 'reports' },
    ],
  },
  {
    id: 'small-msp', label: 'Small MSP',
    who: 'A few technicians and a few hundred devices across many customers.',
    steps: [
      { text: 'Follow the onboarding checklist for each customer.', href: '/businesses', category: 'customer-onboarding' },
      { text: 'Make a Workstations and a Servers device group in each customer.', href: '/endpoints', category: 'device-groups' },
      { text: 'Add the matching monitoring profile to each group.', href: '/settings/monitoring', category: 'server-monitoring' },
      { text: 'Start patch policies from the Workstations and Servers templates.', href: '/patching', category: 'patch-policies' },
      { text: 'Give each technician an access preset.', href: '/settings/security/technician-access', category: 'technician-roles' },
      { text: 'Send the patch compliance and agent coverage reports on a schedule.', href: '/reports/schedules', category: 'reports' },
    ],
  },
  {
    id: 'medium-msp', label: 'Medium MSP',
    who: 'Tiered support (L1, L2, L3) and a few thousand devices.',
    steps: [
      { text: 'Everything in Small MSP.' },
      { text: 'Each technician picks the workspace for their tier (L1, L2 or L3) in their profile menu. It changes the menu only, never what they may do.' },
      { text: 'Put domain controllers and hypervisors in their own group and add the Critical infrastructure profile with a lower priority number than the servers group.', href: '/settings/monitoring', category: 'critical-monitoring' },
      { text: 'Review false positives and alert quality rules weekly.', href: '/alerts/quality' },
      { text: 'Check the Security centre weekly.', href: '/security', category: 'security-reporting' },
    ],
  },
  {
    id: 'internal-it', label: 'Internal IT department',
    who: 'One organisation, several offices, its own servers.',
    steps: [
      { text: 'Make one customer for the organisation and a site per office.', href: '/businesses', category: 'customer-onboarding' },
      { text: 'Group devices as workstations, servers and critical infrastructure, and add each group\'s monitoring profile.', href: '/settings/monitoring', category: 'workstation-monitoring' },
      { text: 'Start patch policies from the templates, then set restart windows per group.', href: '/patching', category: 'patch-policies' },
      { text: 'Check the Security centre weekly.', href: '/security', category: 'security-reporting' },
    ],
  },
  {
    id: 'large-msp', label: 'Larger MSP',
    who: 'Many technicians, several thousand devices, staff sign-in through an identity provider.',
    steps: [
      { text: 'Everything in Medium MSP.' },
      { text: 'Connect staff sign-in to your identity provider.', href: '/admin/sso' },
      { text: 'Have access presets and temporary access reviewed by someone independent.', href: '/settings/security/technician-access', category: 'technician-roles' },
      { text: 'Decide which functions ask staff to confirm it is them again.', href: '/settings' },
      { text: 'Move devices to the signed agent.', href: '/endpoints/full-agent' },
      { text: 'Size the server for the fleet you expect.', href: '/docs/server-sizing' },
    ],
  },
];

export const categoryById = (id: string): TemplateCategory | undefined => CATEGORIES.find((c) => c.id === id);

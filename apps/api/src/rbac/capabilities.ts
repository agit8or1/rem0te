import { RoleType } from '@prisma/client';

/**
 * Rem0te authorization vocabulary.
 *
 *   PLATFORM_ADMIN  →  everything, in every business
 *   BUSINESS_OWNER  →  every capability below, in their own business only
 *   BUSINESS_USER   →  exactly the capabilities the Business Owner granted
 *
 * Quick Connect is a capability, not a role. Holding `support:quick_connect`
 * is necessary but not sufficient — the platform master switch and the
 * business switch both have to be on as well (see QuickConnectService).
 */
export const CAP = {
  // Computers
  COMPUTERS_VIEW: 'computers:view',
  COMPUTERS_CONNECT: 'computers:connect',
  COMPUTERS_ADD: 'computers:add',
  COMPUTERS_REMOVE: 'computers:remove',
  COMPUTERS_EDIT: 'computers:edit',
  // Reading a managed computer's Windows event logs. Separate from
  // `computers:view` on purpose: the System and Security logs of somebody
  // else's machine are a different kind of access from a name and an online
  // dot, and plenty of people who should see the inventory should not see
  // every failed logon on it.
  COMPUTERS_EVENT_LOGS: 'computers:event_logs',
  // 0.268 (§271): revealing a device's escrowed local administrator
  // password. Separate from everything else: it is a working administrator
  // credential for the device. No preset yields it and no default grants it;
  // a Business Owner holds it as they hold every business capability.
  COMPUTERS_LOCAL_ADMIN_REVEAL: 'computers:local_admin_reveal',

  // Support
  QUICK_CONNECT: 'support:quick_connect',
  SESSIONS_VIEW: 'support:sessions_view',
  HISTORY_VIEW: 'support:history_view',
  // Session recordings (0.262, §265, the owner's decision of 2026-12-22):
  // watching and downloading the screen recordings the signed agent made
  // during remote sessions, for the computers the person can already see.
  // Its own permission because a recording shows whatever was on somebody's
  // screen. A Business Owner and the MSP (Platform Admin) hold it; a
  // Business User only when granted; no technician preset produces it.
  // Every playback and download is audited. It changes nothing: deleting a
  // recording before its retention ends is the Platform Admin's alone.
  RECORDINGS_VIEW: 'sessions:recordings:view',
  // Seeing and working the support-request queue (claim, hand off, close).
  SUPPORT_REQUESTS: 'support:requests',
  // Chat (0.34): starting a chat with the person at a computer, writing in it
  // and ending it. Reading a transcript needs only `computers:view` — it
  // belongs to the computer. Separate from `computers:connect` because a
  // message on someone's desktop under the business's name is a different
  // thing from a remote session, and not on by default for a Business User.
  CHAT_SEND: 'support:chat',
  // Tickets (0.48): "Create ticket" on an event-log entry or alert, sent to
  // the business's PSA (or the platform default). Separate from viewing:
  // a ticket leaves for another system under the business's name, with the
  // computer's name and the entry's text in it.
  TICKETS_CREATE: 'tickets:create',

  // Users
  USERS_VIEW: 'users:view',
  USERS_MANAGE: 'users:manage',

  // Audit
  AUDIT_VIEW: 'audit:view',

  // Integration (contract ticket-rmm-v1). Lets a mapped ClientSt0r technician
  // submit read-only ticket analysis for this business and read its staff-only
  // findings. It confers nothing else — no session, no command, no approval.
  TICKET_ANALYSIS: 'integration:ticket_analysis',

  // Approved actions (v0.26). Lets a person REQUEST a catalog action on a
  // computer they can reach. It never approves anything: approval belongs to
  // people on the approval signer's roster, which is not a capability and is
  // not stored in this database.
  ACTIONS_REQUEST: 'actions:request',
  // Approving Linux package updates (0.258.1, the owner's decision of
  // 2026-12-21, pm.linux-approver-capability): approve, deny, defer and
  // revoke Linux update approvals and edit a customer's approval rules. Its
  // own permission, apart from actions:request (who asks) and computers:edit,
  // so an MSP can give someone approval without device administration, and a
  // requester never approves their own (the API and the database refuse it).
  // A Business Owner holds it; a Business User does not by default; no
  // technician preset produces it, and a technician needs it on an
  // assignment covering the whole customer. It runs nothing on a device.
  PATCHING_APPROVE: 'patching:approve',

  // Monitoring (v0.29). Seeing alerts for the computers you can already see,
  // and acknowledging or resolving them. Grants nothing on the computer.
  ALERTS_VIEW: 'monitoring:alerts',
  // Setting monitors and maintenance windows for this business. Who is
  // NOTIFIED is not this capability: notification destinations are set by a
  // Business Owner (or the MSP) with fresh authentication, because pointing
  // alerts somewhere is a way to read a business's machine names out.
  MONITORING_CONFIGURE: 'monitoring:configure',

  // Script library. Writing scripts and new versions, and submitting them for
  // review; and, separately, approving or rejecting someone else's version.
  // Neither runs anything: nothing in the library can (docs/script-library.md).
  // A technician needs these on a grant covering the whole business.
  SCRIPTS_AUTHOR: 'scripts:author',
  SCRIPTS_REVIEW: 'scripts:review',
  // Enabling a script for use (0.111 Catalog): proposing an approved version
  // to the approval signer's allowlist, and revoking it. The owner's rule of
  // 2026-12-01: only L3 technicians and above enable scripts. A Business
  // Owner holds it; a Business User does not by default; of the technician
  // presets only L3 — Senior Technician produces it. It runs nothing and
  // approves nothing on the signer: two passkey approvers there (or direct
  // mode) still decide every entry. A master-catalog (global) script is
  // enabled with the platform permission of the same name instead.
  SCRIPTS_ENABLE: 'scripts:enable',

  // Mobile devices (0.80 Tablet): reading the phones and tablets an MDM
  // provider reports for this business — inventory, ownership, compliance
  // and command history. Read-only; it sends nothing to a device. Separate
  // from `computers:view` because a phone list (names, models, whose own
  // device it is) is a different disclosure from the computer inventory, and
  // the people who look after desktops are not necessarily the ones who see
  // staff phones. Off by default for a Business User; no technician preset
  // produces it, and a technician needs it on a whole-business assignment
  // (a grant naming computers cannot name a phone).
  MOBILE_VIEW: 'mobile:view',

  // Mobile devices (0.86 Lighthouse): sending one of the three lost-device
  // commands to a phone or tablet this business manages — lock, start lost
  // mode, stop lost mode (docs/own-mdm.md M4). Separate from `mobile:view`
  // because locking somebody's phone is an action on a device in a person's
  // hand, not a read. Off by default for a Business User, no technician
  // preset produces it, and a technician needs it on a whole-business
  // assignment, as for mobile:view. Never erase, wipe or retire: those are
  // M5's, behind a second person (decision 16).
  MOBILE_ACT: 'mobile:act',

  // Backups (0.81). Seeing a business's backup status: what is protected,
  // its jobs, recovery points, restore drills and RPO/RTO. Separate from
  // `computers:view` on purpose, like event logs: a business's recovery gaps
  // (what is not backed up, which restores failed) are a different kind of
  // knowledge from a computer list, and a backup asset need not be a
  // computer at all (a database, a mailbox, a file share). Read-only: it
  // starts no backup, restore or drill. A Business User sees only assets
  // linked to computers they can see; a technician, those of their grant's
  // computers (or all, on a whole-business grant).
  BACKUPS_VIEW: 'backups:view',

  // Security & Compliance Center (0.123): the Center's roll-ups, findings
  // across devices and its JSON/CSV reports, for the devices the person can
  // already see (design §3.11). Separate from `computers:view` because a
  // business's weak points (which computers have no disk encryption, which
  // firewalls are off) are a different disclosure from a computer list. Off
  // by default for a Business User, no legacy role or technician preset
  // produces it, and a technician's computers come only from a grant that
  // carries it. The per-device Security tab (0.120/0.122) keeps
  // computers:view in this release: existing routes get no new restriction.
  SECURITY_VIEW: 'security:view',

  // Security finding exceptions (0.124, sec.exceptions, design §3.3/§3.11):
  // accepting the risk of one failing security control, with a reason and an
  // expiry, for a computer, a device group or a whole customer, and ending
  // one early. It implies nothing else: listing exceptions needs
  // security:view, and a computer is reached only through the visibility
  // rule. Off by default for a Business User, no legacy role or technician
  // preset produces it; a Business Owner and a Platform Admin hold it, as
  // they hold every business capability.
  SECURITY_CONFIGURE: 'security:configure',
} as const;

/**
 * Capabilities no business can hand out (0.77 Conduit).
 *
 * A background terminal runs as SYSTEM: full control of the computer. In this
 * release a Platform Admin holds it and nobody else does, by design:
 *
 *   - they are not in ALL_BUSINESS_CAPABILITIES, so a Business Owner (whose
 *     capabilities are computed as that list) does not hold them;
 *   - sanitizeCapabilities and sanitizeTechnicianCapabilities drop them, so
 *     no Business User grant, technician assignment, preset, group or SSO
 *     mapping can carry them, and CAPABILITY_GROUPS shows no checkbox;
 *   - a Platform Admin passes every capability check.
 *
 * A Business Owner manages who in their business may connect; letting that
 * role also hand out a SYSTEM shell on every computer (to themselves or any
 * Business User) would make default-deny a setting the business can turn
 * off. Delegating these to a named person is planned, as a Platform Admin
 * grant of its own (docs/remote-terminal.md, "Planned").
 */
export const PLATFORM_CAP = {
  // A cmd or PowerShell on a Windows computer, as SYSTEM (0.77).
  COMPUTERS_TERMINAL: 'computers:terminal',
  // Sending a file to a Windows computer, and fetching one from it, as SYSTEM
  // (0.78). They are two capabilities, so one can be held without the other.
  COMPUTERS_FILES_UPLOAD: 'computers:files_upload',
  COMPUTERS_FILES_DOWNLOAD: 'computers:files_download',
} as const;

export type BusinessCapability = (typeof CAP)[keyof typeof CAP];
export type PlatformCapability = (typeof PLATFORM_CAP)[keyof typeof PLATFORM_CAP];
export type Capability = BusinessCapability | PlatformCapability;

/** Held by a Platform Admin only, never grantable (see PLATFORM_CAP). */
export const PLATFORM_ONLY_CAPABILITIES: PlatformCapability[] = Object.values(PLATFORM_CAP);

/** Every capability a business can hand out. A Business Owner holds all of them. */
export const ALL_BUSINESS_CAPABILITIES: Capability[] = Object.values(CAP);

/**
 * What a brand-new Business User starts with. Everything more
 * administrative than looking at and connecting to a computer is off until
 * the Business Owner turns it on.
 */
export const DEFAULT_BUSINESS_USER_CAPABILITIES: Capability[] = [
  CAP.COMPUTERS_VIEW,
  CAP.COMPUTERS_CONNECT,
];

/** UI grouping — drives the permission checkboxes on the Business Users screen. */
export const CAPABILITY_GROUPS: {
  group: string;
  items: { key: Capability; label: string; description: string }[];
}[] = [
  {
    group: 'Computers',
    items: [
      { key: CAP.COMPUTERS_VIEW, label: 'View devices', description: 'See the devices belonging to this customer.' },
      { key: CAP.COMPUTERS_CONNECT, label: 'Remote connect', description: 'Start a remote session to a device they can see.' },
      { key: CAP.COMPUTERS_ADD, label: 'Add devices', description: 'Create enrollment links and add new devices.' },
      { key: CAP.COMPUTERS_REMOVE, label: 'Remove/revoke devices', description: 'Archive devices and revoke their access.' },
      { key: CAP.COMPUTERS_EDIT, label: 'Rename/edit devices', description: 'Rename, tag and re-organise devices.' },
      { key: CAP.COMPUTERS_EVENT_LOGS, label: 'Read event logs', description: "Fetch Windows event log entries from a device they can see, including the Security log." },
      { key: CAP.COMPUTERS_LOCAL_ADMIN_REVEAL, label: 'Reveal local administrator passwords', description: "Reveal the escrowed password of a Windows device's managed local administrator account, for a device they can see, with a reason. Every reveal is audited and, when the customer's policy says so, the password is rotated afterwards. Not a default; no technician preset grants it." },
    ],
  },
  {
    group: 'Support',
    items: [
      { key: CAP.QUICK_CONNECT, label: 'Use Quick Connect', description: 'Connect to a one-off device using an ID and password the remote person reads out.' },
      { key: CAP.SESSIONS_VIEW, label: 'View active sessions', description: 'See sessions currently in progress.' },
      { key: CAP.HISTORY_VIEW, label: 'View session history', description: 'See past sessions for this customer.' },
      { key: CAP.RECORDINGS_VIEW, label: 'View session recordings', description: "Watch and download the screen recordings the agent made during remote sessions on devices they can see. Every playback and download is recorded in the audit log. Not a default." },
      { key: CAP.SUPPORT_REQUESTS, label: 'Handle support requests', description: 'See the support request queue, claim requests, hand them off and close them.' },
      { key: CAP.TICKETS_CREATE, label: 'Create PSA tickets', description: "Send an event-log entry or alert from a device they can see to the customer's PSA (or the MSP's) as a ticket. Event-log entries also need Read event logs." },
      { key: CAP.CHAT_SEND, label: 'Chat with the person at a device', description: "Open a chat window on a Windows device they can see, write in it and end it. The window shows the customer name and their own name. Anyone who can see the device can read its transcripts." },
    ],
  },
  {
    group: 'Users',
    items: [
      { key: CAP.USERS_VIEW, label: 'View business users', description: 'See the other people at this customer.' },
      { key: CAP.USERS_MANAGE, label: 'Manage business users', description: 'Invite, disable and remove business users, and set their permissions.' },
    ],
  },
  {
    group: 'Audit',
    items: [
      { key: CAP.AUDIT_VIEW, label: 'View customer audit log', description: "See this customer's audit history." },
    ],
  },
  {
    group: 'Integration',
    items: [
      { key: CAP.TICKET_ANALYSIS, label: 'Ticket analysis (ClientSt0r)', description: 'Submit read-only ticket analysis from ClientSt0r for this customer and read the staff-only findings, and (with Rename/edit devices) ask ClientSt0r for a device\'s AI summary from its redacted notes and sessions. Grants no remote access and no actions.' },
    ],
  },
  {
    group: 'Monitoring',
    items: [
      { key: CAP.ALERTS_VIEW, label: 'See and work alerts', description: 'See monitoring alerts for the devices they can see, and acknowledge or resolve them.' },
      { key: CAP.MONITORING_CONFIGURE, label: 'Configure monitoring', description: 'Add and change monitors and maintenance windows for this customer. Who gets notified is set by a Business Owner.' },
    ],
  },
  {
    group: 'Actions',
    items: [
      { key: CAP.ACTIONS_REQUEST, label: 'Request approved actions', description: 'Ask for a catalog action (such as starting the Print Spooler) on a device they can reach. Nothing runs until people on the approval roster approve it with their passkeys; this permission never approves.' },
      { key: CAP.PATCHING_APPROVE, label: 'Approve Linux updates', description: "Approve, deny, defer and revoke Linux package updates for this customer, and edit its Linux approval rules. Never an update they requested themselves. Runs nothing on a device. Not a default; a technician needs it on an assignment covering the whole customer." },
    ],
  },
  {
    group: 'Backups',
    items: [
      { key: CAP.BACKUPS_VIEW, label: 'See backup status', description: "See what is backed up, each job's completion, integrity check and restore test (kept apart), recovery points, restore drills and RPO/RTO, for the devices they can see. Starts nothing." },
    ],
  },
  {
    group: 'Security',
    items: [
      { key: CAP.SECURITY_VIEW, label: 'See the Security & Compliance Center', description: "See security and device health scores rolled up by customer and site, every security finding across the devices they can see, and export them as JSON or CSV. Read-only; changes nothing on a device. Not a default." },
      { key: CAP.SECURITY_CONFIGURE, label: 'Accept security risks and set security policies', description: "Accept the risk of a failing security control, with a reason and an expiry of at most a year, for a device they can see (a device group or the whole customer needs whole-customer access), and end an exception early. An excepted finding keeps its real status and is never counted as passing. Critical controls can never be excepted. With whole-customer access, also create and revise security policies and assign them (0.127); policies are audit only. Changes nothing on a device. Not a default." },
    ],
  },
  {
    group: 'Automation',
    items: [
      { key: CAP.SCRIPTS_AUTHOR, label: 'Write scripts', description: "Add scripts to this customer's library, edit them (each edit is a new version) and submit versions for review. Never approves a run." },
      { key: CAP.SCRIPTS_REVIEW, label: 'Review scripts', description: "Approve or reject someone else's script version. Never one they wrote or edited. Approving needs a fresh sign-in, and runs nothing." },
      { key: CAP.SCRIPTS_ENABLE, label: 'Enable scripts (L3 and above)', description: "Propose an approved script version to the approval signer's allowlist, so it can be run, and revoke it. Its own approvers still decide every entry. Meant for senior (L3) technicians and above." },
    ],
  },
  {
    group: 'Mobile devices',
    items: [
      { key: CAP.MOBILE_VIEW, label: 'View mobile devices', description: "See this customer's phones and tablets as its MDM provider reports them: model, OS, ownership, compliance and command history. Read-only; nothing can be sent to a device. A technician needs it on an assignment covering the whole customer." },
      { key: CAP.MOBILE_ACT, label: 'Lock mobile devices and use lost mode', description: "Lock this customer's phones and tablets, and start or stop lost mode with a message and a contact number on the lock screen. Needs View mobile devices too. Lost mode only on a supervised iPhone or iPad, or a company-owned Android device. Never erases or wipes anything. A technician needs it on an assignment covering the whole customer." },
    ],
  },
];

/**
 * Legacy role → capability translation, applied by migration 0009 and by the
 * runtime fallback below for any membership that predates it.
 *
 * Least privilege is the rule: an old Read Only user must NOT come out of the
 * migration able to start a remote session, and an old Billing Admin — who
 * never had `endpoints:read` — gets no computer capabilities at all.
 */
export const LEGACY_ROLE_CAPABILITIES: Partial<Record<RoleType, Capability[]>> = {
  TECHNICIAN: [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_CONNECT, CAP.SESSIONS_VIEW, CAP.HISTORY_VIEW],
  BILLING_ADMIN: [CAP.USERS_VIEW, CAP.AUDIT_VIEW],
  READ_ONLY: [CAP.COMPUTERS_VIEW, CAP.SESSIONS_VIEW, CAP.HISTORY_VIEW, CAP.AUDIT_VIEW],
  CUSTOMER: [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_CONNECT, CAP.SESSIONS_VIEW, CAP.HISTORY_VIEW],
};

/** Legacy role types that migration 0009 folds into BUSINESS_OWNER. */
export const LEGACY_OWNER_ROLES: RoleType[] = [RoleType.TENANT_OWNER, RoleType.TENANT_ADMIN];

export function isOwnerRole(roleType: RoleType | null | undefined): boolean {
  if (!roleType) return false;
  return roleType === RoleType.BUSINESS_OWNER || LEGACY_OWNER_ROLES.includes(roleType);
}

/**
 * What a technician assignment may grant inside a customer business.
 *
 * Everything except `users:manage`: administering who in the customer's own
 * business has access is the customer's job (and Business Owner's), and an
 * MSP technician who could edit the business's users could also hand
 * themselves — or anyone in that business — access the assignment never gave.
 */
export const TECHNICIAN_ASSIGNABLE_CAPABILITIES: Capability[] =
  ALL_BUSINESS_CAPABILITIES.filter((c) => c !== CAP.USERS_MANAGE);

export function sanitizeTechnicianCapabilities(input: unknown): Capability[] {
  const allowed = new Set<string>(TECHNICIAN_ASSIGNABLE_CAPABILITIES);
  return sanitizeCapabilities(input).filter((c) => allowed.has(c));
}

/** Reject anything that is not a known capability before it reaches the database. */
export function sanitizeCapabilities(input: unknown): Capability[] {
  if (!Array.isArray(input)) return [];
  const allowed = new Set<string>(ALL_BUSINESS_CAPABILITIES);
  const out = new Set<Capability>();
  for (const raw of input) {
    if (typeof raw === 'string' && allowed.has(raw)) out.add(raw as Capability);
  }
  return [...out];
}

/**
 * The authoritative capability set for an actor.
 *
 * Platform Admin and Business Owner are computed, never stored — so revoking
 * a capability can never leave a stale grant behind on an owner's row.
 */
export function effectiveCapabilities(actor: {
  isPlatformAdmin?: boolean;
  roleType?: RoleType | null;
  capabilities?: string[] | null;
}): Capability[] {
  if (actor.isPlatformAdmin) return [...ALL_BUSINESS_CAPABILITIES, ...PLATFORM_ONLY_CAPABILITIES];
  // Never the platform-only ones (0.77): see PLATFORM_CAP.
  if (isOwnerRole(actor.roleType)) return ALL_BUSINESS_CAPABILITIES;

  const stored = sanitizeCapabilities(actor.capabilities);
  if (stored.length > 0) return stored;

  // Fallback for a membership that has not been through migration 0009 —
  // translate on read rather than silently granting nothing.
  return actor.roleType ? (LEGACY_ROLE_CAPABILITIES[actor.roleType] ?? []) : [];
}

export function hasCapability(
  actor: { isPlatformAdmin?: boolean; roleType?: RoleType | null; capabilities?: string[] | null },
  capability: Capability,
): boolean {
  if (actor.isPlatformAdmin) return true;
  return effectiveCapabilities(actor).includes(capability);
}

/** Human-facing name for the three levels. Used by the API and the UI alike. */
export function accessLevelLabel(actor: {
  isPlatformAdmin?: boolean;
  roleType?: RoleType | null;
}): 'Platform Admin' | 'Business Owner' | 'Business User' {
  if (actor.isPlatformAdmin) return 'Platform Admin';
  if (isOwnerRole(actor.roleType)) return 'Business Owner';
  return 'Business User';
}

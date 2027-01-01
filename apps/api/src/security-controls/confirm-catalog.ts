/**
 * The "confirm it is you" catalog (0.49). One list of every function that
 * asks a signed-in person to confirm it is them again (the step-up dialog:
 * password, authenticator code or passkey) before it goes ahead.
 *
 * This file is the one copy. The API decides with it (review.ts
 * `confirmRequired`, `assertFresh`, `StepUpService.assert`), and the console
 * reads it from `GET /security/confirm-policy` — the web holds no list of its
 * own, only the keys it words its prompts by, and §62 checks each of those is
 * here.
 *
 * Each step-up site in the API names exactly one key. A Platform Admin sets
 * each configurable key to `ask` or `off` under Settings → Confirm it is you
 * (ConfirmPolicy rows, migration 0071). A key with no row takes its `default`
 * here.
 *
 * 0.64, at the owner's request ("2fa is still enabled on all features, turn
 * off by default, just on login"): every key defaults to `off`, so a fresh
 * install asks only at sign-in (with its MFA). This reverses 0.49's "every
 * key defaults to ask". It does not touch the fail-closed rules: an unknown
 * key, an always-ask key, or a policy not yet read from the database still
 * asks, and a row saying `ask` still asks.
 *
 * 0.77, again at the owner's request: one key, `terminal.open`, defaults to
 * `ask` — a terminal runs as SYSTEM. Every other key still defaults to `off`.
 *
 * 0.188, again at the owner's request (R05, 2026-12-10): a second key,
 * `policy.neverexpire`, defaults to `ask` — making a signed policy that never
 * expires is an exception, and so is recording that one was reviewed. Like
 * `terminal.open` it stays relaxable through `confirm.relax`.
 *
 * 0.270, again at the owner's request (2026-12-23): a third, `network.allowlist`,
 * defaults to `ask` — widening the server probe allowlist lets network monitors
 * reach internal addresses. Relaxable through `confirm.relax` like the others.
 *
 * 0.297, again at the owner's request (2026-12-24): a fifth,
 * `connect.killswitch.release`, defaults to `ask` — releasing the Agit8or
 * Connect kill switch lets traffic flow again; engaging it never asks.
 *
 * 0.322, the owner's decision of 2026-12-30: four more ask by default on a new
 * installation — `credential.reveal` (revealing a device password),
 * `apikey.create`, `monitoring.eventcollect` and `temporary.activate`
 * (activating a temporary technician grant; split from `temporary.access`,
 * which keeps deciding a request and stays `off`). An installation upgraded
 * to 0.322 keeps its effective behaviour: migration 0400 writes an explicit
 * row with the value each of the four had (`off` unless a row said
 * otherwise) wherever the installation already had users (§340).
 *
 * ALWAYS_ASK is not configurable and never shown as a toggle: changing your
 * own password, authenticator or passkeys, the step-up itself, a
 * protected-device exception's passkey, and turning a confirmation off here.
 * Nothing in ConfirmPolicyService accepts one of those keys.
 *
 * Plain data: no imports, so nothing else is pulled in with it.
 */

export const CONFIRM_GROUPS = [
  'Software',
  'Patching & updates',
  'Approved actions & scripts',
  'Agents',
  'Devices & enrolment',
  'Monitoring & notifications',
  'Reports & email',
  'Integrations',
  'Security & access',
] as const;
export type ConfirmGroup = (typeof CONFIRM_GROUPS)[number];

export type ConfirmValue = 'ask' | 'off';

export interface ConfirmFunction {
  key: string;
  group: ConfirmGroup;
  label: string;
  /** One line: what it does and why it asked. */
  description: string;
  /** The step-up dialog's "To …, confirm your identity". */
  prompt: string;
  default: ConfirmValue;
}

export const CONFIRM_CATALOG = [
  // ── Software ────────────────────────────────────────────────────────────
  { key: 'software.catalog', group: 'Software', label: 'Software catalog changes', default: 'off',
    prompt: 'change a software catalog',
    description: 'Adding, editing or archiving a catalog entry, including one-click and bulk adds from winget.' },

  // ── Patching & updates ──────────────────────────────────────────────────
  { key: 'patching.policy', group: 'Patching & updates', label: 'Patch policies', default: 'off',
    prompt: 'create or revoke a patch policy',
    description: 'Creating or revoking a patch policy, which decides what installs ring by ring.' },
  { key: 'patching.override', group: 'Patching & updates', label: "A device's patch policy", default: 'off',
    prompt: "change which patch policy a device follows",
    description: "Setting one device to inherit its customer's company-wide policy, to be excluded, or to use another policy (0.50)." },
  { key: 'updates.schedule', group: 'Patching & updates', label: 'Automatic client updates', default: 'off',
    prompt: 'turn on automatic client updates',
    description: 'Turning on scheduled RustDesk client updates, or removing a site or group policy that could hand devices to one.' },
  // 0.252 (§253): uninstalling an installed update through an approved action.
  // Off by default (the owner's 0.64 "just on login"); two approvers sign it
  // on the signer either way, and it is never requested in direct mode.
  { key: 'update.uninstall', group: 'Patching & updates', label: 'Uninstalling an installed update', default: 'off',
    prompt: 'ask for an installed update to be uninstalled from this device',
    description: 'Requesting the approved action that uninstalls one installed Windows update (by KB) from a device, where Windows allows it (0.252). Two approvers still sign it.' },

  // ── Approved actions & scripts ──────────────────────────────────────────
  { key: 'actions.direct', group: 'Approved actions & scripts', label: 'Direct-mode requests', default: 'off',
    prompt: 'request a direct-mode action',
    description: 'In direct mode, a request is signed at once: device actions, patch and software rings, services, processes and script runs.' },
  { key: 'scripts.direct', group: 'Approved actions & scripts', label: 'Direct-mode script proposals', default: 'off',
    prompt: "add a script to the approval signer's allowlist",
    description: "In direct mode, proposing a script adds it to the approval signer's allowlist at once." },
  { key: 'automation.policy', group: 'Approved actions & scripts', label: 'Automation schedules', default: 'off',
    prompt: 'create, resume or revoke an automation schedule',
    description: 'Proposing a recurring script run or software install (0.58), resuming a paused one, or revoking one. Pausing never asks.' },
  { key: 'restart.window', group: 'Approved actions & scripts', label: 'Restart windows', default: 'off',
    prompt: 'set a restart window',
    description: 'Setting or changing a restart window on a customer, device group or device (0.60), or removing one so a device inherits another. Setting "no automatic restarts", and removing a customer\'s window, never ask.' },
  // 0.188 (§178): the never-expire exception. Asks by default (the owner's decision).
  { key: 'policy.neverexpire', group: 'Approved actions & scripts', label: 'Policies that never expire', default: 'ask',
    prompt: 'make a signed policy that never expires',
    description: 'Choosing "never expires" for a patch policy, company-wide policy, automation schedule or restart window (otherwise it expires after 90 days), or recording that such a policy was reviewed (0.188). On by default.' },
  { key: 'patching.blackout', group: 'Approved actions & scripts', label: 'Ending a blackout window', default: 'off',
    prompt: 'end a blackout window early',
    description: 'Ending a blackout window early, or cancelling one that has not started (0.117), so the updates, restarts and deployments it held go ahead. Setting a blackout never asks.' },
  { key: 'patching.kbhold', group: 'Approved actions & scripts', label: 'Setting a KB hold', default: 'off',
    prompt: 'hold a Windows update (KB) on devices',
    description: 'Setting a KB hold (0.169): a Windows update, by KB number, is not installed on a device, group, site or customer until the hold expires. Ending a hold early never asks.' },

  // ── Agents ──────────────────────────────────────────────────────────────
  { key: 'agent.migrate', group: 'Agents', label: 'Upgrade to the full agent', default: 'off',
    prompt: 'upgrade devices to the signed agent',
    description: 'Upgrading a device, or a selection, to the full (signed) agent: runs a portal-served script on each once.' },
  { key: 'agent.autoupdate.computer', group: 'Agents', label: 'Automatic agent updates: one device', default: 'off',
    prompt: "turn on one device's automatic agent updates",
    description: "Turning a device's automatic agent updates On, or back to Inherit. Off never asks." },
  { key: 'agent.autoupdate.business', group: 'Agents', label: 'Automatic agent updates: one customer', default: 'off',
    prompt: "turn on a customer's automatic agent updates",
    description: "Turning a customer's automatic agent updates on or to a window. Off never asks." },
  { key: 'agent.autoupdate', group: 'Agents', label: 'Automatic agent updates: whole fleet', default: 'off',
    prompt: 'change automatic agent updates for the whole fleet',
    description: 'Changing the fleet-wide automatic agent update settings (Patching → Client updates).' },
  { key: 'agent.automigrate', group: 'Agents', label: 'Automatic migration', default: 'off',
    prompt: 'widen, resume or restart the automatic migration',
    description: 'Turning on the automatic migration to the signed agent, shortening its soak, or resuming or restarting it.' },
  // 0.250 (§251): removing the agent from a device through an approved action.
  // Off by default like every key but terminal.open and policy.neverexpire
  // (the owner's 0.64 "just on login"); whether it should ask by default is
  // the owner's decision. Two approvers sign it on the signer either way.
  { key: 'agent.remove', group: 'Agents', label: 'Removing the agent from a device', default: 'off',
    prompt: 'ask for the agent to be removed from this device',
    description: 'Requesting the approved action that removes the signed agent from a Windows device. Two approvers still sign it; once it runs nothing in the console reaches the device (0.250).' },

  // ── Devices & enrolment ─────────────────────────────────────────────────
  { key: 'enrollment.create', group: 'Devices & enrolment', label: 'Install links', default: 'off',
    prompt: 'make an install link',
    description: 'Making an install link or command: an enrolment token adds a device to a customer.' },
  // 0.241 (§237): a single-use link that lets a person with no agent ask for an attended session.
  { key: 'support.invitation', group: 'Devices & enrolment', label: 'Support invitations', default: 'off',
    prompt: 'make a support invitation',
    description: 'Making a single-use, expiring support invitation (0.241): a link a person with no Rem0te agent opens to send you the RustDesk ID for an attended session. Revoking one never asks.' },
  // 0.322 (§340, the owner's decision of 2026-12-30): asks by default on a new installation.
  { key: 'credential.reveal', group: 'Devices & enrolment', label: 'Device passwords', default: 'ask',
    prompt: 'reveal a device password',
    description: "Revealing a device's stored RustDesk password, or connecting with it." },
  // 0.162 (§153): the remote access policy and bulk rotation.
  { key: 'remote.fallback', group: 'Devices & enrolment', label: 'Permanent password fallback', default: 'off',
    prompt: 'allow the permanent password',
    description: 'Allowing the permanent RustDesk password to be handed out on the server, a customer or a site, or removing a policy that did not allow it (0.162); and letting a handed-out password live longer: turning rotate-after-use off, or a longer hold (0.194). Not allowing it, removing a policy that allowed it, or rotating sooner never asks.' },
  { key: 'credential.rotate', group: 'Devices & enrolment', label: 'Rotating disclosed passwords', default: 'off',
    prompt: 'rotate previously disclosed passwords',
    description: 'Staging a new RustDesk password, in one request, on every device whose permanent password was handed out since its last acknowledged rotation (0.162). Rotating one device from its own page never asks.' },
  // 0.222 (§217): the attestation that clears an unrotatable credential rotation alert.
  { key: 'credential.attest', group: 'Devices & enrolment', label: 'Attesting a password changed on the device', default: 'off',
    prompt: 'attest that the password was changed on the device',
    description: 'Recording on an offboarding case that a Linux, macOS or Managed Secure Access device\'s permanent password, which the server cannot rotate, was changed on the device after access was revoked (0.222). It clears the Credential rotation alert and is audited under your name.' },
  { key: 'msa.grant', group: 'Devices & enrolment', label: 'Managed Secure Access test grants', default: 'off',
    prompt: 'issue a test session grant',
    description: 'Issuing a Managed Secure Access test grant to a device, or making the grant key (Platform Admin; only while the server runs with MSA_GRANTS=on, which is off by default).' },
  // 0.72: Managed Secure Access build step 4.
  { key: 'msa.cutover', group: 'Devices & enrolment', label: 'Managed Secure Access cutover', default: 'off',
    prompt: 'move a device into Managed Secure Access',
    description: 'Moving one device from Legacy into Managed Secure Access, or confirming it verified after a managed test session (Platform Admin; only with MSA_GRANTS=on). Rolling back never asks.' },
  { key: 'msa.reveal', group: 'Devices & enrolment', label: 'Managed test session password', default: 'off',
    prompt: 'see the one-time password',
    description: "Showing a managed test grant's one-time RustDesk password, once (Platform Admin; only with MSA_GRANTS=on)." },
  // 0.57: discovery and adoption.
  { key: 'devices.adopt', group: 'Devices & enrolment', label: 'Adopting unassigned devices', default: 'off',
    prompt: 'assign or forget unassigned devices',
    description: 'Assigning devices from the unassigned pool to a customer and site, or forgetting them.' },
  { key: 'deployment.keys', group: 'Devices & enrolment', label: 'Deployment keys', default: 'off',
    prompt: 'create a deployment key',
    description: 'Creating a multi-use deployment key for GPO, Intune, RMM or script rollout. Revoking never asks.' },
  { key: 'adoption.mappings', group: 'Devices & enrolment', label: 'Assignment rules', default: 'off',
    prompt: 'add an assignment rule',
    description: 'Adding a rule that suggests a customer and site for unassigned devices. Removing one never asks.' },
  // 0.77 Conduit: the background terminal. The one key that defaults to
  // `ask` (the owner, 2026-11-21: "maybe 2fa for dos/powershell"). A
  // Platform Admin can still set it `off` through the ordinary path, which
  // itself asks (confirm.relax). Ending a session never asks.
  { key: 'terminal.open', group: 'Devices & enrolment', label: 'Opening a terminal', default: 'ask',
    prompt: 'open a terminal on this device',
    description: 'Opening a background cmd or PowerShell on a Windows device. It runs as SYSTEM: full control of the device (0.77). On by default.' },
  // 0.78: sending a file to, or fetching one from, a Windows computer. Off by
  // default like every key but terminal.open. Cancelling never asks.
  { key: 'files.transfer', group: 'Devices & enrolment', label: 'Transferring a file', default: 'off',
    prompt: 'transfer a file to or from this device',
    description: 'Sending a file to a Windows device, or fetching one from it. The agent reads and writes as SYSTEM (0.78).' },
  // 0.267 (§270): setting removable-storage access (block, read-only, allow,
  // or a restore) through the approved action. Off by default (the owner's
  // 0.64 "just on login"); two approvers sign it on the signer either way, and
  // it is never requested in direct mode.
  { key: 'storage.removable', group: 'Devices & enrolment', label: 'Changing removable-storage access', default: 'off',
    prompt: 'ask for removable-storage access to be changed on this device',
    description: 'Requesting the approved action that blocks, makes read-only, allows or restores removable storage (USB drives and the other classes chosen) on a Windows device (0.267). Two approvers still sign it.' },
  // 0.268 (§271): local administrator passwords. Both off by default (the
  // owner's 0.64 "just on login"); the owner accepted on 2026-12-22 that
  // the reveal's prompt stays off by default (0.268 changelog). A reveal always needs computers:local_admin_reveal, a
  // session that satisfied MFA when the person has MFA, a reason and is
  // rate-limited and audited, whatever this says.
  { key: 'localadmin.reveal', group: 'Devices & enrolment', label: 'Revealing a local administrator password', default: 'off',
    prompt: 'reveal this device\'s local administrator password',
    description: 'Revealing the escrowed password of a Windows device\'s managed local administrator account (0.268). It needs the Reveal local administrator passwords permission and a reason, is audited, and schedules a rotation when the customer\'s policy says so.' },
  { key: 'localadmin.manage', group: 'Devices & enrolment', label: 'Local administrator password policy and rotation', default: 'off',
    prompt: 'change local administrator password management',
    description: 'Changing a customer\'s local administrator password policy, or asking for a device\'s password to be rotated now (0.268). Two approvers still sign every rotation.' },

  // ── Monitoring & notifications ──────────────────────────────────────────
  { key: 'monitoring.notify', group: 'Monitoring & notifications', label: 'Who is notified', default: 'off',
    prompt: 'change who is notified',
    description: 'Changing a notification policy: where alert text, including computer names, is sent.' },
  // 0.270 (§273): the private and loopback ranges the server's network monitors may reach. Asks by default (the owner's decision, 2026-12-23).
  { key: 'network.allowlist', group: 'Monitoring & notifications', label: 'Server probe allowlist', default: 'ask',
    prompt: 'change which private networks the server may probe',
    description: 'Changing the private and loopback ranges the server\'s network monitors may reach (0.270): widening it lets a customer\'s monitors point the server at internal addresses. Platform Admin only. On by default.' },
  { key: 'monitoring.autoticket', group: 'Monitoring & notifications', label: 'Automatic tickets from alerts', default: 'off',
    prompt: 'change which alerts open tickets',
    description: 'Changing or removing the rule that opens a PSA ticket when an alert opens: tickets carry the alert and the computer name.' },
  { key: 'monitoring.qualityrule', group: 'Monitoring & notifications', label: 'Approving alert quality rules', default: 'off',
    prompt: 'approve an alert quality rule',
    description: 'Approving a rule that suppresses, downgrades or holds back matching alerts. Rejecting or rolling one back never asks.' },
  // 0.321 (§338; the owner's decision of 2026-12-29): changing a customer's event log collection policy; reading
  // the policy never asks. 0.322 (§340, the owner's decision of 2026-12-30): asks by default on a new installation.
  { key: 'monitoring.eventcollect', group: 'Monitoring & notifications', label: 'Event log collection', default: 'ask',
    prompt: 'change which event logs are collected',
    description: 'Changing a customer\'s event log collection policy (0.316): which Windows event logs and levels its devices send to Rem0te and keep, including the Security log. Reading the policy never asks.' },

  // ── Reports & email ─────────────────────────────────────────────────────
  { key: 'email.relay', group: 'Reports & email', label: 'Email relay', default: 'off',
    prompt: 'change the email relay',
    description: 'Saving the SMTP relay that every alert email and report goes through.' },
  { key: 'email.recipients', group: 'Reports & email', label: 'Email recipients', default: 'off',
    prompt: 'change email recipients',
    description: 'Adding or removing a confirmed email recipient, or resending its confirmation link.' },
  { key: 'reports.schedule', group: 'Reports & email', label: 'Scheduled reports', default: 'off',
    prompt: 'create or change a scheduled report',
    description: 'Creating or changing a scheduled report: who receives an export of devices by email.' },

  // ── Integrations ────────────────────────────────────────────────────────
  { key: 'ai.settings', group: 'Integrations', label: 'AI provider', default: 'off',
    prompt: 'change the AI provider or its key',
    description: 'Changing the AI provider, its key or base URL.' },
  { key: 'ai.installdetect', group: 'Integrations', label: 'Install detection', default: 'off',
    prompt: 'switch install detection on',
    description: 'Switching on install detection: suggestions from known installer and software signatures in the process lists and inventory Rem0te already collects. Nothing is run or removed.' },
  { key: 'psa.connector', group: 'Integrations', label: 'PSA / ticketing connectors', default: 'off',
    prompt: 'change where tickets are sent',
    description: 'Changing or removing a ticketing connector: where tickets, with device details, are sent.' },
  { key: 'warranty.settings', group: 'Integrations', label: 'Warranty lookups', default: 'off',
    prompt: 'change a warranty lookup or its credential',
    description: 'Switching a vendor warranty lookup on or off, or changing its credential: serial numbers are sent to that vendor.' },
  { key: 'backup.connection', group: 'Integrations', label: 'Backup providers', default: 'off',
    prompt: 'connect a backup provider',
    description: 'Connecting a backup provider to a customer (0.81): creating a St0r push token, or a connection Rem0te reads. Its reports then become that customer\'s backup status and alerts.' },
  { key: 'mdm.setup', group: 'Integrations', label: 'Mobile device management setup', default: 'off',
    prompt: 'change mobile device management setup',
    description: 'Administration → Mobile device setup (0.83): generating the Apple push key, uploading the MDM vendor certificate, signing the push request, installing or replacing the push certificate, the Google service-account key, and the setup checklist; from 0.85 also the Android connection test, the recorded device quota, starting an Android enterprise sign-up for a customer and applying its default policy. Deleting a credential never asks.' },
  { key: 'mdm.enroll', group: 'Integrations', label: 'Mobile enrollment links and tokens', default: 'off',
    prompt: 'create a mobile enrollment link or token',
    description: 'Creating a one-time Apple enrollment link (0.84) or Android enrollment token (0.85) for a customer: whoever uses it can put one phone or tablet under that customer\'s management. Revoking a link never asks.' },
  { key: 'mdm.act', group: 'Integrations', label: 'Mobile device lock and lost mode', default: 'off',
    prompt: 'lock a mobile device or change its lost mode',
    description: 'Sending a lost-device command to a phone or tablet (0.86): lock it, or start or stop lost mode with a message and contact number on its lock screen. Never erases anything.' },
  { key: 'connect.pair', group: 'Integrations', label: 'Agit8or Connect pairing', default: 'ask',
    prompt: 'pair or approve a connected application',
    description: 'Pairing this server with another application over Agit8or Connect (0.271): entering a pairing code, starting or authorising Quick Connect, creating an invitation code, and approving what a connection may do. The protocol asks for a fresh sign-in at pairing, so it asks by default; it is relaxable through confirm.relax like terminal.open. Testing, pausing, resuming, rotating keys, disconnecting and revoking never ask.' },
  // 0.297 (§304, the owner's decision of 2026-12-24): releasing the Agit8or
  // Connect kill switch lets every connection send and receive again, so it
  // asks by default. Engaging it never asks: stopping traffic is fail-safe.
  { key: 'connect.killswitch.release', group: 'Integrations', label: 'Releasing the Agit8or Connect kill switch', default: 'ask',
    prompt: 'release the Agit8or Connect kill switch',
    description: 'Releasing the Agit8or Connect kill switch (0.297), which lets every connection of this organisation send and receive again and the changes queued meanwhile go out. It asks by default; it is relaxable through confirm.relax like terminal.open. Engaging the kill switch never asks.' },
  // 0.322 (§340, the owner's decision of 2026-12-30): asks by default on a new installation.
  { key: 'apikey.create', group: 'Integrations', label: 'API keys', default: 'ask',
    prompt: 'create an API key',
    description: 'Creating an API key: a key keeps working after you sign out.' },

  // ── Security & access ───────────────────────────────────────────────────
  { key: 'containment.lift', group: 'Security & access', label: 'Lifting a containment pause', default: 'off',
    prompt: 'lift a containment pause',
    description: 'Lifting a pause on remote access, actions, updates or notifications. Setting one never asks.' },
  { key: 'temporary.access', group: 'Security & access', label: 'Deciding temporary access', default: 'off',
    prompt: 'decide a temporary access request',
    description: 'Approving or rejecting a temporary access request. Until 0.322 this key also covered activating one; that is temporary.activate now.' },
  // 0.322 (§340, the owner's decision of 2026-12-30): activating an approved temporary technician grant, split
  // from temporary.access and asking by default on a new installation. A protected-device exception always
  // needs a passkey, whatever this says.
  { key: 'temporary.activate', group: 'Security & access', label: 'Activating temporary access', default: 'ask',
    prompt: 'activate temporary access',
    description: 'Activating your own approved temporary access grant (control or elevation on one device, for its approved minutes). A protected-device exception always needs a passkey. Asks by default from 0.322.' },
  { key: 'security.controls', group: 'Security & access', label: 'Security controls', default: 'off',
    prompt: 'change security controls',
    description: 'Presets, access policies, device classes, technician devices, maintenance exceptions and alert suppressions.' },
  { key: 'security.trust', group: 'Security & access', label: 'Trust changes', default: 'off',
    prompt: 'decide a trust change',
    description: 'Approving or rejecting a requested trust change.' },
  { key: 'chat.recording', group: 'Security & access', label: 'Chat recording', default: 'off',
    prompt: 'change whether chats are recorded',
    description: 'Changing whether chats are recorded, for a customer or the platform.' },
  { key: 'update.trust', group: 'Security & access', label: 'Update trust', default: 'off',
    prompt: 'change how agent updates are trusted',
    description: 'Changing the update-trust mode (signed only, or legacy portal migration).' },
  { key: 'scripts.review', group: 'Security & access', label: 'Approving a script', default: 'off',
    prompt: 'approve a script version',
    description: 'Approving a script version in the library. Rejecting never asks.' },
  { key: 'permissions.change', group: 'Security & access', label: 'Permissions, roles and other people\'s sign-in', default: 'off',
    prompt: 'change permissions or another person\'s sign-in',
    description: "Changing a business user's capabilities or role, offboarding someone, or resetting another person's password, two-factor or access, or changing their email." },
  { key: 'technicians.manage', group: 'Security & access', label: 'Technician access', default: 'off',
    prompt: 'manage technician access',
    description: 'Technician assignments, groups and platform permissions, and integration mappings.' },
  { key: 'sso.configure', group: 'Security & access', label: 'Single sign-on', default: 'off',
    prompt: 'change single sign-on settings',
    description: 'Configuring an OIDC provider, or linking and unlinking an account (including confirming a suggested link).' },
  { key: 'sso.enforce', group: 'Security & access', label: 'Requiring single sign-on', default: 'off',
    prompt: 'require single sign-on',
    description: "Setting a customer's (or staff) sign-in mode to required, which refuses password and passkey sign-in for linked accounts. Lowering it never asks." },
  { key: 'breakglass.manage', group: 'Security & access', label: 'Break-glass accounts', default: 'off',
    prompt: 'change a break-glass account',
    description: 'Marking a Platform Admin as a break-glass account (exempt from required single sign-on), or clearing it.' },
  { key: 'platform.configure', group: 'Security & access', label: 'Public address', default: 'off',
    prompt: "change the server's public address",
    description: "Changing the server's public address, which every agent and link is built from." },
  { key: 'server.security', group: 'Security & access', label: 'Server security changes', default: 'off',
    prompt: 'change this server from Security → Server security',
    description: 'Banning or unbanning an address, the fail2ban never-ban list and jail settings, installing fail2ban, and running OS updates on this server (0.74); accepting a finding as a risk, which hides its warning (0.75.1). Re-opening one never asks.' },
  { key: 'login.lockout', group: 'Security & access', label: 'Sign-in lockout policy', default: 'off',
    prompt: 'weaken the sign-in lockout policy',
    description: 'Allowing more failed sign-ins before an account locks, a shorter lockout, or turning the lockout off. Tightening it never asks (0.74).' },
  { key: 'security.exception', group: 'Security & access', label: 'Security finding exceptions', default: 'off',
    prompt: 'accept the risk of a failing security control',
    description: 'Granting an exception for a failing security control on a device, a device group or a whole customer (0.124), so it stops counting against the posture score until it expires. Ending one early never asks.' },
  { key: 'security.feeds', group: 'Security & access', label: 'Vulnerability feeds', default: 'off',
    prompt: 'switch on a vulnerability feed',
    description: 'Switching on the CISA KEV, FIRST EPSS, NVD or Microsoft Security Update Guide feed (0.125, 0.143), which makes this server fetch it every day (EPSS and the NVD are sent the CVE ids your computers reported). Switching a feed off never asks.' },
  { key: 'security.appfeed', group: 'Security & access', label: 'Third-party application feed', default: 'off',
    prompt: 'switch on the third-party application feed',
    description: 'Switching on the NVD third-party application feed (0.148), which makes this server send the NVD the vendor, product and version it guessed for each third-party program your computers reported (never a computer or customer), so it can list possible CVEs for them. Switching it off never asks.' },
  { key: 'security.osvfeed', group: 'Security & access', label: 'Distribution advisory feed', default: 'off',
    prompt: 'switch on the distribution advisory feed',
    description: 'Switching on the OSV.dev distribution advisory feed (0.157), which makes this server send OSV.dev the release, name and full version of each Debian, Ubuntu, AlmaLinux or Rocky Linux package behind a third-party possible match (never a computer or customer), so a fix the distribution backported withdraws the match. Switching it off never asks.' },
  { key: 'security.nvdkey', group: 'Security & access', label: 'NVD API key', default: 'off',
    prompt: 'save an NVD API key',
    description: 'Saving or replacing the NVD API key (0.147), which this server then sends to the NVD with every CVSS request so it may ask about ten times as fast. The key is sealed and never shown again. Clearing it never asks.' },
  { key: 'vulnerability.exception', group: 'Security & access', label: 'Vulnerability exceptions', default: 'off',
    prompt: 'accept the risk of a vulnerability',
    description: 'Granting an exception for one CVE on a device, a device group or a whole customer (0.143), so it is shown as an accepted risk until it expires. It is still counted as exposed. Ending one early never asks.' },
  { key: 'security.policy', group: 'Security & access', label: 'Security policies', default: 'off',
    prompt: 'change a security policy',
    description: 'Creating a security policy, saving a new revision of one, or assigning or excluding one (0.127), which changes what devices are judged against. Policies are audit only: nothing changes on a device. Removing an assignment never asks.' },
  // 0.269 (§272): application control. Off by default (the owner's 0.64 "just
  // on login"); the apply and enforce plans are signed by two approvers on the
  // signer either way, and never requested in direct mode.
  { key: 'appcontrol.rules', group: 'Security & access', label: 'Application-control rules', default: 'off',
    prompt: 'change the application-control rule set',
    description: 'Changing a customer\'s application-control rule set: its collections, audit period and rules (0.269). A rule reaches a device only through an approved apply.' },
  { key: 'appcontrol.apply', group: 'Security & access', label: 'Applying application control', default: 'off',
    prompt: 'ask for application control to be applied in audit mode on this device',
    description: 'Requesting the approved action that applies the customer\'s AppLocker rule set in audit mode on a Windows device, or returns it to audit mode (0.269). Two approvers still sign it.' },
  { key: 'appcontrol.enforce', group: 'Security & access', label: 'Enforcing application control', default: 'off',
    prompt: 'ask for application control to be enforced on this device',
    description: 'Recording the review of a device\'s would-have-been-blocked events, and requesting the approved action that enforces application control on it (0.269). Two approvers still sign it.' },
  { key: 'security.webhook', group: 'Security & access', label: 'Security webhooks', default: 'off',
    prompt: 'change a security webhook',
    description: 'Creating a security webhook, or changing its address, signing secret, events or label, or switching it back on (0.132), which decides where this server sends a business\'s security events. Switching one off, deleting one and sending a test never ask.' },
  { key: 'security.weights', group: 'Security & access', label: 'Security score weights', default: 'off',
    prompt: 'change a customer\'s security score weights',
    description: 'Changing how much each category counts in a customer\'s security posture score, lowering the cap a failed critical control applies, or putting the defaults back (0.141). Past daily scores keep the weights they were computed with.' },
] as const satisfies readonly ConfirmFunction[];

export type ConfirmKey = (typeof CONFIRM_CATALOG)[number]['key'];
export const CONFIRM_KEYS: readonly ConfirmKey[] = CONFIRM_CATALOG.map((f) => f.key);

/**
 * Always asks, whatever the policy. Not configurable, not shown as a toggle,
 * refused by PUT /security/confirm-policy. Password and authenticator changes
 * ask for the current password or code in their own forms; the rest go
 * through the step-up.
 */
export const ALWAYS_ASK = [
  { key: 'passkey.manage', label: 'Adding or removing your passkeys' },
  { key: 'fresh.auth.passkey', label: 'Activating a protected-device exception (a passkey only)' },
  { key: 'confirm.relax', label: 'Turning a confirmation off in this section' },
] as const;
export type AlwaysAskKey = (typeof ALWAYS_ASK)[number]['key'];
export const ALWAYS_ASK_KEYS: readonly AlwaysAskKey[] = ALWAYS_ASK.map((f) => f.key);

/** Shown in the read-only note: what always asks, including what does not go through the step-up. */
export const ALWAYS_ASK_NOTE = [
  'Changing your own password (asks for your current password)',
  'Setting up or removing your authenticator (asks for a code)',
  ...ALWAYS_ASK.map((f) => f.label),
  'Confirming it is you itself (the step-up)',
] as const;

/** Any key a step-up site may name. */
export type StepUpKey = ConfirmKey | AlwaysAskKey;

/**
 * The seven 0.47 everyday actions. 0071 sets these to
 * `off` where 0.47's everyday setting was `off`; kept here only so the unit test can
 * check that mapping against the migration.
 */
export const LEGACY_ROUTINE_KEYS = [
  'actions.direct', 'scripts.direct', 'software.catalog', 'agent.migrate',
  'agent.autoupdate.computer', 'agent.autoupdate.business', 'patching.policy',
] as const satisfies readonly ConfirmKey[];

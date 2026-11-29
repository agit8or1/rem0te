/**
 * Guided setup (0.96, UX P1-10a; directive §18). Pure: no import, no clock,
 * no I/O. The eighteen steps of the directive, in its order, and how each one
 * is judged from facts the server already holds (`SetupService` gathers them
 * through the existing reads).
 *
 * The wizard writes no setting. Each step names the existing page that holds
 * it, and that page keeps its own checks, step-ups and audit. The only thing
 * stored for the wizard is which optional steps a Platform Admin chose to
 * skip (`PlatformSettings.setupSkipped`, 0107's CHECK names `OPTIONAL_STEPS`).
 *
 * Rules:
 * - **Done only from a fact.** A step is `done` only when something the server
 *   read says so. What cannot be read is `unknown`. What only an operator can
 *   check on the host is `manual`. A check that covers only part of the step
 *   is `partial`, and it says what it did not cover.
 * - **Skipping is for optional steps.** A required step can never be skipped,
 *   and a skipped step that is in fact done shows as done.
 * - **No peer is needed** (S-5). PSA and AI are optional, and so is every
 *   step a basic remote-support install can do without.
 */

export const SETUP_STEP_IDS = [
  'identity', 'branding', 'address', 'rustdesk', 'rustdesk_reach', 'admin', 'mfa', 'signer', 'signed_updates',
  'customer', 'technicians', 'monitoring', 'notifications', 'psa', 'ai', 'backup', 'security_review', 'health',
] as const;
export type SetupStepId = (typeof SETUP_STEP_IDS)[number];

/** The steps a Platform Admin may skip, in catalog order. 0107's CHECK names exactly these. */
export const OPTIONAL_STEPS = ['branding', 'signer', 'signed_updates', 'technicians', 'monitoring', 'notifications', 'psa', 'ai', 'backup'] as const;
export type OptionalStepId = (typeof OPTIONAL_STEPS)[number];

export type SetupTrack = 'basic' | 'advanced';
export type SetupState = 'done' | 'partial' | 'attention' | 'todo' | 'skipped' | 'unknown' | 'manual';

export interface SetupStepDef {
  id: SetupStepId;
  title: string;
  /** Basic remote support, or the advanced RMM path. */
  track: SetupTrack;
  optional: boolean;
  /** What becomes available once this step is done. */
  unlocks: string;
  /** The existing console page that holds the setting. */
  link: string;
  linkLabel: string;
  /**
   * 0.97: a check the step's own page already offers, run in place from the
   * wizard through that page's route (it changes no setting). `address`:
   * POST /admin/public-address/check; `email`: POST /email/settings/test;
   * `ai`: POST /ai/settings/test.
   */
  check?: SetupCheck;
}

export const SETUP_CHECKS = ['address', 'email', 'ai'] as const;
export type SetupCheck = (typeof SETUP_CHECKS)[number];

export const SETUP_STEPS: readonly SetupStepDef[] = [
  { id: 'identity', title: 'Your company', track: 'basic', optional: false, link: '/settings', linkLabel: 'Settings → General',
    unlocks: 'Your name on the portal, installers and emails.' },
  { id: 'branding', title: 'Branding', track: 'basic', optional: true, link: '/settings/branding', linkLabel: 'Settings → Branding',
    unlocks: 'Your logo and colour on the sign-in page, the portal and the download page.' },
  { id: 'address', title: 'Address and HTTPS', track: 'basic', optional: false, link: '/settings', linkLabel: 'Settings → General → Public address', check: 'address',
    unlocks: 'Installers, enrolment links and emails that point at this server over HTTPS.' },
  { id: 'rustdesk', title: 'RustDesk server settings', track: 'basic', optional: false, link: '/settings', linkLabel: 'Settings → General → RustDesk',
    unlocks: 'Installers that configure RustDesk for your server, and Connect.' },
  { id: 'rustdesk_reach', title: 'RustDesk connectivity', track: 'basic', optional: false, link: '/admin/status', linkLabel: 'Admin → Status',
    unlocks: 'Remote sessions: devices register with the ID server and connect through the relay.' },
  { id: 'admin', title: 'Administrator account', track: 'basic', optional: false, link: '/users', linkLabel: 'Users',
    unlocks: 'Someone who can sign in and run the platform.' },
  { id: 'mfa', title: 'MFA and passkeys', track: 'basic', optional: false, link: '/account', linkLabel: 'Account → Security',
    unlocks: 'Platform Admin accounts protected by a second factor; passkeys for confirming sensitive changes.' },
  { id: 'signer', title: 'Approval signer', track: 'advanced', optional: true, link: '/admin/security', linkLabel: 'Admin → Security',
    unlocks: 'Approved actions: scripts, software, patching, service control and restarts, each signed before a device runs it.' },
  { id: 'signed_updates', title: 'Signed agent updates', track: 'advanced', optional: true, link: '/settings/security/update-signing', linkLabel: 'Settings → Security → Update signing',
    unlocks: 'The signed Windows agent: updates devices verify for themselves, and every feature that needs the signed agent.' },
  { id: 'customer', title: 'First customer', track: 'basic', optional: false, link: '/businesses', linkLabel: 'Customers',
    unlocks: 'Somewhere to enrol devices, and customer-scoped users, sites and policies.' },
  { id: 'technicians', title: 'Technician access', track: 'advanced', optional: true, link: '/admin/technicians', linkLabel: 'Admin → Technicians',
    unlocks: 'Technicians who see and work on only the customers they are assigned.' },
  { id: 'monitoring', title: 'Monitoring defaults', track: 'advanced', optional: true, link: '/settings/monitoring', linkLabel: 'Settings → Monitoring',
    unlocks: 'Alerts for offline devices, full disks, pinned processors, exhausted memory and long-pending restarts.' },
  { id: 'notifications', title: 'Email and notifications', track: 'basic', optional: true, link: '/settings/email', linkLabel: 'Settings → Email', check: 'email',
    unlocks: 'Alert emails, scheduled reports, password resets and invitations.' },
  { id: 'psa', title: 'PSA', track: 'advanced', optional: true, link: '/settings/psa', linkLabel: 'Settings → PSA',
    unlocks: 'Tickets from alerts and support requests in your PSA. Rem0te works fully without one.' },
  { id: 'ai', title: 'AI', track: 'advanced', optional: true, link: '/settings/ai', linkLabel: 'Settings → AI', check: 'ai',
    unlocks: 'Plain-English explanations of events and alerts. Rem0te works fully without it.' },
  { id: 'backup', title: 'Backup and recovery', track: 'basic', optional: true, link: '/docs/incident-recovery', linkLabel: 'Docs → Incident recovery',
    unlocks: 'A copy of this server you can restore from, and a way back in if every administrator is locked out.' },
  { id: 'security_review', title: 'Security review', track: 'basic', optional: false, link: '/admin/security', linkLabel: 'Admin → Security',
    unlocks: 'A server whose posture you have read: what passes, what fails and what could not be checked.' },
  { id: 'health', title: 'Final health check', track: 'basic', optional: false, link: '/admin/status', linkLabel: 'Admin → Status',
    unlocks: 'Confirmation that every service this server runs is up.' },
];

/** A posture finding, as much of it as setup reads. */
export interface FindingLite { id: string; status: 'pass' | 'fail' | 'unknown' | 'info'; evidence: string; fix?: string; accepted?: boolean }
export type ServiceState = 'active' | 'inactive' | 'failed' | 'unknown';

/** Everything the judge reads. `null` means the server could not read it. */
export interface SetupFacts {
  tenantName: string | null;
  branding: { logo: boolean; accentCustom: boolean } | null;
  address: { effective: string | null; source: 'setting' | 'environment' | 'default' } | null;
  /** The posture's `web.tls*` findings; null when the posture could not be read. */
  tls: FindingLite[] | null;
  rustdesk: { relayHost: string | null; publicKey: boolean } | null;
  /** hbbs and hbbr unit states on this host; null when they could not be read. */
  relay: { hbbs: ServiceState; hbbr: ServiceState } | null;
  /** Devices whose agent reported a RustDesk ID: a device reached this server, not the ID server. */
  devicesWithRustdeskId: number;
  /**
   * 0.97: of the most recently seen enrolled RustDesk IDs (at most
   * `RUSTDESK_SAMPLE`), how many the ID server's own peer table holds, read
   * through the shared hbbs snapshot (§36). A device in that table reached
   * hbbs from its own network. null: the table could not be read.
   */
  rustdeskKnown: { sampled: number; known: number | null };
  /** The address the ID server is published at, for the external check's command. */
  relayHostForCheck?: string | null;
  admins: { count: number; withMfa: number; passkeys: number };
  /** Posture findings by id (only those setup reads); null when the posture could not be read. */
  findings: Record<string, FindingLite> | null;
  posture: { grade: string; failingCritical: number; failingHigh: number; unknown: number } | null;
  signerConfigured: boolean;
  updateTrust: { configured: boolean; reason: string | null; warnings: number } | null;
  customers: number;
  technicianAssignments: number;
  monitoring: { recommended: number; present: number };
  email: { enabled: boolean; lastTest: string | null; confirmedRecipients: number } | null;
  psa: { connectors: number; enabled: number };
  ai: { enabled: boolean; lastTest: string | null } | null;
  services: { name: string; status: ServiceState }[] | null;
  skipped: readonly string[];
}

export interface Fact { label: string; value: string }
export interface StepVerdict { state: SetupState; summary: string; facts: Fact[]; fix?: string; checkInput?: string }

/** How many enrolled RustDesk IDs setup asks the hbbs snapshot about. */
export const RUSTDESK_SAMPLE = 200;
/** The command, run from another machine, that tests the ID server from outside (deploy/scripts). */
export const externalCheckCommand = (host: string) => `python3 rem0te-external-check.py --hbbs ${host}:21116`;
export interface SetupStep extends SetupStepDef, StepVerdict { skipped: boolean }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Judge one step from the facts, before skipping is applied. */
export function judgeStep(id: SetupStepId, f: SetupFacts): StepVerdict {
  switch (id) {
    case 'identity':
      if (f.tenantName === null) return { state: 'unknown', summary: 'The company record could not be read.', facts: [] };
      return f.tenantName.trim()
        ? { state: 'done', summary: `The portal is named "${f.tenantName.trim()}".`, facts: [{ label: 'Name', value: f.tenantName.trim() }] }
        : { state: 'todo', summary: 'No company name is set.', facts: [], fix: 'Enter your company name in Settings → General.' };

    case 'branding':
      if (!f.branding) return { state: 'unknown', summary: 'Branding could not be read.', facts: [] };
      return f.branding.logo || f.branding.accentCustom
        ? { state: 'done', summary: 'The portal carries your branding.', facts: [{ label: 'Logo', value: f.branding.logo ? 'Uploaded' : 'None' }, { label: 'Colour', value: f.branding.accentCustom ? 'Custom' : 'Default' }] }
        : { state: 'todo', summary: 'The portal uses the default logo and colour.', facts: [], fix: 'Upload a logo or pick a colour in Settings → Branding.' };

    case 'address': {
      if (!f.address) return { state: 'unknown', summary: 'The public address could not be read.', facts: [] };
      const url = f.address.effective;
      const facts: Fact[] = [{ label: 'Address', value: url ?? 'Not set' }, { label: 'From', value: f.address.source === 'setting' ? 'Settings' : f.address.source === 'environment' ? 'The server environment' : 'The built-in default' }];
      if (!url || f.address.source === 'default') return { state: 'todo', summary: 'No public address is set, so links point at the built-in default.', facts, fix: 'Set the public address in Settings → General.' };
      if (!url.startsWith('https://')) return { state: 'attention', summary: 'The address is not HTTPS. Installers refuse it in production.', facts, fix: 'Use an https:// address with a valid certificate.' };
      if (f.tls === null) return { state: 'partial', summary: 'The address is HTTPS. Its certificate could not be checked.', facts };
      const bad = f.tls.filter((t) => (t.status === 'fail' || t.status === 'unknown') && !t.accepted);
      if (!f.tls.length) return { state: 'partial', summary: 'The address is HTTPS. No certificate check ran for it.', facts };
      if (bad.length) return { state: 'attention', summary: bad[0].evidence, facts, fix: bad[0].fix ?? 'Open Admin → Security → Web to see the certificate checks.' };
      return { state: 'done', summary: 'The address is HTTPS and its certificate checks pass.', facts };
    }

    case 'rustdesk':
      if (!f.rustdesk) return { state: 'unknown', summary: 'The RustDesk settings could not be read.', facts: [] };
      if (!f.rustdesk.relayHost) return { state: 'todo', summary: 'No RustDesk relay host is set.', facts: [], fix: 'Set the relay host (and public key) in Settings → General → RustDesk.' };
      return f.rustdesk.publicKey
        ? { state: 'done', summary: 'The relay host and public key are set.', facts: [{ label: 'Relay host', value: f.rustdesk.relayHost }, { label: 'Public key', value: 'Set' }] }
        : { state: 'attention', summary: 'The relay host is set but not the public key, so connections are not checked against your server key.', facts: [{ label: 'Relay host', value: f.rustdesk.relayHost }, { label: 'Public key', value: 'Not set' }], fix: 'Paste the key from id_ed25519.pub into Settings → General → RustDesk.' };

    case 'rustdesk_reach': {
      if (!f.relay) return { state: 'unknown', summary: 'The RustDesk services could not be read on this host.', facts: [] };
      const k = f.rustdeskKnown;
      const facts: Fact[] = [
        { label: 'ID server (hbbs)', value: f.relay.hbbs }, { label: 'Relay (hbbr)', value: f.relay.hbbr },
        { label: 'Devices with a RustDesk ID', value: String(f.devicesWithRustdeskId) },
        { label: 'Known to the ID server', value: k.known === null ? 'Could not be read' : `${k.known} of ${k.sampled} checked` },
      ];
      const outside = f.relayHostForCheck ? ` From another machine, run \`${externalCheckCommand(f.relayHostForCheck)}\` (deploy/scripts) to test the ID server from outside.` : '';
      if (f.relay.hbbs !== 'active' || f.relay.hbbr !== 'active') return { state: 'attention', summary: 'A RustDesk service is not running on this host.', facts, fix: 'Run `systemctl status rustdesk-hbbs rustdesk-hbbr` on the server.' };
      if (k.known === 0 && k.sampled > 0) return { state: 'attention', summary: `None of the ${plural(k.sampled, 'enrolled device')} checked is known to the ID server, so devices are not reaching it.`, facts,
        fix: `Open TCP 21115–21119 and UDP 21116 to this server on your provider's firewall as well as on the host.${outside}` };
      if (k.known) return { state: 'partial', summary: `${plural(k.known, 'enrolled device')} reached the ID server from ${k.known === 1 ? 'its' : 'their'} own network. Whether the relay (21117) is reachable from everywhere is not something Rem0te can see; a relayed session proves it.${outside}`, facts };
      return { state: 'partial', summary: `Both RustDesk services run on this host. Rem0te cannot test reaching them from outside: TCP 21115–21119 and UDP 21116 must be open to devices and technicians.${outside}`, facts };
    }

    case 'admin':
      return f.admins.count
        ? { state: 'done', summary: `${plural(f.admins.count, 'Platform Admin')} can sign in.`, facts: [{ label: 'Platform Admins', value: String(f.admins.count) }] }
        : { state: 'todo', summary: 'No Platform Admin exists.', facts: [], fix: 'Create one with the recovery command on the server.' };

    case 'mfa': {
      const facts: Fact[] = [{ label: 'Platform Admins with MFA', value: `${f.admins.withMfa} of ${f.admins.count}` }, { label: 'Passkeys', value: String(f.admins.passkeys) }];
      if (!f.admins.count) return { state: 'todo', summary: 'Create a Platform Admin first.', facts };
      if (f.admins.withMfa < f.admins.count) return { state: 'todo', summary: `${plural(f.admins.count - f.admins.withMfa, 'Platform Admin')} without MFA.`, facts, fix: 'Each Platform Admin adds an authenticator or a passkey in Account → Security.' };
      return f.admins.passkeys
        ? { state: 'done', summary: 'Every Platform Admin has MFA, and a passkey is registered.', facts }
        : { state: 'partial', summary: 'Every Platform Admin has MFA. No passkey is registered, so approvals on the signer and passkey-only confirmations are not possible yet.', facts };
    }

    case 'signer': {
      if (!f.signerConfigured) return { state: 'todo', summary: 'No approval signer is configured, so approved actions are off.', facts: [], fix: 'Install the signer (docs: Approved actions) and set APPROVAL_SIGNER_INTERNAL_URL.' };
      const s = f.findings?.['portal.approval_signer'];
      if (!s) return { state: 'unknown', summary: 'A signer is configured. Whether it answers could not be read.', facts: [] };
      return s.status === 'pass'
        ? { state: 'done', summary: 'The approval signer is configured and answers.', facts: [{ label: 'Signer', value: s.evidence }] }
        : { state: 'attention', summary: s.evidence, facts: [], fix: s.fix ?? 'Check `systemctl status rem0te-approval-signer`.' };
    }

    case 'signed_updates':
      if (!f.updateTrust) return { state: 'unknown', summary: 'The signed release status could not be read.', facts: [] };
      if (!f.updateTrust.configured) return { state: 'todo', summary: f.updateTrust.reason ?? 'No signed release is published.', facts: [], fix: 'Set up signed releases on the server and publish one: Docs → Update signing has the commands.' };
      return f.updateTrust.warnings
        ? { state: 'attention', summary: `Signed releases are published, with ${plural(f.updateTrust.warnings, 'warning')}.`, facts: [], fix: 'Open Settings → Security → Update signing.' }
        : { state: 'done', summary: 'Signed agent releases are published and their metadata is valid.', facts: [] };

    case 'customer':
      return f.customers
        ? { state: 'done', summary: `${plural(f.customers, 'customer')}.`, facts: [{ label: 'Customers', value: String(f.customers) }] }
        : { state: 'todo', summary: 'No customer yet.', facts: [], fix: 'Add your first customer.' };

    case 'technicians':
      return f.technicianAssignments
        ? { state: 'done', summary: `${plural(f.technicianAssignments, 'technician assignment')} in force.`, facts: [] }
        : { state: 'todo', summary: 'No technician is assigned to a customer. Platform Admins see everything; technicians see only what they are assigned.', facts: [] };

    case 'monitoring': {
      const facts: Fact[] = [{ label: 'Recommended monitors added', value: `${f.monitoring.present} of ${f.monitoring.recommended}` }];
      if (!f.monitoring.present) return { state: 'todo', summary: 'No recommended monitor is in place for everyone.', facts, fix: 'Press "Add recommended" in Settings → Monitoring.' };
      return f.monitoring.present < f.monitoring.recommended
        ? { state: 'partial', summary: 'Some recommended monitors are in place for everyone.', facts }
        : { state: 'done', summary: 'Every recommended monitor is in place for everyone.', facts };
    }

    case 'notifications': {
      if (!f.email) return { state: 'unknown', summary: 'The email settings could not be read.', facts: [] };
      const facts: Fact[] = [{ label: 'Outbound email', value: f.email.enabled ? 'On' : 'Off' }, { label: 'Last test', value: f.email.lastTest ?? 'Never' }, { label: 'Confirmed recipients', value: String(f.email.confirmedRecipients) }];
      if (!f.email.enabled) return { state: 'todo', summary: 'Outbound email is off.', facts, fix: 'Set up the mail relay in Settings → Email and send a test.' };
      if (f.email.lastTest !== 'sent') return { state: 'attention', summary: f.email.lastTest ? `The last test did not send (${f.email.lastTest}).` : 'Email is on but has never been tested.', facts, fix: 'Send a test from Settings → Email.' };
      return f.email.confirmedRecipients
        ? { state: 'done', summary: 'Email is on, the last test sent, and a recipient is confirmed.', facts }
        : { state: 'partial', summary: 'Email is on and the last test sent. No recipient has confirmed an address, so alert emails go nowhere yet.', facts };
    }

    case 'psa':
      return f.psa.enabled
        ? { state: 'done', summary: `${plural(f.psa.enabled, 'PSA connector')} enabled.`, facts: [] }
        : { state: 'todo', summary: f.psa.connectors ? 'A PSA connector is saved but none is enabled.' : 'No PSA is connected. Rem0te works fully without one.', facts: [] };

    case 'ai':
      if (!f.ai) return { state: 'unknown', summary: 'The AI settings could not be read.', facts: [] };
      if (!f.ai.enabled) return { state: 'todo', summary: 'AI is off. Rem0te works fully without it.', facts: [] };
      return f.ai.lastTest === 'ok'
        ? { state: 'done', summary: 'AI is on and the last test answered.', facts: [] }
        : { state: 'attention', summary: f.ai.lastTest ? `AI is on but the last test failed (${f.ai.lastTest}).` : 'AI is on but has never been tested.', facts: [], fix: 'Test it in Settings → AI.' };

    case 'backup':
      return { state: 'manual', summary: 'Rem0te cannot see backups of its own server. Schedule `sudo rem0te-backup`, keep a copy off the host, and try `rem0te-restore` on a spare machine. If every administrator is locked out, `node dist/cli/auth-recovery.js` on the server is the way back in.', facts: [] };

    case 'security_review': {
      if (!f.posture) return { state: 'unknown', summary: 'The security posture could not be read.', facts: [] };
      const facts: Fact[] = [{ label: 'Grade', value: f.posture.grade }, { label: 'Critical failing', value: String(f.posture.failingCritical) }, { label: 'High failing', value: String(f.posture.failingHigh) }, { label: 'Not checked', value: String(f.posture.unknown) }];
      if (f.posture.failingCritical || f.posture.failingHigh) return { state: 'attention', summary: `${plural(f.posture.failingCritical + f.posture.failingHigh, 'critical or high check')} failing.`, facts, fix: 'Open Admin → Security and work through the failing checks.' };
      return f.posture.unknown
        ? { state: 'partial', summary: `No critical or high check is failing. ${plural(f.posture.unknown, 'check')} could not be read.`, facts }
        : { state: 'done', summary: 'No critical or high check is failing.', facts };
    }

    case 'health': {
      if (!f.services) return { state: 'unknown', summary: 'The services could not be read.', facts: [] };
      const down = f.services.filter((s) => s.status !== 'active');
      const facts = f.services.map((s) => ({ label: s.name, value: s.status }));
      return down.length
        ? { state: 'attention', summary: `${plural(down.length, 'service')} not running: ${down.map((s) => s.name).join(', ')}.`, facts, fix: 'Open Admin → Status.' }
        : { state: 'done', summary: 'Every service this server runs is up.', facts };
    }
  }
}

/** Every step, judged, with skipping applied. Done beats skipped; a required step is never skipped. */
export function setupSteps(f: SetupFacts): SetupStep[] {
  return SETUP_STEPS.map((def) => {
    const v = judgeStep(def.id, f);
    const skipped = def.optional && f.skipped.includes(def.id) && v.state !== 'done';
    // The address check tests the address the server is using; the others take nothing.
    const checkInput = def.check === 'address' && f.address?.effective ? f.address.effective : undefined;
    return { ...def, ...v, state: skipped ? 'skipped' : v.state, skipped, ...(checkInput ? { checkInput } : {}) };
  });
}

/** Which states count as finished for the wizard. `partial` does, with what it did not cover said. */
export const FINISHED: readonly SetupState[] = ['done', 'partial', 'skipped', 'manual'];

export interface SetupSummary { complete: boolean; requiredLeft: number; optionalLeft: number; next: SetupStepId | null }

/** Where to resume: the first step not finished, required steps first only by order. */
export function setupSummary(steps: SetupStep[]): SetupSummary {
  const left = steps.filter((s) => !FINISHED.includes(s.state));
  const requiredLeft = left.filter((s) => !s.optional).length;
  return { complete: requiredLeft === 0, requiredLeft, optionalLeft: left.length - requiredLeft, next: left[0]?.id ?? null };
}

export const isOptionalStep = (id: string): id is OptionalStepId => (OPTIONAL_STEPS as readonly string[]).includes(id);

/**
 * Security policies in audit mode, in words (0.127, sec.policy-engine, §120;
 * docs/security-policies.md). Pure: no import, no fetch, no clock.
 *
 * What a device should have, whether it has it, and which assignment wins
 * are the server's decisions (apps/api/src/security-center/policies.ts);
 * nothing here decides them. A conflict is always shown as a conflict, with
 * the assignments that disagree, never as one of their values. Every state
 * is a word, never colour alone.
 *
 * 0.128 (sec.policy-authority, sec.policy-drift, §121): who manages a
 * setting on the device (Group Policy, MDM, Configuration Manager, the
 * Defender portal), a policy's per-control authority setting, and the last
 * change of a policy's state on a device. Another authority is shown and
 * flagged, never fought; a control left out for it is counted apart and is
 * never compliant.
 */

export type SettingValue = 'required' | 'not_required';
export type AssignmentScope = 'global' | 'customer' | 'site' | 'group' | 'os' | 'deviceType' | 'endpoint';
export type ControlCompliance = 'compliant' | 'not_compliant' | 'unknown' | 'excepted' | 'not_applicable' | 'not_required' | 'conflict' | 'external_ignored';
/** Who manages a setting on the device (the API's controls.ts AUTHORITIES). There is no "Rem0te": Rem0te sets nothing. */
export type Authority = 'none' | 'group_policy' | 'mdm' | 'configmgr' | 'defender_portal' | 'unknown';
/** What a policy says about another authority, per control (the API's policies.ts AUTHORITY_SETTINGS). */
export type AuthoritySetting = 'rem0te' | 'external_audit' | 'external_ignore';
export type DriftState = DeviceCompliance | 'not_covered';
export interface LastChange { from: DriftState; to: DriftState; at: string }
export type DeviceCompliance = 'conflict' | 'not_compliant' | 'unknown' | 'excepted' | 'compliant' | 'no_requirement';
type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export interface CatalogControl {
  id: string; platform: 'windows' | 'macos' | 'linux'; category: string; severity: string; critical: boolean; title: string; why: string;
  authorityDetected?: boolean; authorityUndetectable?: string | null;
}
export interface PolicyTemplate { id: string; name: string; summary: string; guidance: { title: string; url: string }[]; settings: { control: string; value: SettingValue }[] }
export interface PolicyCatalog {
  modes: string[]; scopes: AssignmentScope[]; osValues: string[]; deviceTypes: string[]; settingValues: SettingValue[]; schema: number;
  controls: CatalogControl[]; templates: PolicyTemplate[];
  authoritySettings?: AuthoritySetting[]; defaultAuthority?: AuthoritySetting;
}
export interface RevisionDoc { schema: number; settings: { control: string; value: SettingValue; authority?: AuthoritySetting }[] }
export interface PolicyRow {
  id: string; name: string; mode: string; global: boolean; customer: { id: string; name: string } | null;
  revision: number; digest: string | null; updatedAt: string; settings: number; assignments: number; exclusions: number; canConfigure: boolean;
  /** 0.142: open assignments whose start has not come yet. */
  scheduled?: number;
}
export interface PolicyList { customer: { id: string; name: string } | null; canCreate: boolean; canCreateGlobal: boolean; policies: PolicyRow[] }
export interface AssignmentRow {
  id: string; scopeKind: AssignmentScope; exclude: boolean; customerId: string | null; siteId: string | null; groupId: string | null; endpointId: string | null; value: string | null;
  target: string; createdAt: string; createdBy: string | null; endedAt: string | null; endedBy: string | null; canRemove: boolean;
  /** 0.142 (sec.policy-schedule): the schedule, when it took effect, why it ended, and its phase as the server read it. */
  startsAt?: string | null; endsAt?: string | null; startedAt?: string | null; endReason?: 'removed' | 'expired' | null;
  phase?: AssignmentPhase; phaseText?: string;
}
export type AssignmentPhase = 'scheduled' | 'active' | 'expired' | 'removed';
/** Management signals (0.142, sec.policy-authority): from the device's stored Windows Update scan. */
export type ManagementSignal = 'mdm_enrolled' | 'configmgr_client';
export interface ManagementSignals { known: boolean; signals: ManagementSignal[]; scannedAt: string | null; note: string | null }
export interface PolicyDetail {
  id: string; name: string; mode: string; global: boolean; customer: { id: string; name: string } | null; createdAt: string; canConfigure: boolean;
  current: null | { number: number; digest: string; document: RevisionDoc; settings: { control: string; value: SettingValue; authority: AuthoritySetting; title: string; platform: string; category: string; severity: string }[] };
  revisions: { number: number; digest: string; reason: string; createdAt: string; createdBy: string | null }[];
  assignments: AssignmentRow[];
}
export type Tally = Record<DeviceCompliance, number>;
export interface ComplianceView {
  customer: { id: string; name: string } | null; devices: number; mode: 'audit'; overall: Tally; uncovered: number;
  policies: { id: string; name: string; global: boolean; devices: Tally; externalIgnored?: number; authorityConflicts?: number }[];
  policyDevices: { id: string; name: string; state: DeviceCompliance; ignored?: number; authorityConflicts?: number; lastChange?: LastChange | null }[] | null;
}
export interface EffectiveView {
  device: { id: string; name: string; os: string | null; deviceType: string | null };
  state: DeviceCompliance; mode: 'audit'; otherPlatform: number;
  policies: { id: string; name: string; revision: number; digest: string; state: DeviceCompliance; lastChange?: LastChange | null }[];
  ignored?: number; authorityConflicts?: number;
  excluded: { policyId: string; policyName: string; assignmentId: string; scopeKind: AssignmentScope; scope: string }[];
  /** 0.142: assignments that will reach this device once their start comes. */
  upcoming?: { assignmentId: string; policyId: string; policyName: string; scopeKind: AssignmentScope; scope: string; exclude: boolean; startsAt: string; endsAt: string | null }[];
  managementSignals?: ManagementSignals;
  settings: {
    controlId: string; title: string; platform: string; category: string; severity: string; state: 'set' | 'conflict'; value: SettingValue | null; reason: string;
    compliance: ControlCompliance;
    authoritySetting?: AuthoritySetting | null; authority?: Authority; external?: boolean; authorityConflict?: 'authority' | 'value' | null;
    candidates: { policyId: string; policyName: string; revision: number; assignmentId: string; scopeKind: AssignmentScope; scope: string; value: SettingValue; outcome: 'won' | 'agrees' | 'more_specific' | 'conflict'; endsAt?: string | null }[];
  }[];
}

/** The device states, worst first: the order the counts are shown in. */
export const DEVICE_STATES: readonly DeviceCompliance[] = ['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement'];

export const DEVICE_STATE_TEXT: Readonly<Record<DeviceCompliance, string>> = {
  conflict: 'Conflict', not_compliant: 'Not compliant', unknown: 'Unknown', excepted: 'Excepted', compliant: 'Compliant', no_requirement: 'Nothing required',
};
export const DEVICE_STATE_TONE: Readonly<Record<DeviceCompliance, ToneName>> = {
  conflict: 'warning', not_compliant: 'critical', unknown: 'unknown', excepted: 'info', compliant: 'success', no_requirement: 'neutral',
};
export const CONTROL_STATE_TEXT: Readonly<Record<ControlCompliance, string>> = {
  compliant: 'Compliant', not_compliant: 'Not compliant', unknown: 'Unknown', excepted: 'Excepted', not_applicable: 'Not applicable', not_required: 'Not required', conflict: 'Conflict',
  external_ignored: 'Left to another authority',
};
export const CONTROL_STATE_TONE: Readonly<Record<ControlCompliance, ToneName>> = {
  compliant: 'success', not_compliant: 'critical', unknown: 'unknown', excepted: 'info', not_applicable: 'neutral', not_required: 'neutral', conflict: 'warning',
  external_ignored: 'neutral',
};

// ── Authority (0.128) ────────────────────────────────────────────────────────

/** "Managed by Group Policy", and the rest. Unknown says it could not be told, never that nothing manages it. */
export const AUTHORITY_TEXT: Readonly<Record<Authority, string>> = {
  none: 'No other authority found', group_policy: 'Managed by Group Policy', mdm: 'Managed by MDM (Intune or another)',
  configmgr: 'Managed by Configuration Manager', defender_portal: 'Managed in the Defender portal', unknown: 'Authority not known',
};
export const AUTHORITY_TONE: Readonly<Record<Authority, ToneName>> = {
  none: 'neutral', group_policy: 'info', mdm: 'info', configmgr: 'info', defender_portal: 'info', unknown: 'unknown',
};
export const EXTERNAL: readonly Authority[] = ['group_policy', 'mdm', 'configmgr', 'defender_portal'];
export const isExternal = (a: Authority | undefined | null) => !!a && EXTERNAL.includes(a);

export const AUTHORITY_SETTINGS: readonly AuthoritySetting[] = ['external_audit', 'rem0te', 'external_ignore'];
export const DEFAULT_AUTHORITY: AuthoritySetting = 'external_audit';
export const AUTHORITY_SETTING_TEXT: Readonly<Record<AuthoritySetting, string>> = {
  external_audit: 'Audit, another authority may manage it', rem0te: 'Rem0te is the authority', external_ignore: 'Ignore where another authority manages it',
};
export const AUTHORITY_CONFLICT_TEXT: Readonly<Record<'authority' | 'value', string>> = {
  authority: 'Conflict: the policy names Rem0te the authority, but another authority manages this setting. Flagged only; nothing is changed on the device.',
  value: 'Conflict: another authority manages this setting and the device does not have what the policy requires. Flagged only; nothing is changed on the device.',
};

// ── Schedule and signals (0.142) ─────────────────────────────────────────────

export const PHASE_TEXT: Readonly<Record<AssignmentPhase, string>> = {
  scheduled: 'Scheduled', active: 'In force', expired: 'Expired', removed: 'Removed',
};
export const PHASE_TONE: Readonly<Record<AssignmentPhase, ToneName>> = {
  scheduled: 'pending', active: 'success', expired: 'neutral', removed: 'neutral',
};
export const SIGNAL_TEXT: Readonly<Record<ManagementSignal, string>> = {
  mdm_enrolled: 'Enrolled in an MDM', configmgr_client: 'Configuration Manager client',
};
/** The browser's IANA time zone, or UTC when it cannot say. */
export function browserZone(): string {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; }
}
/** A datetime-local value ("YYYY-MM-DDTHH:MM") as the API's schedule shape, or undefined when empty. */
export function scheduleOf(local: string, timeZone: string): { local: string; timeZone: string } | undefined {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(local) ? { local, timeZone } : undefined;
}

// ── Drift (0.128) ────────────────────────────────────────────────────────────

export const DRIFT_TEXT: Readonly<Record<DriftState, string>> = { ...DEVICE_STATE_TEXT, not_covered: 'Not covered' };

/** "Changed from compliant on 3 Dec 2026". History only: nothing alerts on it. */
export function changeText(c: LastChange): string {
  return `Changed from ${DRIFT_TEXT[c.from].toLowerCase()} to ${DRIFT_TEXT[c.to].toLowerCase()} on ${shortDay(c.at)}`;
}
function shortDay(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const m = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()];
  return `${d.getUTCDate()} ${m} ${d.getUTCFullYear()}`;
}
export const VALUE_TEXT: Readonly<Record<SettingValue, string>> = { required: 'Required', not_required: 'Not required' };
export const PLATFORM_TEXT: Readonly<Record<string, string>> = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
export const DEVICE_TYPE_TEXT: Readonly<Record<string, string>> = {
  workstation: 'Workstation', server: 'Server', domain_controller: 'Domain controller', hypervisor: 'Hypervisor', backup_server: 'Backup server', rmm_host: 'RMM host',
};
export const SCOPE_TEXT: Readonly<Record<AssignmentScope, string>> = {
  global: 'Every device (all customers)', customer: 'The whole customer', site: 'A site', group: 'A device group', os: 'An operating system', deviceType: 'A device type', endpoint: 'One device',
};
export const OUTCOME_TEXT: Readonly<Record<EffectiveView['settings'][number]['candidates'][number]['outcome'], string>> = {
  won: 'Applies', agrees: 'Agrees, same level', more_specific: 'Overridden by a more specific assignment', conflict: 'Disagrees, same level',
};

export const NAME_MIN = 3;
export const NAME_MAX = 80;
export const REASON_MIN = 3;
export const REASON_MAX = 500;

/** A checklist choice per control: absent from the policy, required, or not required. */
export type Choice = '' | SettingValue;

/**
 * The revision document for a checklist: only the controls given a value, in
 * the catalog's order. An authority is written only when it is not the
 * default, as the server stores it.
 */
export function docFromChoices(controls: readonly CatalogControl[], choices: Readonly<Record<string, Choice>>, authorities: Readonly<Record<string, AuthoritySetting>> = {}): RevisionDoc {
  return {
    schema: 1,
    settings: controls.filter((c) => choices[c.id]).map((c) => {
      const a = authorities[c.id];
      return a && a !== DEFAULT_AUTHORITY ? { control: c.id, value: choices[c.id] as SettingValue, authority: a } : { control: c.id, value: choices[c.id] as SettingValue };
    }),
  };
}

/** The per-control authority settings of a document (only those not the default). */
export function authoritiesFromDoc(settings: readonly { control: string; authority?: string }[]): Record<string, AuthoritySetting> {
  const out: Record<string, AuthoritySetting> = {};
  for (const s of settings) if (s.authority === 'rem0te' || s.authority === 'external_ignore') out[s.control] = s.authority;
  return out;
}

/** A checklist from a document (a template, the current revision, or an imported file). Unknown controls are left out and counted. */
export function choicesFromDoc(controls: readonly CatalogControl[], settings: readonly { control: string; value: string }[]): { choices: Record<string, Choice>; unknown: number } {
  const ids = new Set(controls.map((c) => c.id));
  const choices: Record<string, Choice> = {};
  let unknown = 0;
  for (const s of settings) {
    if (ids.has(s.control) && (s.value === 'required' || s.value === 'not_required')) choices[s.control] = s.value;
    else unknown++;
  }
  return { choices, unknown };
}

/**
 * Read an exported file: the export envelope ({ format, document }) or a bare
 * document ({ schema, settings }). Null when it is neither; the server checks
 * the document again in full when it is saved.
 */
export function importedDoc(raw: unknown): RevisionDoc | null {
  const o = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
  if (!o) return null;
  const d = o.format === 'rem0te-security-policy' && o.document && typeof o.document === 'object' ? (o.document as Record<string, unknown>) : o;
  if (d.schema !== 1 || !Array.isArray(d.settings)) return null;
  return { schema: 1, settings: d.settings as RevisionDoc['settings'] };
}

/** "3 compliant, 1 not compliant, …": the non-zero counts, worst first. */
export function tallyText(t: Tally): string {
  const parts = DEVICE_STATES.filter((s) => t[s] > 0).map((s) => `${t[s]} ${DEVICE_STATE_TEXT[s].toLowerCase()}`);
  return parts.length ? parts.join(', ') : 'No devices';
}

export const nameOk = (s: string) => { const n = s.trim().length; return n >= NAME_MIN && n <= NAME_MAX && !/[\r\n\t]/.test(s); };
export const reasonOk = (s: string) => { const n = s.trim().length; return n >= REASON_MIN && n <= REASON_MAX; };

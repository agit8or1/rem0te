/**
 * Security policies in audit mode, in words (0.127, sec.policy-engine, §120;
 * docs/security-policies.md). Pure: no import, no fetch, no clock.
 *
 * What a device should have, whether it has it, and which assignment wins
 * are the server's decisions (apps/api/src/security-center/policies.ts);
 * nothing here decides them. A conflict is always shown as a conflict, with
 * the assignments that disagree, never as one of their values. Every state
 * is a word, never colour alone.
 */

export type SettingValue = 'required' | 'not_required';
export type AssignmentScope = 'global' | 'customer' | 'site' | 'group' | 'os' | 'deviceType' | 'endpoint';
export type ControlCompliance = 'compliant' | 'not_compliant' | 'unknown' | 'excepted' | 'not_applicable' | 'not_required' | 'conflict';
export type DeviceCompliance = 'conflict' | 'not_compliant' | 'unknown' | 'excepted' | 'compliant' | 'no_requirement';
type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export interface CatalogControl { id: string; platform: 'windows' | 'macos' | 'linux'; category: string; severity: string; critical: boolean; title: string; why: string }
export interface PolicyTemplate { id: string; name: string; summary: string; guidance: { title: string; url: string }[]; settings: { control: string; value: SettingValue }[] }
export interface PolicyCatalog {
  modes: string[]; scopes: AssignmentScope[]; osValues: string[]; deviceTypes: string[]; settingValues: SettingValue[]; schema: number;
  controls: CatalogControl[]; templates: PolicyTemplate[];
}
export interface RevisionDoc { schema: number; settings: { control: string; value: SettingValue }[] }
export interface PolicyRow {
  id: string; name: string; mode: string; global: boolean; customer: { id: string; name: string } | null;
  revision: number; digest: string | null; updatedAt: string; settings: number; assignments: number; exclusions: number; canConfigure: boolean;
}
export interface PolicyList { customer: { id: string; name: string } | null; canCreate: boolean; canCreateGlobal: boolean; policies: PolicyRow[] }
export interface AssignmentRow {
  id: string; scopeKind: AssignmentScope; exclude: boolean; customerId: string | null; siteId: string | null; groupId: string | null; endpointId: string | null; value: string | null;
  target: string; createdAt: string; createdBy: string | null; endedAt: string | null; endedBy: string | null; canRemove: boolean;
}
export interface PolicyDetail {
  id: string; name: string; mode: string; global: boolean; customer: { id: string; name: string } | null; createdAt: string; canConfigure: boolean;
  current: null | { number: number; digest: string; document: RevisionDoc; settings: { control: string; value: SettingValue; title: string; platform: string; category: string; severity: string }[] };
  revisions: { number: number; digest: string; reason: string; createdAt: string; createdBy: string | null }[];
  assignments: AssignmentRow[];
}
export type Tally = Record<DeviceCompliance, number>;
export interface ComplianceView {
  customer: { id: string; name: string } | null; devices: number; mode: 'audit'; overall: Tally; uncovered: number;
  policies: { id: string; name: string; global: boolean; devices: Tally }[];
  policyDevices: { id: string; name: string; state: DeviceCompliance }[] | null;
}
export interface EffectiveView {
  device: { id: string; name: string; os: string | null; deviceType: string | null };
  state: DeviceCompliance; mode: 'audit'; otherPlatform: number;
  policies: { id: string; name: string; revision: number; digest: string; state: DeviceCompliance }[];
  excluded: { policyId: string; policyName: string; assignmentId: string; scopeKind: AssignmentScope; scope: string }[];
  settings: {
    controlId: string; title: string; platform: string; category: string; severity: string; state: 'set' | 'conflict'; value: SettingValue | null; reason: string;
    compliance: ControlCompliance;
    candidates: { policyId: string; policyName: string; revision: number; assignmentId: string; scopeKind: AssignmentScope; scope: string; value: SettingValue; outcome: 'won' | 'agrees' | 'more_specific' | 'conflict' }[];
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
};
export const CONTROL_STATE_TONE: Readonly<Record<ControlCompliance, ToneName>> = {
  compliant: 'success', not_compliant: 'critical', unknown: 'unknown', excepted: 'info', not_applicable: 'neutral', not_required: 'neutral', conflict: 'warning',
};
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

/** The revision document for a checklist: only the controls given a value, in the catalog's order. */
export function docFromChoices(controls: readonly CatalogControl[], choices: Readonly<Record<string, Choice>>): RevisionDoc {
  return { schema: 1, settings: controls.filter((c) => choices[c.id]).map((c) => ({ control: c.id, value: choices[c.id] as SettingValue })) };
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

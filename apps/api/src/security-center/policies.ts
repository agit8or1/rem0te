/**
 * Security policies in audit mode (0.127, sec.policy-engine, §120; design:
 * docs/security-center-design.md §3.5; the rules in words:
 * docs/security-policies.md).
 *
 * Pure: it imports node:crypto (for the digest), the control catalog
 * (controls.ts, itself pure) and the shared precedence rule
 * (group-policy/precedence.ts, pure). It reads no clock (`now` is passed in,
 * every time is epoch milliseconds) and touches no database. The unit test
 * (scripts/unit-security-policies.mjs) runs exactly what the API runs, and
 * §120 checks the imports.
 *
 * A security policy is a named set of control settings. Each save is a new,
 * immutable revision: a closed JSON document naming catalog controls and,
 * for each, whether the policy requires it or says it is not required here.
 * Assignments say where a policy applies (globally, a customer, a site, a
 * device group, an operating system, a device type or one device), or,
 * with `exclude`, where it does not.
 *
 * **Audit mode only.** The one mode is `audit`: a policy says what should
 * be true and the console reports whether it is. Nothing is sent to a
 * device. `enforce` is not a mode here, in the database's CHECK or on any
 * route (owner decision D3: enforcement is decided later, sec.enforcement).
 *
 * The rules that matter most:
 *   - **Only settings.** A revision may name only catalog controls that
 *     declare a desired value (`desired` in controls.ts). An observation
 *     (signature age, a recent scan, the TPM) is not something to require.
 *   - **The most specific assignment wins**, by precedence.ts's widened rule:
 *     device > group > device type > OS > site > customer > global.
 *   - **A conflict is shown, never resolved.** Two assignments at the same
 *     level that say different things about one control make that control
 *     a *conflict* on the device. It is not judged, and the device is
 *     counted as in conflict until someone changes an assignment.
 *   - **An exclusion removes a policy from a device**, wherever it is
 *     assigned, and the effective view says which assignment excluded it.
 *   - **Compliance comes from the same evidence as the score.** A required
 *     control is compliant only when its finding is a current pass. Unknown,
 *     stale, not applicable and excepted are never compliant; a current
 *     failure is not compliant, and an excepted one is counted apart.
 */
import { createHash } from 'node:crypto';
import { CONTROLS, EXTERNAL_AUTHORITIES, controlById, effectiveStatus, type Authority, type Control, type ControlPlatform } from './controls';
import { WIDE_SCOPE_RANK, appliesWide, comparePrecedence, type WidePolicyScope } from '../group-policy/precedence';

// ── Closed lists ────────────────────────────────────────────────────────────

/** The modes a policy may have. Only `audit` in 0.127: `enforce` waits for owner decision D3 (0118 CHECKs the same list). */
export const POLICY_MODES = ['audit'] as const;
export type PolicyMode = (typeof POLICY_MODES)[number];
/** Where an assignment applies (0118 CHECKs the same list, in order). */
export const ASSIGNMENT_SCOPES = ['global', 'customer', 'site', 'group', 'os', 'deviceType', 'endpoint'] as const;
export type AssignmentScope = (typeof ASSIGNMENT_SCOPES)[number];
/** The operating systems an assignment may name: the platforms the catalog has controls for. */
export const OS_VALUES = ['windows', 'macos', 'linux'] as const satisfies readonly ControlPlatform[];
export type OsValue = (typeof OS_VALUES)[number];
/** The device types an assignment may name: the computer's device class, without UNKNOWN. */
export const DEVICE_TYPES = ['workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host'] as const;
export type DeviceType = (typeof DEVICE_TYPES)[number];
/** What a revision may say about one control. */
export const SETTING_VALUES = ['required', 'not_required'] as const;
export type SettingValue = (typeof SETTING_VALUES)[number];
/**
 * 0.128 (sec.policy-authority, §121): who a policy says manages a control.
 *   rem0te           Rem0te is to be the authority. Another authority found
 *                    managing it is flagged as a conflict, never fought.
 *   external_audit   (the default) another authority may manage it: the
 *                    control is judged as usual and shown as managed by it;
 *                    a failure while it manages it is flagged as a conflict.
 *   external_ignore  where another authority manages it, the control is left
 *                    out of compliance and counted apart, never compliant.
 * A revision stores only a value other than the default, so every 0.127
 * revision keeps its document and digest byte for byte.
 */
export const AUTHORITY_SETTINGS = ['rem0te', 'external_audit', 'external_ignore'] as const;
export type AuthoritySetting = (typeof AUTHORITY_SETTINGS)[number];
export const DEFAULT_AUTHORITY: AuthoritySetting = 'external_audit';
/** Per control on one device. `external_ignored` (0.128): another authority manages it and the policy says to ignore it there. */
export const CONTROL_COMPLIANCE = ['compliant', 'not_compliant', 'unknown', 'excepted', 'not_applicable', 'not_required', 'conflict', 'external_ignored'] as const;
export type ControlCompliance = (typeof CONTROL_COMPLIANCE)[number];
/** Per device (for all its policies, or for one). Worst first. */
export const DEVICE_COMPLIANCE = ['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement'] as const;
export type DeviceCompliance = (typeof DEVICE_COMPLIANCE)[number];

export const REVISION_SCHEMA = 1;
export const NAME_MIN = 3;
export const NAME_MAX = 80;
export const REASON_MIN = 3;
export const REASON_MAX = 500;
/** The digest's domain prefix: a revision's digest is never another document's. */
export const DIGEST_PREFIX = 'rem0te-security-policy-v1\n';

/** The precedence scope each assignment scope ranks as (a customer is the 0.35 `business`). */
export const SCOPE_AS: Readonly<Record<AssignmentScope, WidePolicyScope>> = {
  global: 'global', customer: 'business', site: 'site', group: 'group', os: 'os', deviceType: 'deviceType', endpoint: 'endpoint',
};

// ── Words ───────────────────────────────────────────────────────────────────

const CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202A-\u202E\u2066-\u2069]/; // eslint-disable-line no-control-regex -- refusing them is the point

/** A policy name, trimmed, 3–80 characters, one line, no control or bidi characters; or null. */
export function cleanName(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  if (t.length < NAME_MIN || t.length > NAME_MAX || /[\r\n\t]/.test(t) || CONTROL_CHARS.test(t)) return null;
  return t;
}

/** Why a revision was made, trimmed, 3–500 characters, no control or bidi characters; or null. */
export function cleanReason(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  if (t.length < REASON_MIN || t.length > REASON_MAX || CONTROL_CHARS.test(t)) return null;
  return t;
}

// ── Revisions ───────────────────────────────────────────────────────────────

export interface PolicySetting { control: string; value: SettingValue; authority?: Exclude<AuthoritySetting, 'external_audit'> }
export interface RevisionDoc { schema: typeof REVISION_SCHEMA; settings: PolicySetting[] }
export type RevisionProblem =
  | 'not_an_object' | 'unknown_field' | 'bad_schema' | 'no_settings' | 'too_many_settings' | 'bad_setting'
  | 'unknown_control' | 'not_a_setting' | 'bad_value' | 'duplicate_control' | 'bad_authority' | 'conflicting_choice';
export type ParsedRevision = { ok: true; doc: RevisionDoc } | { ok: false; problem: RevisionProblem; control?: string };

const ORDER = new Map(CONTROLS.map((c, i) => [c.id, i]));
/**
 * 0.267 (sec.removable-storage, §270): the removable-storage modes, one
 * control each. A revision requires at most one of them, and where a
 * device's effective policy would require two (from different assignments),
 * those settings are a conflict, never judged.
 */
export const STORAGE_CHOICE = ['win.removable_storage.blocked', 'win.removable_storage.read_only', 'win.removable_storage.allowed'] as const;
/** The mode each choice control asks for (windows.storage.removable's mode). */
export const STORAGE_CHOICE_MODE: Readonly<Record<(typeof STORAGE_CHOICE)[number], 'block' | 'read_only' | 'allow'>> = {
  'win.removable_storage.blocked': 'block', 'win.removable_storage.read_only': 'read_only', 'win.removable_storage.allowed': 'allow',
};
const isChoice = (id: string) => (STORAGE_CHOICE as readonly string[]).includes(id);
/** Whether a control may appear in a policy: it is in the catalog and declares a desired value. */
export const settable = (c: Control | undefined): boolean => !!c && c.desired === 'state';
/** The controls a policy may name, in catalog order. */
export function settableControls(): Control[] { return CONTROLS.filter((c) => settable(c)); }

const plain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Check a revision document strictly: exactly `schema` (1) and `settings`,
 * each setting exactly `control` and `value`, every control a settable
 * catalog control, no control twice, at least one setting. Nothing is
 * repaired or dropped: anything else is refused with its problem. The
 * returned document is in catalog order, so the same choices always have
 * the same digest.
 */
export function parseRevision(raw: unknown): ParsedRevision {
  if (!plain(raw)) return { ok: false, problem: 'not_an_object' };
  if (Object.keys(raw).some((k) => k !== 'schema' && k !== 'settings')) return { ok: false, problem: 'unknown_field' };
  if (raw.schema !== REVISION_SCHEMA) return { ok: false, problem: 'bad_schema' };
  if (!Array.isArray(raw.settings) || raw.settings.length === 0) return { ok: false, problem: 'no_settings' };
  if (raw.settings.length > CONTROLS.length) return { ok: false, problem: 'too_many_settings' };
  const seen = new Set<string>();
  const out: PolicySetting[] = [];
  for (const s of raw.settings) {
    if (!plain(s) || Object.keys(s).some((k) => k !== 'control' && k !== 'value' && k !== 'authority') || typeof s.control !== 'string') return { ok: false, problem: 'bad_setting' };
    const c = controlById(s.control);
    if (!c) return { ok: false, problem: 'unknown_control', control: s.control.slice(0, 80) };
    if (!settable(c)) return { ok: false, problem: 'not_a_setting', control: c.id };
    if (!(SETTING_VALUES as readonly unknown[]).includes(s.value)) return { ok: false, problem: 'bad_value', control: c.id };
    // 0.128: an authority, when given, is one of the three; the default is not stored, so a 0.127 document keeps its digest.
    if (s.authority !== undefined && !(AUTHORITY_SETTINGS as readonly unknown[]).includes(s.authority)) return { ok: false, problem: 'bad_authority', control: c.id };
    if (seen.has(c.id)) return { ok: false, problem: 'duplicate_control', control: c.id };
    seen.add(c.id);
    const authority = s.authority === undefined || s.authority === DEFAULT_AUTHORITY ? null : (s.authority as Exclude<AuthoritySetting, 'external_audit'>);
    out.push(authority ? { control: c.id, value: s.value as SettingValue, authority } : { control: c.id, value: s.value as SettingValue });
  }
  // 0.267: a device is in one removable-storage mode, so a revision requires at most one.
  const chosen = out.filter((x) => isChoice(x.control) && x.value === 'required');
  if (chosen.length > 1) return { ok: false, problem: 'conflicting_choice', control: chosen[1].control };
  out.sort((a, b) => ORDER.get(a.control)! - ORDER.get(b.control)!);
  return { ok: true, doc: { schema: REVISION_SCHEMA, settings: out } };
}

/** Plain words for each problem, for the API's 400 and the import dialog. */
export const REVISION_PROBLEM_TEXT: Readonly<Record<RevisionProblem, string>> = {
  not_an_object: 'A revision is a JSON object with "schema" and "settings".',
  unknown_field: 'A revision has exactly two fields, "schema" and "settings".',
  bad_schema: `"schema" must be ${REVISION_SCHEMA}.`,
  no_settings: 'A revision needs at least one setting.',
  too_many_settings: 'A revision names each control at most once.',
  bad_setting: 'Each setting is { "control": "<control id>", "value": "required" | "not_required" }, with an optional "authority".',
  unknown_control: 'A setting names a control that is not in the catalog.',
  not_a_setting: 'A setting names a control that reports an observation, not a setting, so a policy cannot require it.',
  bad_value: 'A setting\'s value must be "required" or "not_required".',
  duplicate_control: 'A setting names the same control twice.',
  bad_authority: 'A setting\'s authority must be "rem0te", "external_audit" or "external_ignore".',
  conflicting_choice: 'A revision requires at most one removable-storage mode (block, read-only or allow).',
};

/** A setting's authority, with the default filled in. */
export const authorityOf = (s: Pick<PolicySetting, 'authority'>): AuthoritySetting => s.authority ?? DEFAULT_AUTHORITY;

function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
}
/** sha256 over the prefix and the canonical JSON of a parsed revision. */
export function digestOf(doc: RevisionDoc): string {
  return createHash('sha256').update(DIGEST_PREFIX + canonical(doc)).digest('hex');
}

// ── Device facts ────────────────────────────────────────────────────────────

/** A computer's device type from its device class; UNKNOWN (or anything else) is no type. */
export function deviceTypeOf(deviceClass: string | null | undefined): DeviceType | null {
  const t = (deviceClass ?? '').toLowerCase();
  return (DEVICE_TYPES as readonly string[]).includes(t) ? (t as DeviceType) : null;
}

export interface DeviceFacts {
  id: string;
  customerId: string | null;
  siteId: string | null;
  groupIds: ReadonlySet<string> | readonly string[];
  /** windows, macos or linux; null when the platform is not known. */
  os: OsValue | null;
  deviceType: DeviceType | null;
}

// ── Assignments and the effective policy ────────────────────────────────────

export interface AssignmentFacts {
  id: string;
  policyId: string;
  scopeKind: AssignmentScope | string;
  customerId: string | null;
  siteId: string | null;
  groupId: string | null;
  endpointId: string | null;
  /** The OS or device type, for those two scopes. */
  value: string | null;
  exclude: boolean;
}
export interface PolicyFacts {
  id: string;
  name: string;
  /** The business it belongs to; null for a Platform Admin's global policy. */
  customerId: string | null;
  /** Its latest revision. */
  revision: number;
  digest: string;
  settings: readonly PolicySetting[];
}

/** Does this assignment cover this computer? An unknown scope kind covers nothing. */
export function assignmentApplies(a: AssignmentFacts, d: DeviceFacts): boolean {
  if (!(ASSIGNMENT_SCOPES as readonly string[]).includes(a.scopeKind)) return false;
  const scope = SCOPE_AS[a.scopeKind as AssignmentScope];
  // A business's assignment never reaches another business's computer, whatever its kind.
  if (a.customerId && a.customerId !== d.customerId) return false;
  return appliesWide({ scope, customerId: a.customerId, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value }, d);
}

/** One assignment's say on one control. */
export interface Candidate {
  assignmentId: string;
  policyId: string;
  policyName: string;
  revision: number;
  scopeKind: AssignmentScope;
  value: SettingValue;
  /** 0.128: who this assignment's policy says manages the control (the default filled in). */
  authority: AuthoritySetting;
  /** How it fared: it won, it agrees with the winner at the same level, a more specific one beat it, or it disagrees at the same level. */
  outcome: 'won' | 'agrees' | 'more_specific' | 'conflict';
}
export interface EffectiveSetting {
  controlId: string;
  /** `set`: one value, decided. `conflict`: two or more values at the most specific level; not judged. */
  state: 'set' | 'conflict';
  /** The decided value; null in a conflict. */
  value: SettingValue | null;
  /** 0.128: the decided authority setting; null in a conflict. */
  authority: AuthoritySetting | null;
  candidates: Candidate[];
  /** Why, in one sentence. */
  reason: string;
}
export interface EffectivePolicy {
  /** Per control, in catalog order. */
  settings: EffectiveSetting[];
  /** Policies an exclusion removed from this computer, and the exclusion that did. */
  excluded: { policyId: string; policyName: string; assignmentId: string; scopeKind: AssignmentScope }[];
  /** Policies with at least one say here, in name order. */
  policies: { id: string; name: string; revision: number; digest: string }[];
  /** Settings of policies here for another platform than the computer's, not counted. */
  otherPlatform: number;
}

/** Words for a scope, for the reason sentence. */
export const SCOPE_WORDS: Readonly<Record<AssignmentScope, string>> = {
  global: 'every device', customer: 'the customer', site: 'the site', group: 'a device group the device is in',
  os: 'its operating system', deviceType: 'its device type', endpoint: 'this device',
};
const VALUE_WORDS: Readonly<Record<SettingValue, string>> = { required: 'requires', not_required: 'does not require' };
/** 0.128: an authority setting, in the conflict sentence. */
export const AUTHORITY_SETTING_WORDS: Readonly<Record<AuthoritySetting, string>> = {
  rem0te: 'Rem0te is the authority', external_audit: 'audit another authority', external_ignore: 'ignore it where another authority manages it',
};

/**
 * The effective policy for one computer: which assignments cover it, which
 * policies an exclusion removed, and per control the winning setting or a
 * conflict, with the reason. `policies` are the latest revisions; an
 * assignment of a policy not in the list is ignored.
 */
export function effectivePolicy(device: DeviceFacts, policies: readonly PolicyFacts[], assignments: readonly AssignmentFacts[]): EffectivePolicy {
  const byId = new Map(policies.map((p) => [p.id, p]));
  const covering = assignments.filter((a) => byId.has(a.policyId) && assignmentApplies(a, device));
  // Exclusions first: an exclusion of a policy anywhere it covers this computer removes the policy here.
  const excludedBy = new Map<string, AssignmentFacts>();
  for (const a of [...covering].filter((x) => x.exclude).sort((x, y) => cmp(x, y))) if (!excludedBy.has(a.policyId)) excludedBy.set(a.policyId, a);
  const live = covering.filter((a) => !a.exclude && !excludedBy.has(a.policyId));

  let otherPlatform = 0;
  const perControl = new Map<string, Candidate[]>();
  const used = new Map<string, PolicyFacts>();
  for (const a of live) {
    const p = byId.get(a.policyId)!;
    for (const s of p.settings) {
      const c = controlById(s.control);
      if (!c || !settable(c)) continue;
      if (device.os && c.platform !== device.os) { otherPlatform++; continue; }
      used.set(p.id, p);
      const list = perControl.get(c.id) ?? [];
      list.push({ assignmentId: a.id, policyId: p.id, policyName: p.name, revision: p.revision, scopeKind: a.scopeKind as AssignmentScope, value: s.value, authority: authorityOf(s), outcome: 'won' });
      perControl.set(c.id, list);
    }
  }

  const settings: EffectiveSetting[] = [];
  for (const c of CONTROLS) {
    const list = perControl.get(c.id);
    if (!list) continue;
    list.sort((x, y) => comparePrecedence({ id: x.assignmentId, scope: SCOPE_AS[x.scopeKind] }, { id: y.assignmentId, scope: SCOPE_AS[y.scopeKind] }));
    const top = WIDE_SCOPE_RANK[SCOPE_AS[list[0].scopeKind]];
    const atTop = list.filter((x) => WIDE_SCOPE_RANK[SCOPE_AS[x.scopeKind]] === top);
    // 0.128: the same value under a different authority is a different thing to say, so it is a conflict too.
    const values = new Set(atTop.map((x) => `${x.value}|${x.authority}`));
    if (values.size > 1) {
      const candidates = list.map((x): Candidate => ({ ...x, outcome: WIDE_SCOPE_RANK[SCOPE_AS[x.scopeKind]] === top ? 'conflict' : 'more_specific' }));
      settings.push({ controlId: c.id, state: 'conflict', value: null, authority: null, candidates, reason: conflictReason(candidates) });
      continue;
    }
    const candidates = list.map((x, i): Candidate => ({ ...x, outcome: i === 0 ? 'won' : WIDE_SCOPE_RANK[SCOPE_AS[x.scopeKind]] === top ? 'agrees' : 'more_specific' }));
    settings.push({ controlId: c.id, state: 'set', value: list[0].value, authority: list[0].authority, candidates, reason: setReason(candidates) });
  }
  // 0.267 (§270): two removable-storage modes required here, from different assignments: a conflict on each, never a winner.
  const choices = settings.filter((x) => isChoice(x.controlId) && x.state === 'set' && x.value === 'required');
  if (choices.length > 1) {
    const says = choices.map((x) => `${x.candidates[0].policyName} requires ${controlById(x.controlId)!.title.replace(/^Removable storage: /, '')}`);
    for (const x of choices) {
      x.state = 'conflict'; x.value = null; x.authority = null;
      x.candidates = x.candidates.map((c) => (c.outcome === 'won' || c.outcome === 'agrees' ? { ...c, outcome: 'conflict' } : c));
      x.reason = `Conflict: ${says.join(' but ')} for removable storage; a device is in one mode. It is not judged until one of these assignments changes.`;
    }
  }
  return {
    settings,
    excluded: [...excludedBy.entries()].map(([policyId, a]) => ({ policyId, policyName: byId.get(policyId)!.name, assignmentId: a.id, scopeKind: a.scopeKind as AssignmentScope }))
      .sort((x, y) => x.policyName.localeCompare(y.policyName) || (x.policyId < y.policyId ? -1 : 1)),
    policies: [...used.values()].map((p) => ({ id: p.id, name: p.name, revision: p.revision, digest: p.digest }))
      .sort((x, y) => x.name.localeCompare(y.name) || (x.id < y.id ? -1 : 1)),
    otherPlatform,
  };
}

function cmp(x: AssignmentFacts, y: AssignmentFacts): number {
  const sx = SCOPE_AS[x.scopeKind as AssignmentScope] ?? 'global', sy = SCOPE_AS[y.scopeKind as AssignmentScope] ?? 'global';
  return comparePrecedence({ id: x.id, scope: sx }, { id: y.id, scope: sy });
}

const who = (c: Candidate) => `${c.policyName} (assigned to ${SCOPE_WORDS[c.scopeKind]})`;

/** One sentence: what governs this control and what it was ahead of. */
function setReason(cands: Candidate[]): string {
  const w = cands[0];
  const lead = `${who(w)} ${VALUE_WORDS[w.value]} it`;
  const agree = cands.filter((c) => c.outcome === 'agrees');
  const below = cands.filter((c) => c.outcome === 'more_specific');
  const parts: string[] = [];
  if (agree.length) parts.push(`${agree.map(who).join(', ')} say${agree.length === 1 ? 's' : ''} the same at the same level`);
  if (below.length) parts.push(`it is more specific than ${below.map(who).join(', ')}`);
  return parts.length ? `${lead}; ${parts.join('; and ')}.` : `${lead}; nothing else applies here.`;
}

/** One sentence: who disagrees, at which level. Never a winner. */
function conflictReason(cands: Candidate[]): string {
  const top = cands.filter((c) => c.outcome === 'conflict');
  const level = SCOPE_WORDS[top[0].scopeKind];
  const sameValue = new Set(top.map((c) => c.value)).size === 1;
  const says = (c: Candidate) => (sameValue ? `${c.policyName} says ${AUTHORITY_SETTING_WORDS[c.authority]}` : `${c.policyName} ${VALUE_WORDS[c.value]} it`);
  return `Conflict: at the same level (${level}), ${top.map(says).join(' but ')}. It is not judged until one of these assignments changes.`;
}

// ── Compliance ──────────────────────────────────────────────────────────────

/** A stored finding, as compliance needs it. */
export interface FindingFacts {
  status: string;
  checkedAt: number | null;
  /** An exception holds on it now (security-exceptions.service.ts holdingFor). */
  excepted: boolean;
  /** 0.128: who manages its setting on the device, as it reads now (controls.ts effectiveAuthority); absent is unknown. */
  authority?: Authority;
}

/**
 * One control on one device, against its effective setting. A conflict is
 * a conflict; not required is not judged; otherwise only a current pass is
 * compliant. Stale and unknown are unknown, not applicable is not
 * applicable, a current failure is not compliant unless an exception holds
 * on it (excepted). A computer whose operating system is not known, or a
 * control of another platform, is unknown: never compliant.
 */
export function controlCompliance(setting: Pick<EffectiveSetting, 'controlId' | 'state' | 'value'>, finding: FindingFacts | null, os: OsValue | null, now: number): ControlCompliance {
  if (setting.state === 'conflict') return 'conflict';
  if (setting.value === 'not_required') return 'not_required';
  const c = controlById(setting.controlId);
  if (!c || !os || c.platform !== os || !finding) return 'unknown';
  const eff = effectiveStatus(c, finding.status, finding.checkedAt, now);
  if (eff === 'pass') return 'compliant';
  if (eff === 'fail') return finding.excepted ? 'excepted' : 'not_compliant';
  if (eff === 'not_applicable') return 'not_applicable';
  return 'unknown';
}

/**
 * A device's state over a set of control results: a conflict first, then
 * any failure, then anything unknown, then anything excepted; compliant only
 * when at least one required control was judged and every other was
 * compliant, not applicable or not required. Nothing required: no
 * requirement (never "compliant").
 */
export function deviceCompliance(results: readonly ControlCompliance[]): DeviceCompliance {
  const has = (s: ControlCompliance) => results.includes(s);
  if (has('conflict')) return 'conflict';
  if (has('not_compliant')) return 'not_compliant';
  if (has('unknown')) return 'unknown';
  if (has('excepted')) return 'excepted';
  if (has('compliant')) return 'compliant';
  return 'no_requirement';
}

/** The settings one policy has a say in on this device: it won, agrees, or is part of the conflict. */
export function settingsOfPolicy(eff: EffectivePolicy, policyId: string): EffectiveSetting[] {
  return eff.settings.filter((s) => s.candidates.some((c) => c.policyId === policyId && c.outcome !== 'more_specific'));
}

/** Count devices by state, every state present (zero when none). */
export function tally(states: readonly DeviceCompliance[]): Record<DeviceCompliance, number> {
  const out = Object.fromEntries(DEVICE_COMPLIANCE.map((s) => [s, 0])) as Record<DeviceCompliance, number>;
  for (const s of states) out[s]++;
  return out;
}

// ── Authority (0.128, sec.policy-authority, §121) ───────────────────────────

/**
 * A conflict with another authority, flagged and never fought (nothing is
 * sent to a device, now or under a later enforce mode, to win it):
 *   authority  the policy names Rem0te the authority, and another manages it;
 *   value      another authority manages it, and the device does not have
 *              what the policy requires.
 */
export type AuthorityConflict = 'authority' | 'value';
export interface AuthorityJudgement {
  compliance: ControlCompliance;
  /** Who manages it on the device now (a stale or missing reading is unknown). */
  authority: Authority;
  /** Another authority manages it. */
  external: boolean;
  conflict: AuthorityConflict | null;
}

/**
 * One control's compliance with the policy's authority setting applied on
 * top of controlCompliance's answer (which it never changes for a control
 * no other authority manages). Only a required, decided setting is
 * affected:
 *   - external_ignore: where another authority manages it, the control is
 *     `external_ignored`: left out, counted apart, never compliant. Where it
 *     cannot be told whether one does (unknown), a pass or a failure is
 *     unknown, because it might have been left out;
 *   - rem0te: judged as usual, and another authority is a conflict;
 *   - external_audit (the default): judged as usual, and a failure while
 *     another authority manages it is a conflict.
 */
export function authorityCompliance(base: ControlCompliance, setting: Pick<EffectiveSetting, 'state' | 'value' | 'authority'>, found: Authority | null): AuthorityJudgement {
  const authority: Authority = found ?? 'unknown';
  const external = EXTERNAL_AUTHORITIES.includes(authority);
  if (setting.state === 'conflict' || setting.value !== 'required' || base === 'conflict' || base === 'not_required') return { compliance: base, authority, external, conflict: null };
  const want = setting.authority ?? DEFAULT_AUTHORITY;
  if (want === 'external_ignore') {
    if (external) return { compliance: 'external_ignored', authority, external, conflict: null };
    if (authority === 'unknown' && (base === 'compliant' || base === 'not_compliant')) return { compliance: 'unknown', authority, external, conflict: null };
    return { compliance: base, authority, external, conflict: null };
  }
  if (want === 'rem0te') return { compliance: base, authority, external, conflict: external ? 'authority' : null };
  return { compliance: base, authority, external, conflict: external && base === 'not_compliant' ? 'value' : null };
}

// ── Drift (0.128, sec.policy-drift, §121) ───────────────────────────────────

/** What a drift row records per device and policy: the device states, and `not_covered` once a policy stops reaching it (0119 CHECKs the same list, in order). */
export const DRIFT_STATES = ['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement', 'not_covered'] as const satisfies readonly (DeviceCompliance | 'not_covered')[];
export type DriftState = (typeof DRIFT_STATES)[number];

/**
 * Whether a new drift row is written: only when the state changed. A policy
 * that never reached a device starts no history by not reaching it. History
 * only: nothing raises an alert, sends a notification or calls a webhook on
 * a change (sec.policy-drift-alerts is planned).
 */
export function driftChange(prev: DriftState | null, next: DriftState): boolean {
  if (prev === next) return false;
  return !(prev === null && next === 'not_covered');
}

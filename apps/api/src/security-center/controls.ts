/**
 * The security control catalog (0.120, sec.assessment-windows; design:
 * docs/security-center-design.md §3.1–3.2).
 *
 * A control is one row of this closed list. It names the collector key that
 * supplies its evidence and the path within the stored (sanitised) result,
 * and its `judge` turns that evidence into pass, fail, unknown or
 * not_applicable, with one line of evidence and a `basis` — the exact facts
 * it decided on, which the fingerprint is taken over.
 *
 * Pure: it imports node:crypto and two pure modules (interpret.ts and
 * catalog.ts), reads no clock (the evidence time is passed in) and
 * touches no database. The unit test (scripts/unit-security-findings.mjs)
 * runs exactly what the API runs, and §114 checks the imports.
 *
 * The rules that matter most:
 *   - **Unknown is never pass.** A value the device could not read, a check
 *     that did not run and a result too large to keep are unknown.
 *   - **Stale is unknown.** A finding older than its control's freshness
 *     limit is shown as unknown (`effectiveStatus`), whatever it said.
 *   - **A Windows default is said out loud.** Where a registry value is not
 *     set and Windows documents what it does then, the judge uses that and
 *     its evidence says "not set; Windows default …". Where Windows does not
 *     say (RunAsPPL on Windows 11), not set is unknown.
 *   - **The existing five checks are judged as the Diagnostics tab judges
 *     them** (interpret.ts): healthy is pass, warning and critical are fail,
 *     unsupported is not applicable, unknown is unknown.
 *
 * 0.126 (sec.assessment-posix): every control names its `platform`. The
 * macOS and Linux controls read the facts the read-only agents report with
 * their inventory (key `agent_inventory`, parsed by posix-facts.ts), and a
 * missing fact is unknown there too. A default is used only where the
 * software documents it (OpenSSH, APT, dnf-automatic), and the evidence says
 * so. Windows' controls and their judges are unchanged, so CONTROLS_VERSION
 * is unchanged and no Windows fingerprint moves.
 */
import { createHash } from 'node:crypto';
import { interpret, THRESHOLDS, type HealthState } from '../diagnostics-catalog/interpret';
import { APPLOCKER_COLLECTIONS, DC_CLASSES, DEVICE_CONTROL_MIN_AGENT, dcValueId, type DcAccessKind, type RegState } from '../diagnostics-catalog/catalog';

/** 0.313 (sec.device-control-sources): the removable-disk class GUID, as a Custom Classes list holds it (upper case). */
const REMOVABLE_DISK_CLASS = '{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}';

export const CONTROL_STATUSES = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];
export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
/** The nine scoring categories (design §3.1, §3.4). */
export const CATEGORIES = ['identity', 'endpoint_protection', 'patching', 'network', 'encryption', 'hardening', 'logging', 'application', 'configuration'] as const;
export type Category = (typeof CATEGORIES)[number];
/** Who sets the value, when the device says so. */
export const MANAGED_BY = ['group_policy', 'mdm'] as const;
export type ManagedBy = (typeof MANAGED_BY)[number];
/** How the evidence was collected: the collector key's family. */
export const METHODS = ['palette_v1', 'baseline_v1', 'inventory_v1'] as const;
export type Method = (typeof METHODS)[number];
/** The platforms a control can be for (0.126). A control is judged, scored and shown only on its own platform. */
export const CONTROL_PLATFORMS = ['windows', 'macos', 'linux'] as const;
export type ControlPlatform = (typeof CONTROL_PLATFORMS)[number];
/** 0.127: the kinds of desired value a control can declare. One today: the control's own secure state. */
export const DESIRED_KINDS = ['state'] as const;
export type DesiredKind = (typeof DESIRED_KINDS)[number];
/** The collector key of the macOS and Linux controls: the security facts of the agent's inventory pass. */
export const INVENTORY_KEY = 'agent_inventory';

/**
 * 0.170 (§160): the antivirus products the catalog reads, by name. Windows'
 * Defender controls read Microsoft Defender Antivirus (Get-MpComputerStatus,
 * Get-MpPreference); macOS reads XProtect, Apple's built-in scanner; Linux
 * reads ClamAV. Other vendors' agents are not read (sec.posix-av-vendors).
 */
export const ANTIVIRUS_PROVIDERS = { defender: 'Microsoft Defender Antivirus', xprotect: 'XProtect', clamav: 'ClamAV' } as const;
export type AntivirusProvider = keyof typeof ANTIVIRUS_PROVIDERS;
/**
 * What an administrator count from an agent before 0.180 leaves out: it sends
 * no `adminSources` (0.170, §160). From 0.180 (sec.posix-admin-group-complete,
 * §170) the agents count every source, and a count is partial only when one
 * could not be read or followed (ADMIN_SOURCES_PARTIAL).
 */
export const PARTIAL_ADMIN_COUNT = {
  macos: 'Partial count: an agent before 0.180 counts only direct members of the admin group. Members of nested groups (a directory group inside admin) and accounts whose primary group is admin are not.',
  linux: 'Partial count: an agent before 0.180 counts only members listed in the sudo and wheel groups. Accounts whose primary group is sudo or wheel, sudoers lines (/etc/sudoers and /etc/sudoers.d) and nested groups are not.',
} as const;
/** 0.180 (§170): what a count whose `adminSources` is not `all` could not read. The count is then a floor. */
export const ADMIN_SOURCES_PARTIAL = {
  partial: 'Partial count: something that names administrators could not be followed (a netgroup, a non-Unix or quoted group, a nested include, a directory group that was not found, or the account list), so there may be more.',
  unreadable: 'Partial count: the sudoers files could not be read (the agent is not running as root), so there may be more.',
} as const;

/**
 * 0.180 (§170): the partial note of one reading of a counting control, from
 * the basis it was judged on: none when every source was read, the reason
 * when one was not, and the pre-0.180 note when the agent sent no sources.
 */
export function partialNote(c: Pick<Control, 'partial'>, basis: unknown): string | null {
  if (!c.partial) return null;
  const s = basis && typeof basis === 'object' ? (basis as Record<string, unknown>).adminSources : undefined;
  if (s === 'all') return null;
  if (s === 'partial' || s === 'unreadable') return ADMIN_SOURCES_PARTIAL[s];
  return c.partial;
}

/**
 * 0.170 (§160): a control's title with its antivirus product named, for
 * reports that print one line per control. From 0.180 (§170) a count is
 * partial per reading, not per control, so the title no longer says so; the
 * device's finding does (partialNote).
 */
export function labelledTitle(c: Pick<Control, 'title' | 'provider'>): string {
  const p = c.provider ? ANTIVIRUS_PROVIDERS[c.provider] : null;
  return `${c.title}${p && !c.title.includes(p) ? ` (${p})` : ''}`;
}

/**
 * 0.254 (sec.edr-integrations, §256): the antivirus product a stored finding
 * was judged on, by name. A Defender control judged on a third-party product
 * that Windows Security Center lists (interpret.ts thirdPartyAntivirus) names
 * that product, from the stored finding's basis (only its `product`, never
 * the rest); otherwise the control's own provider (ANTIVIRUS_PROVIDERS), or
 * null. `row` is the stored finding, or none.
 */
export function providerOf(c: Pick<Control, 'provider'> | null | undefined, row: { basis?: unknown } | null | undefined): string | null {
  const b = row?.basis && typeof row.basis === 'object' && !Array.isArray(row.basis) ? (row.basis as Record<string, unknown>) : {};
  if (c?.provider === 'defender' && typeof b.product === 'string' && b.product) return `${b.product.slice(0, 300)} (Windows Security Center)`;
  return c?.provider ? ANTIVIRUS_PROVIDERS[c.provider] : null;
}

/** Bumped when a judge or a threshold changes. Part of every basis, so a changed rule is a changed fingerprint. */
export const CONTROLS_VERSION = 1;
/** Every control's freshness limit: four days, so a device off over a weekend is not stale on Monday. */
export const DEFAULT_FRESHNESS_MS = 4 * 86_400_000;

/**
 * 0.128 (sec.policy-authority, §121): who manages a control's setting on
 * the device, as a finding records it (0119 CHECKs the same list, in order).
 *
 *   none             every place another authority would leave a value was
 *                    read, and none is there: no other authority detected;
 *   group_policy     a Group Policy value is present;
 *   mdm              an MDM (Intune or another) value is present; named
 *                    before Group Policy, because an MDM's ADMX-backed
 *                    policy writes the Group Policy value too;
 *   configmgr        Defender says Configuration Manager set it;
 *   defender_portal  Defender says the Microsoft Defender portal set it;
 *   unknown          something could not be read, the agent is too old to
 *                    say, or the setting can be managed in a way that leaves
 *                    nothing Windows reports (the control says how).
 *
 * There is no "rem0te": Rem0te sets nothing in audit mode, and whether
 * Rem0te is to be the authority is a policy's setting, never a fact read
 * from a device. Unknown is never none.
 */
export const AUTHORITIES = ['none', 'group_policy', 'mdm', 'configmgr', 'defender_portal', 'unknown'] as const;
export type Authority = (typeof AUTHORITIES)[number];
/** The external authorities: everything but none and unknown. */
export const EXTERNAL_AUTHORITIES: readonly Authority[] = ['group_policy', 'mdm', 'configmgr', 'defender_portal'];
/**
 * Where a control's authority is read, in the security_baseline result:
 * a REG_VALUES entry's Group Policy and MDM values, a DEFENDER_HINTS entry,
 * an AUTHORITY_HINTS entry (0.128), or Defender's tamper protection source.
 *
 * 0.145 (sec.posix-authority, §137): the read-only agents' presence facts
 * (posix-facts.ts), read from the parsed inventory facts:
 *   profile  a macOS managed preference for this setting, left by a
 *            configuration profile (an MDM's, or one installed by hand):
 *            `yes` names mdm, as a Windows PolicyManager value does;
 *   trace    a trace that something manages the whole computer without
 *            naming this setting (MDM enrollment, any configuration
 *            profile, a Puppet, Chef or Salt agent, a scheduled
 *            ansible-pull, Landscape): `yes` can only make it unknown,
 *            never name an authority (the 0.142 signal rule).
 * Either one `no` counts as read and absent; missing is unread.
 */
export type AuthoritySource = { reg: string } | { defender: string } | { hint: string } | { tamper: true } | { profile: string } | { trace: string };
export interface AuthorityDetection {
  sources: readonly AuthoritySource[];
  /** Set when another authority can manage this setting without leaving anything Windows reports: then nothing found is unknown, not none. */
  undetectable?: string;
}

export interface Judgement {
  status: ControlStatus;
  /** One line, plain words. */
  evidence: string;
  /** The exact facts decided on. Canonical JSON of [id, status, basis] is the fingerprint. */
  basis: Record<string, unknown>;
  managedBy: ManagedBy | null;
}

export interface Control {
  id: string;
  platform: ControlPlatform;
  category: Category;
  severity: Severity;
  /** A failed critical control caps the posture score (design §3.4, S2). */
  critical: boolean;
  /**
   * 0.127 (security policies, sec.policy-engine, §120): what a security
   * policy may say about this control. `state` means the control's title is
   * a setting someone chooses (a firewall profile on, SMB 1.0 off), so a
   * policy may require it or say it is not required here. A control without
   * one is an observation, not a setting (signature age, a recent scan, the
   * TPM, how many administrators, how many exclusions), and no policy may
   * name it.
   */
  desired?: DesiredKind;
  /**
   * 0.128 (sec.policy-authority, §121): how another authority managing this
   * setting is detected. Every settable Windows control declares it (the
   * unit test checks), and from 0.145 (sec.posix-authority, §137) every
   * settable macOS and Linux control too, from the agents' presence facts;
   * a control without one records what its own judge says (managedBy), or
   * unknown.
   */
  authority?: AuthorityDetection;
  /**
   * 0.170 (§160): the antivirus product this control reads, named in the
   * findings, their evidence and the Center (ANTIVIRUS_PROVIDERS). Absent
   * for a control that reads no antivirus product.
   */
  provider?: AntivirusProvider;
  /**
   * 0.170 (§160): set on a count that may leave members out, in words: what
   * an agent before 0.180 does not count. From 0.180 (§170) whether one
   * reading is partial is decided from its basis (partialNote), and the
   * console labels only that reading "Partial count".
   */
  partial?: string;
  /**
   * 0.267 (sec.removable-storage, §270): judged only when a security policy
   * names it, from the newest evidence, at the time it is asked
   * (SecurityPoliciesService); never stored as a finding, listed with a
   * device's findings or scored. For a choice where one option always fails
   * (removable storage: block, read-only or allow).
   */
  policyOnly?: true;
  title: string;
  why: string;
  fix: string;
  /** The collector key that supplies the evidence, and the path within its stored result. */
  key: string;
  path: string;
  method: Method;
  freshnessMs: number;
  judge(result: unknown, evidenceAt: string | null): Judgement;
}

type R = Record<string, unknown>;
const obj = (v: unknown): R => (v && typeof v === 'object' && !Array.isArray(v) ? (v as R) : {});
const judged = (status: ControlStatus, evidence: string, basis: R, managedBy: ManagedBy | null = null): Judgement => ({ status, evidence, basis: { v: CONTROLS_VERSION, ...basis }, managedBy });

// ── The existing palette checks, through interpret.ts ───────────────────────

const FROM_HEALTH: Record<HealthState, ControlStatus> = { healthy: 'pass', warning: 'fail', critical: 'fail', unknown: 'unknown', unsupported: 'not_applicable' };

/** A finding of interpret()'s for `key`, picked by `pick`, as a judgement. No such finding is unknown. */
function viaInterpret(key: string, pick: (f: { id: string; label: string }) => boolean) {
  return (result: unknown, evidenceAt: string | null): Judgement => {
    const r = obj(result);
    if (r.tooLarge === true) return judged('unknown', 'The result was too large to keep.', { key, finding: null });
    const i = interpret(key, result, evidenceAt);
    const f = i?.findings.find(pick);
    if (!i || !f) return judged('unknown', 'Not reported by this check.', { key, finding: null });
    // 0.254 (§256): the third-party product judged, when it was one, so the finding names it (providerOf).
    return judged(FROM_HEALTH[f.state], f.detail, { key, finding: f.id, state: f.state, detail: f.detail, ...(f.product ? { product: f.product } : {}) });
  };
}

// ── security_baseline ───────────────────────────────────────────────────────

interface Reading { state: RegState; value: number | null; policyState?: RegState; policyValue?: number | null; mdmState?: RegState }
const reading = (result: unknown, id: string): Reading => {
  const x = obj(obj(obj(result).registry)[id]);
  const st = typeof x.state === 'string' ? (x.state as RegState) : 'unreadable';
  return { state: st, value: typeof x.value === 'number' ? x.value : null, policyState: x.policyState as RegState | undefined, policyValue: typeof x.policyValue === 'number' ? x.policyValue : null, mdmState: x.mdmState as RegState | undefined };
};
const managed = (r: Reading): ManagedBy | null => (r.policyState === 'set' ? 'group_policy' : r.mdmState === 'set' ? 'mdm' : null);
/** The value Windows applies: the Group Policy value when one is set, else the local one. */
function effective(r: Reading): { kind: 'value'; value: number; source: 'policy' | 'local' } | { kind: 'absent' | 'nokey' | 'unreadable' } {
  if (r.policyState === 'set') return r.policyValue === null || r.policyValue === undefined ? { kind: 'unreadable' } : { kind: 'value', value: r.policyValue, source: 'policy' };
  if (r.policyState === 'unreadable') return { kind: 'unreadable' };
  if (r.state === 'set') return r.value === null ? { kind: 'unreadable' } : { kind: 'value', value: r.value, source: 'local' };
  return { kind: r.state === 'absent' ? 'absent' : r.state === 'nokey' ? 'nokey' : 'unreadable' };
}

interface RegRule {
  id: string;
  /** What not set means: Windows' documented default, or null when it is not known (then unknown). */
  defaultValue: number | null;
  /** The key missing altogether: a value, the same as absent ('absent'), or unknown (null). */
  nokey?: number | 'absent' | null;
  pass: (v: number) => boolean;
  says: (v: number) => string;
}
function regJudge(rule: RegRule) {
  return (result: unknown): Judgement => {
    if (obj(result).tooLarge === true) return judged('unknown', 'The result was too large to keep.', { value: rule.id, state: null });
    const r = reading(result, rule.id);
    const e = effective(r);
    const by = managed(r);
    const base = { value: rule.id, state: r.state, policyState: r.policyState ?? null };
    if (e.kind === 'unreadable') return judged('unknown', 'Could not be read on the device.', base, by);
    let v: number, source: string;
    if (e.kind === 'value') { v = e.value; source = e.source; }
    else {
      const nk = e.kind === 'nokey' ? (rule.nokey === undefined ? 'absent' : rule.nokey) : 'absent';
      if (nk === null) return judged('unknown', 'Not set, and Windows does not say what that means here.', { ...base, source: 'unset' }, by);
      if (nk === 'absent') {
        if (rule.defaultValue === null) return judged('unknown', 'Not set, and Windows does not say what that means here.', { ...base, source: 'unset' }, by);
        v = rule.defaultValue; source = 'default';
      } else { v = nk; source = 'nokey'; }
    }
    const ok = rule.pass(v);
    const words = rule.says(v);
    const evidence = source === 'default' ? `Not set; Windows' default: ${words}` : source === 'nokey' ? words : `${words}${source === 'policy' ? ' (set by Group Policy)' : ''}`;
    return judged(ok ? 'pass' : 'fail', evidence, { ...base, source, effective: v }, by);
  };
}

const sub = (result: unknown, k: string) => obj(obj(result)[k]);
const tooLarge = (result: unknown) => obj(result).tooLarge === true;

function defenderPref(field: string, hint: string, pass: (v: number) => boolean, says: (v: number) => string) {
  return (result: unknown): Judgement => {
    if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { field, read: null });
    const d = sub(result, 'defender');
    const h = obj(obj(d.hints)[hint]);
    const by: ManagedBy | null = h.policyState === 'set' ? 'group_policy' : h.mdmState === 'set' ? 'mdm' : null;
    if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { field, read: false });
    if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { field, read: true, supported: false });
    const v = d[field];
    if (typeof v !== 'number') return judged('unknown', 'Not reported by Defender.', { field, read: true, value: null }, by);
    return judged(pass(v) ? 'pass' : 'fail', says(v), { field, read: true, value: v }, by);
  };
}
const MODE: Record<number, string> = { 0: 'off', 1: 'on (block)', 2: 'audit only' };

// ── Machine certificates (0.140, sec.certificates, §132) ────────────────────
//
// The Personal (My) store's certificates as security_baseline reports them
// (catalog.ts CERT_FIELDS). The evidence time is passed in: an expiry is
// judged against the moment the store was read, never a clock. Unknown is
// never pass: an agent before 0.140 (nothing reported), an unread store, a
// list cut short, an unreadable expiry or an issuer that could not be traced
// is unknown unless a certificate already fails. A certificate replaced by a
// later one for the same subject and issuer (`renewed`) is not counted.

/** A certificate expiring within this many days fails win.certs.expiring. */
export const CERT_EXPIRING_DAYS = 30;
interface CertRow { thumbprint: string; notAfter: string | null; issuer: string | null; chain: string | null; renewed: boolean }
type CertRead = { ok: false; judgement: Judgement } | { ok: true; rows: CertRow[]; count: number; complete: boolean; anchorsRead: boolean; at: number };
function certsRead(result: unknown, evidenceAt: string | null, field: string): CertRead {
  const no = (evidence: string, basis: R): CertRead => ({ ok: false, judgement: judged('unknown', evidence, { field, ...basis }) });
  if (tooLarge(result)) return no('The result was too large to keep.', { certificates: null });
  const c = sub(result, 'certificates');
  if (c.reported !== true) return no('Not reported: the computer\'s agent is older than 0.140, which added the certificate read.', { reported: false });
  if (c.read !== true) return no('The computer\'s Personal certificate store could not be read.', { reported: true, read: false });
  if (typeof c.count !== 'number') return no('The number of certificates was not reported.', { reported: true, read: true, count: null });
  const at = evidenceAt ? Date.parse(evidenceAt) : NaN;
  if (!Number.isFinite(at)) return no('No time was recorded for the reading.', { reported: true, read: true, at: null });
  const rows = (Array.isArray(c.items) ? c.items : []).map(obj).filter((x) => typeof x.thumbprint === 'string').map((x): CertRow => ({
    thumbprint: x.thumbprint as string, notAfter: typeof x.notAfter === 'string' ? x.notAfter : null, issuer: typeof x.issuer === 'string' ? x.issuer : null,
    chain: typeof x.chain === 'string' ? x.chain : null, renewed: x.renewed === true,
  }));
  return { ok: true, rows, count: c.count, complete: rows.length >= c.count, anchorsRead: c.anchorsRead === true, at };
}
/** "Contoso Issuing CA (thumbprint 1A2B3C4D…, expires 2027-01-02)": the issuer's common name where it has one. */
function certWords(r: CertRow, verb: string): string {
  // A self-signed certificate's issuer is its subject, which the agent never sends.
  const cn = r.issuer ? (/(?:^|,\s*)CN=([^,]+)/.exec(r.issuer)?.[1] ?? r.issuer).trim() : r.chain === 'self_signed' ? 'Self-signed' : 'An unnamed issuer';
  return `${cn} (thumbprint ${r.thumbprint.slice(0, 8)}…${r.notAfter ? `, ${verb} ${r.notAfter.slice(0, 10)}` : ''})`;
}
const listed = (rs: CertRow[], verb: string) => `${rs.slice(0, 3).map((r) => certWords(r, verb)).join('; ')}${rs.length > 3 ? `; and ${rs.length - 3} more` : ''}`;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const certBasis = (rs: CertRow[]) => rs.map((r) => ({ thumbprint: r.thumbprint, notAfter: r.notAfter }));

/** Expired (`expired`) or expiring within CERT_EXPIRING_DAYS (`expiring`), among the certificates not renewed. */
function certExpiryJudge(which: 'expired' | 'expiring') {
  return (result: unknown, evidenceAt: string | null): Judgement => {
    const r = certsRead(result, evidenceAt, which);
    if (!r.ok) return r.judgement;
    const live = r.rows.filter((x) => !x.renewed);
    const t = (x: CertRow) => (x.notAfter ? Date.parse(x.notAfter) : NaN);
    const horizon = r.at + CERT_EXPIRING_DAYS * 86_400_000;
    const bad = live.filter((x) => Number.isFinite(t(x)) && (which === 'expired' ? t(x) <= r.at : t(x) > r.at && t(x) <= horizon));
    if (bad.length) {
      return judged('fail', which === 'expired'
        ? `${plural(bad.length, 'machine certificate has', 'machine certificates have')} expired and not been renewed: ${listed(bad, 'expired')}.`
        : `${plural(bad.length, 'machine certificate expires', 'machine certificates expire')} within ${CERT_EXPIRING_DAYS} days: ${listed(bad, 'expires')}.`,
      { field: which, count: r.count, certificates: certBasis(bad) });
    }
    if (!r.complete) return judged('unknown', `Only ${r.rows.length} of the ${r.count} certificates were reported, and none of those ${which === 'expired' ? 'has expired' : 'expires soon'}.`, { field: which, count: r.count, reported: r.rows.length });
    const undated = live.filter((x) => !Number.isFinite(t(x)));
    if (undated.length) return judged('unknown', `The expiry of ${plural(undated.length, 'certificate')} could not be read.`, { field: which, count: r.count, undated: undated.map((x) => x.thumbprint) });
    if (r.count === 0) return judged('pass', 'There are no certificates in the computer\'s Personal store.', { field: which, count: 0 });
    const renewed = r.rows.length - live.length;
    return judged('pass', `${which === 'expired' ? `None of the ${plural(live.length, 'current machine certificate')} has expired` : `None of the ${plural(live.length, 'current machine certificate')} expires within ${CERT_EXPIRING_DAYS} days`}${renewed ? ` (${renewed} replaced by a renewal not counted)` : ''}.`,
      { field: which, count: r.count });
  };
}

/** Every unexpired, unrenewed certificate traces by name to a trusted root on the device. */
function certTrustJudge(result: unknown, evidenceAt: string | null): Judgement {
  const r = certsRead(result, evidenceAt, 'trust');
  if (!r.ok) return r.judgement;
  if (!r.anchorsRead) return judged('unknown', 'The computer\'s trusted root and intermediate stores could not be read, so no issuer could be traced.', { field: 'trust', count: r.count, anchorsRead: false });
  const live = r.rows.filter((x) => !x.renewed && !(x.notAfter && Date.parse(x.notAfter) <= r.at));
  const bad = live.filter((x) => x.chain === 'self_signed' || x.chain === 'untrusted_root');
  if (bad.length) {
    const self = bad.filter((x) => x.chain === 'self_signed').length;
    return judged('fail', `${plural(bad.length, 'machine certificate does', 'machine certificates do')} not trace to a trusted root (${self} self-signed, ${bad.length - self} from an untrusted root): ${listed(bad, 'expires')}.`,
      { field: 'trust', count: r.count, certificates: bad.map((x) => ({ thumbprint: x.thumbprint, chain: x.chain })) });
  }
  if (!r.complete) return judged('unknown', `Only ${r.rows.length} of the ${r.count} certificates were reported, and none of those fails to trace to a trusted root.`, { field: 'trust', count: r.count, reported: r.rows.length });
  const untraced = live.filter((x) => x.chain !== 'root');
  if (untraced.length) {
    return judged('unknown', `The issuer of ${plural(untraced.length, 'certificate')} could not be traced to a root on this computer (Windows may still fetch a missing issuer when the certificate is used): ${listed(untraced, 'expires')}.`,
      { field: 'trust', count: r.count, untraced: untraced.map((x) => ({ thumbprint: x.thumbprint, chain: x.chain })) });
  }
  if (r.count === 0) return judged('pass', 'There are no certificates in the computer\'s Personal store.', { field: 'trust', count: 0 });
  return judged('pass', `Every current machine certificate (${live.length}) traces by name to a trusted root on this computer; signatures and revocation are not checked.`, { field: 'trust', count: r.count });
}

// ── Device control (0.243, sec.device-control, §239) ────────────────────────
//
// Removable-storage policy and application control, as security_baseline's
// deviceControl section reports them (catalog.ts DEVICE_CONTROL_VALUES and
// the AppLocker, AppIDSvc and Code Integrity reads). **Reported only**: Rem0te
// sets none of it. The rules:
//   - an unreadable value, an unread section, a mode outside the closed list
//     and an agent before 0.243 are `unknown`, never "allowed" or "blocked";
//   - a Deny_* value that is not set is `not_set`: no policy read here denies
//     it. That is a fact about the values read, not a claim that the device
//     allows it (per-user policy, Defender for Endpoint device control and
//     third-party tools are not read, and the evidence says so);
//   - a denial that was read decides, even beside an unread value: what was
//     read is enough to say a policy denies it.

/** One access right of one class, as read: denied (1), not denied (set to 0), not set (absent, or the key missing), unknown (unreadable or unreported). */
export const DC_STATES = ['denied', 'not_denied', 'not_set', 'unknown'] as const;
export type DcState = (typeof DC_STATES)[number];
/** The USB mass-storage driver: disabled (Start 4), enabled (0–3), not_registered (no USBSTOR key), unknown. */
export const USB_DRIVER_STATES = ['disabled', 'enabled', 'not_registered', 'unknown'] as const;
export type UsbDriverState = (typeof USB_DRIVER_STATES)[number];
/** An AppLocker collection's mode, in Rem0te's words; a mode outside APPLOCKER_MODES is unknown. */
export const APPLOCKER_STATES = ['enforced', 'audit', 'not_configured', 'unknown'] as const;
export type AppLockerState = (typeof APPLOCKER_STATES)[number];
/** Code Integrity (App Control for Business / WDAC) enforcement: 2 enforced, 1 audit, 0 off; anything else unknown. */
export const CI_STATES = ['enforced', 'audit', 'off', 'unknown'] as const;
export type CiState = (typeof CI_STATES)[number];

const NOT_REPORTED_DC = `Not reported: the computer's agent is older than ${DEVICE_CONTROL_MIN_AGENT.replace(/\.0$/, '')}, which added the device-control read.`;

/** A Deny_* (or Deny_All, or the MDM deny-write) reading as a DcState. Only `set` with a number decides; unreadable is unknown. */
export function dcState(reading: unknown): DcState {
  const x = obj(reading);
  if (x.state === 'set') return typeof x.value === 'number' ? (x.value === 1 ? 'denied' : 'not_denied') : 'unknown';
  if (x.state === 'absent' || x.state === 'nokey') return 'not_set';
  return 'unknown';
}
export function usbDriverState(reading: unknown): UsbDriverState {
  const x = obj(reading);
  if (x.state === 'set') return typeof x.value === 'number' ? (x.value === 4 ? 'disabled' : x.value >= 0 && x.value <= 3 ? 'enabled' : 'unknown') : 'unknown';
  if (x.state === 'nokey') return 'not_registered';
  // The service key exists without a Start value: Windows would not load it, but that is not something to guess.
  return 'unknown';
}
const CI_OF: Record<number, CiState> = { 0: 'off', 1: 'audit', 2: 'enforced' };
const ciState = (v: unknown): CiState => (typeof v === 'number' && Object.prototype.hasOwnProperty.call(CI_OF, v) ? CI_OF[v] : 'unknown');
const AL_OF: Record<string, AppLockerState> = { Enabled: 'enforced', AuditOnly: 'audit', NotConfigured: 'not_configured' };

export interface DeviceControlReport {
  reported: boolean;
  removableStorage: {
    denyAll: DcState;
    classes: { id: string; label: string; access: Partial<Record<DcAccessKind, DcState>> }[];
    mdmRemovableDiskWrite: DcState;
    usbStorageDriver: UsbDriverState;
  };
  applicationControl: {
    appLocker: { read: boolean; collections: { type: string; state: AppLockerState; rules: number | null }[]; error: string | null };
    appIdService: { read: boolean; running: boolean | null; status: string | null; startType: string | null; error: string | null };
    codeIntegrity: { read: boolean; kernel: CiState; usermode: CiState; error: string | null };
    /** 0.321 (sec.device-control-citool): App Control policies as CiTool lists them; null from an agent before 0.321. */
    policies: CiPolicies | null;
  };
  /** 0.313 (sec.device-control-sources): the sources 0.243 did not read; null from an agent before 0.313. */
  sources: null | DcSources;
}

/**
 * 0.321 (sec.device-control-citool, §86): one App Control policy as CiTool
 * lists it. `active` is CiTool's IsEnforced (in effect now, in either mode);
 * `mode` is audit or enforced from its options, unknown when they were not
 * given; `userMode` is whether its options turn on user-mode code integrity.
 */
export interface CiPolicyView { id: string; base: boolean | null; signed: boolean | null; system: boolean | null; active: boolean | null; mode: 'audit' | 'enforced' | 'unknown'; userMode: boolean | null }
export interface CiPolicies { read: boolean; total: number; policies: CiPolicyView[]; error: string | null }

function ciPolicies(v: unknown): CiPolicies | null {
  const x = obj(v);
  if (x.reported !== true) return null;
  const read = x.read === true;
  const b = (y: unknown) => (typeof y === 'boolean' ? y : null);
  const policies = read && Array.isArray(x.policies) ? x.policies.map(obj).filter((p) => typeof p.id === 'string').map((p) => ({
    id: p.id as string, base: b(p.base), signed: b(p.signed), system: b(p.system), active: b(p.enforced),
    mode: p.audit === true ? 'audit' as const : p.audit === false ? 'enforced' as const : 'unknown' as const, userMode: b(p.umci),
  })) : [];
  return { read, total: read && typeof x.total === 'number' ? x.total : policies.length, policies, error: typeof x.error === 'string' ? x.error : null };
}

/** The policies in effect that are not Windows' own, counted for a judge's words and basis. */
export function ciSummary(cp: CiPolicies | null) {
  if (!cp) return { state: 'not_reported' as const };
  if (!cp.read) return { state: 'unread' as const, error: cp.error };
  const act = cp.policies.filter((p) => p.active === true && p.system !== true);
  return {
    state: 'read' as const, listed: cp.total, inEffect: act.length,
    enforced: act.filter((p) => p.mode === 'enforced').length, audit: act.filter((p) => p.mode === 'audit').length, unknownMode: act.filter((p) => p.mode === 'unknown').length,
    userModeEnforced: act.filter((p) => p.mode === 'enforced' && p.userMode === true).length,
    signed: act.filter((p) => p.signed === true).length, supplemental: act.filter((p) => p.base === false).length,
  };
}

function ciWordsOf(s: ReturnType<typeof ciSummary>): string {
  if (s.state === 'not_reported') return '';
  if (s.state === 'unread') return ` CiTool's policy list could not be read${s.error ? ` (${s.error})` : ''}.`;
  if (!s.inEffect) return ' CiTool lists no App Control policy in effect besides Windows\' own.';
  const parts = [`${s.enforced} enforced`, `${s.audit} in audit mode`, s.unknownMode ? `${s.unknownMode} of unknown mode` : null, `${s.signed} signed`, `${s.supplemental} supplemental`].filter(Boolean);
  return ` CiTool lists ${s.inEffect} App Control ${s.inEffect === 1 ? 'policy' : 'policies'} in effect besides Windows' own (${parts.join(', ')}).`;
}

/** A Custom Classes list: its state and the class GUIDs it names. */
export interface DcGuidList { state: 'set' | 'nokey' | 'unreadable'; guids: string[] }
export interface DcSources {
  wpdSecond: { read: DcState; write: DcState };
  custom: { read: DcState; write: DcState; readList: DcGuidList; writeList: DcGuidList };
  /** Defender for Endpoint device control: on (1), off (0), not set, unknown; default enforcement allow (1), deny (2). Its rules are not read. */
  defender: { enabled: 'on' | 'off' | 'not_set' | 'unknown'; defaultEnforcement: 'allow' | 'deny' | 'not_set' | 'unknown' };
  /** Signed-in accounts' loaded hives (at most 20): how many were read, could not be read, deny all classes, deny writing to removable disks, and deny either (`denied`). */
  perUser: { read: boolean; accounts: number; unreadable: number; denyAll: number; diskWrite: number; denied: number; error: string | null };
}

function dcSources(v: unknown): DcSources | null {
  const x = obj(v);
  if (x.reported !== true) return null;
  const vals = obj(x.values), lists = obj(x.customLists), pu = obj(x.perUser);
  const list = (l: unknown): DcGuidList => {
    const y = obj(l);
    const state = y.state === 'set' || y.state === 'nokey' ? y.state : 'unreadable';
    return { state, guids: state === 'set' && Array.isArray(y.guids) ? y.guids.filter((g): g is string => typeof g === 'string') : [] };
  };
  const reg = obj(vals.defenderDcEnabled), def = obj(vals.defenderDcDefault);
  const enabled = reg.state === 'set' ? (reg.value === 1 ? 'on' : reg.value === 0 ? 'off' : 'unknown') : reg.state === 'absent' || reg.state === 'nokey' ? 'not_set' : 'unknown';
  const defaultEnforcement = def.state === 'set' ? (def.value === 1 ? 'allow' : def.value === 2 ? 'deny' : 'unknown') : def.state === 'absent' || def.state === 'nokey' ? 'not_set' : 'unknown';
  const n = (k: string) => (typeof pu[k] === 'number' ? (pu[k] as number) : 0);
  return {
    wpdSecond: { read: dcState(vals.wpdSecondRead), write: dcState(vals.wpdSecondWrite) },
    custom: { read: dcState(vals.customDenyRead), write: dcState(vals.customDenyWrite), readList: list(lists.denyRead), writeList: list(lists.denyWrite) },
    defender: { enabled, defaultEnforcement },
    perUser: { read: pu.read === true, accounts: n('accounts'), unreadable: n('unreadable'), denyAll: n('denyAll'), diskWrite: n('diskWrite'), denied: n('denied'), error: typeof pu.error === 'string' ? pu.error : null },
  };
}

/**
 * The device-control section of a sanitised security_baseline result, in
 * Rem0te's words. Pure; reads nothing but `result`. An agent before 0.243
 * (no section) is `reported: false` with every state unknown.
 */
export function deviceControlReport(result: unknown): DeviceControlReport {
  const dc = obj(obj(result).deviceControl);
  const reported = dc.reported === true && obj(result).tooLarge !== true;
  const rs = reported ? obj(dc.removableStorage) : {};
  const al = reported ? obj(dc.appLocker) : {}, svc = reported ? obj(dc.appIdService) : {}, ci = reported ? obj(dc.codeIntegrity) : {};
  const s = (v: unknown) => (typeof v === 'string' ? v : null);
  const alRead = al.read === true, svcRead = svc.read === true, ciRead = ci.read === true;
  return {
    reported,
    removableStorage: {
      denyAll: dcState(rs.denyAll),
      classes: DC_CLASSES.map((c) => ({ id: c.id, label: c.label, access: Object.fromEntries(c.access.map((a) => [a, dcState(rs[dcValueId(c.id, a)])])) })),
      mdmRemovableDiskWrite: dcState(rs.mdmRemovableDiskDenyWrite),
      usbStorageDriver: usbDriverState(rs.usbstorStart),
    },
    applicationControl: {
      appLocker: {
        read: alRead,
        collections: alRead ? (Array.isArray(al.collections) ? al.collections : []).map(obj)
          .filter((c) => typeof c.type === 'string' && (APPLOCKER_COLLECTIONS as readonly string[]).includes(c.type))
          .map((c) => ({ type: c.type as string, state: typeof c.mode === 'string' && Object.prototype.hasOwnProperty.call(AL_OF, c.mode) ? AL_OF[c.mode] : 'unknown' as AppLockerState, rules: typeof c.rules === 'number' ? c.rules : null })) : [],
        error: s(al.error),
      },
      appIdService: { read: svcRead, running: svcRead ? svc.status === 'Running' : null, status: svcRead ? s(svc.status) : null, startType: svcRead ? s(svc.startType) : null, error: s(svc.error) },
      codeIntegrity: { read: ciRead, kernel: ciRead ? ciState(ci.kernel) : 'unknown', usermode: ciRead ? ciState(ci.usermode) : 'unknown', error: s(ci.error) },
      // 0.321 (sec.device-control-citool): from the baseline's own appControlPolicies, beside deviceControl.
      policies: reported ? ciPolicies(obj(result).appControlPolicies) : null,
    },
    sources: reported ? dcSources(dc.sources) : null,
  };
}

/** win.removable_storage.write_denied: a policy read here denies writing to removable disks. */
function removableWriteJudge(result: unknown): Judgement {
  if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceControl: null });
  const r = deviceControlReport(result);
  if (!r.reported) return judged('unknown', NOT_REPORTED_DC, { reported: false });
  const rs = r.removableStorage;
  const disk = rs.classes.find((c) => c.id === 'removableDisks')?.access.write ?? 'unknown';
  const basis = { denyAll: rs.denyAll, removableDisksWrite: disk, mdmRemovableDiskWrite: rs.mdmRemovableDiskWrite, usbStorageDriver: rs.usbStorageDriver };
  const by: string[] = [];
  if (rs.denyAll === 'denied') by.push('all removable storage classes are denied (Deny_All)');
  if (disk === 'denied') by.push('writing to removable disks is denied (Removable Disks: Deny write access)');
  if (rs.mdmRemovableDiskWrite === 'denied') by.push('the MDM Storage policy denies writing to removable disks');
  if (rs.usbStorageDriver === 'disabled') by.push('the USB mass-storage driver is disabled (USBSTOR Start 4; memory-card readers that are not USB storage are not covered)');
  // 0.313 (sec.device-control-sources): the Custom Classes deny-write list naming the removable-disk class.
  const src = r.sources;
  const customDisk = !src ? 'unknown'
    : src.custom.write !== 'denied' ? src.custom.write
      : src.custom.writeList.state !== 'set' ? 'unknown' : src.custom.writeList.guids.includes(REMOVABLE_DISK_CLASS) ? 'denied' : 'not_set';
  if (src && customDisk === 'denied') by.push('the Custom Classes deny-write policy lists the removable-disk class');
  const fullBasis = src ? { ...basis, customClassesDiskWrite: customDisk, defenderDeviceControl: src.defender.enabled, perUserAccounts: src.perUser.accounts, perUserDenied: src.perUser.denied } : basis;
  if (by.length) return judged('pass', `${by.join('; ')}.`.replace(/^./, (ch) => ch.toUpperCase()), fullBasis);
  if (!src) {
    // An agent before 0.313: these sources were not read, as before.
    const unread = Object.entries(basis).filter(([, v]) => v === 'unknown').map(([k]) => k);
    if (unread.length) return judged('unknown', `No denial was read, and ${unread.length === 1 ? 'one value' : `${unread.length} values`} could not be read (${unread.join(', ')}), so whether a policy denies it is not known.`, basis);
    return judged('fail', 'No policy read here denies writing to removable disks: Deny_All and Removable Disks: Deny write access are not set, the MDM Storage policy does not deny it, and the USB mass-storage driver is not disabled. Per-user policy, Defender for Endpoint device control and third-party tools are not read.', basis);
  }
  const unread = Object.entries({ ...basis, customClassesDiskWrite: customDisk, defenderDeviceControl: src.defender.enabled }).filter(([, v]) => v === 'unknown').map(([k]) => k);
  if (unread.length) return judged('unknown', `No denial was read, and ${unread.length === 1 ? 'one value' : `${unread.length} values`} could not be read (${unread.join(', ')}), so whether a policy denies it is not known.`, fullBasis);
  // Defender's device control rules are not read: on, it may deny writing, so this is not a fail.
  if (src.defender.enabled === 'on') {
    return judged('unknown', `No policy read here denies writing to removable disks, but Defender for Endpoint device control is turned on (default enforcement: ${src.defender.defaultEnforcement === 'deny' ? 'deny' : src.defender.defaultEnforcement === 'allow' ? 'allow' : 'not set'}). Its rules are not read, so whether it denies writing is not known.`, fullBasis);
  }
  const pu = src.perUser;
  const perUser = !pu.read ? ' The signed-in accounts\' own policy could not be read.'
    : pu.denied > 0 ? ` A per-user policy denies it for ${pu.denied} of ${pu.accounts} signed-in account${pu.accounts === 1 ? '' : 's'}; that covers only those accounts, not the device.`
      : '';
  return judged('fail', `No policy read here denies writing to removable disks: Deny_All and Removable Disks: Deny write access are not set, the MDM Storage policy does not deny it, the USB mass-storage driver is not disabled, the Custom Classes deny-write list does not name removable disks, and Defender for Endpoint device control is not turned on.${perUser} Third-party tools are not read.`, fullBasis);
}

/** win.app_control.enforced: AppLocker (with Application Identity running) or App Control user-mode code integrity enforces a policy. */
function appControlJudge(result: unknown): Judgement {
  if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceControl: null });
  const r = deviceControlReport(result);
  if (!r.reported) return judged('unknown', NOT_REPORTED_DC, { reported: false });
  const { appLocker: al, appIdService: svc, codeIntegrity: ci } = r.applicationControl;
  const enforcedCols = al.collections.filter((c) => c.state === 'enforced').map((c) => c.type);
  const auditCols = al.collections.filter((c) => c.state === 'audit').map((c) => c.type);
  const unknownCols = al.collections.filter((c) => c.state === 'unknown').map((c) => c.type);
  // 0.321 (sec.device-control-citool, §86): CiTool's policy list, when the agent read it, in the words and the basis.
  const cs = ciSummary(r.applicationControl.policies);
  const cw = ciWordsOf(cs);
  const basis = { appLockerRead: al.read, enforced: enforcedCols, audit: auditCols, unknownModes: unknownCols, appIdRunning: svc.running, usermode: ci.usermode, ...(cs.state === 'not_reported' ? {} : { appControlPolicies: cs }) };
  const alEnforced = enforcedCols.length > 0 && svc.running === true;
  if (alEnforced) return judged('pass', `AppLocker enforces ${enforcedCols.join(', ')} rules, and the Application Identity service is running.${cw}`, basis);
  if (ci.usermode === 'enforced') return judged('pass', `App Control for Business (WDAC) enforces user-mode code integrity.${cw}`, basis);
  // Win32_DeviceGuard's state unread, but CiTool lists a policy in effect, enforced and covering user mode: that is the same fact, read another way.
  if (ci.usermode === 'unknown' && cs.state === 'read' && cs.userModeEnforced > 0) {
    return judged('pass', `CiTool lists ${cs.userModeEnforced === 1 ? 'an App Control policy' : `${cs.userModeEnforced} App Control policies`} in effect, enforced and covering user mode (Win32_DeviceGuard's own state could not be read).${cw}`, basis);
  }
  // AppLocker is decided only when its policy was read, every mode is known, and (when a collection is enforced) the service was read.
  const alDecided = al.read && unknownCols.length === 0 && (enforcedCols.length === 0 || svc.read);
  if (!alDecided || ci.usermode === 'unknown') {
    const why = [!al.read ? `AppLocker's policy could not be read${al.error ? ` (${al.error})` : ''}` : unknownCols.length ? `the mode of AppLocker's ${unknownCols.join(', ')} rules could not be read` : null,
      enforcedCols.length && !svc.read ? 'the Application Identity service could not be read' : null,
      ci.usermode === 'unknown' ? `App Control's user-mode enforcement could not be read${ci.error ? ` (${ci.error})` : ''}` : null].filter(Boolean);
    return judged('unknown', `No enforced application control was read, and ${why.join('; ')}.${cw}`, basis);
  }
  const alWords = enforcedCols.length ? `AppLocker enforces ${enforcedCols.join(', ')} rules but the Application Identity service is not running (${svc.status ?? 'state unknown'}), so it blocks nothing`
    : auditCols.length ? `AppLocker only audits (${auditCols.join(', ')})` : 'AppLocker has no rule collection enforced';
  const ciWords = ci.usermode === 'audit' ? 'App Control user-mode code integrity is in audit mode' : 'App Control user-mode code integrity is off';
  // The two reads disagree (a policy deployed but waiting for a restart, say): not decided either way.
  if (cs.state === 'read' && cs.userModeEnforced > 0) {
    return judged('unknown', `Win32_DeviceGuard says ${ciWords.replace(/^App Control /, 'App Control\'s ')}, but CiTool lists a policy in effect, enforced and covering user mode, so whether App Control enforces is not known (a policy may be waiting for a restart). ${alWords.replace(/^./, (ch) => ch.toUpperCase())}.${cw}`, basis);
  }
  return judged('fail', `No application control policy is enforced: ${alWords}; ${ciWords}.${cw}`, basis);
}

// ── Removable storage, as a policy chooses it (0.267, sec.removable-storage, §270) ──
//
// The mode removable disks are in on one device, from the same
// deviceControl section 0.243 reads: block (reading and writing denied),
// read_only (writing denied, reading not), allow (neither denied), custom
// (reading denied but not writing: nothing Rem0te sets), or unknown. Every
// input it needs must have been read: Deny_All, the class's Deny_Read and
// Deny_Write, the MDM's deny-write value and the USB mass-storage driver.
// A denial that was read decides block even beside an unread value; nothing
// else is decided on an unread value. As read here: per-user policy,
// Defender for Endpoint device control and third-party tools are not.

export const STORAGE_POLICY_MODES = ['block', 'read_only', 'allow', 'custom', 'unknown'] as const;
export type StoragePolicyMode = (typeof STORAGE_POLICY_MODES)[number];

export interface StorageModeReading {
  mode: StoragePolicyMode;
  /** The facts it was decided on. */
  basis: { denyAll: DcState; read: DcState; write: DcState; mdmWrite: DcState; usbStorageDriver: UsbDriverState };
  /** Whether an MDM's Storage policy sets the deny-write value here (set either way): another manager. */
  mdmSets: boolean;
  /** One sentence. */
  words: string;
}

export function storageMode(r: DeviceControlReport): StorageModeReading {
  const disk = r.removableStorage.classes.find((c) => c.id === 'removableDisks')?.access ?? {};
  const basis = {
    denyAll: r.reported ? r.removableStorage.denyAll : 'unknown' as DcState,
    read: r.reported ? disk.read ?? 'unknown' : 'unknown' as DcState,
    write: r.reported ? disk.write ?? 'unknown' : 'unknown' as DcState,
    mdmWrite: r.reported ? r.removableStorage.mdmRemovableDiskWrite : 'unknown' as DcState,
    usbStorageDriver: r.reported ? r.removableStorage.usbStorageDriver : 'unknown' as UsbDriverState,
  };
  const mdmSets = basis.mdmWrite === 'denied' || basis.mdmWrite === 'not_denied';
  const out = (mode: StoragePolicyMode, words: string): StorageModeReading => ({ mode, basis, mdmSets, words });
  if (!r.reported) return out('unknown', NOT_REPORTED_DC);
  if (basis.denyAll === 'denied') return out('block', 'Blocked: All Removable Storage classes: Deny all access (Deny_All) is set.');
  if (basis.usbStorageDriver === 'disabled') return out('block', 'Blocked: the USB mass-storage driver is disabled (USBSTOR Start 4); memory-card readers that are not USB storage are not covered.');
  const writeDenied = basis.write === 'denied' || basis.mdmWrite === 'denied';
  if (basis.read === 'denied' && writeDenied) return out('block', `Blocked: reading and writing removable disks are denied${basis.write !== 'denied' ? ' (writing by the MDM Storage policy)' : ''}.`);
  const unread = Object.entries(basis).filter(([, v]) => v === 'unknown').map(([k]) => k);
  if (unread.length) return out('unknown', `Not known: ${unread.length === 1 ? 'one value' : `${unread.length} values`} could not be read (${unread.join(', ')}).`);
  if (writeDenied && basis.read === 'denied') return out('block', 'Blocked.');
  if (writeDenied) return out('read_only', `Read-only: writing to removable disks is denied${basis.write !== 'denied' ? ' by the MDM Storage policy' : ''}, reading is not.`);
  if (basis.read === 'denied') return out('custom', 'Reading removable disks is denied but writing is not, which is none of block, read-only or allow.');
  return out('allow', 'Allowed: no policy read here denies reading or writing removable disks.');
}

const MODE_WORDS: Record<'block' | 'read_only' | 'allow', string> = { block: 'blocked', read_only: 'read-only', allow: 'allowed' };

/** A policy-only control: passes when removable disks are in `want` mode, as read; unknown when that is not known. */
function storageModeJudge(want: 'block' | 'read_only' | 'allow') {
  return (result: unknown): Judgement => {
    if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceControl: null });
    const m = storageMode(deviceControlReport(result));
    const basis = { mode: m.mode, ...m.basis };
    const managed: ManagedBy | null = m.mdmSets ? 'mdm' : null;
    if (m.mode === 'unknown') return judged('unknown', m.words, basis, managed);
    if (m.mode === want) return judged('pass', m.words, basis, managed);
    return judged('fail', `Removable disks are not ${MODE_WORDS[want]}. ${m.words}`, basis, managed);
  };
}

// ── macOS and Linux (0.126): the facts of the agent's inventory pass ────────
//
// `result` is posix-facts.ts parsePosixFacts' object: a string per fact the
// agent read, from a closed list. These judges read nothing else, and a
// missing fact (not read, or not a listed value) is unknown.

const fact = (result: unknown, k: string): string | null => { const v = obj(result)[k]; return typeof v === 'string' ? v : null; };
const facts = (result: unknown, ks: readonly string[]): R => Object.fromEntries(ks.map((k) => [k, fact(result, k)]));

/** One fact against a table of its values. A value not in the table is unknown. */
function factJudge(k: string, table: Record<string, { status: ControlStatus; says: string }>, unreadable: string) {
  return (result: unknown): Judgement => {
    const v = fact(result, k);
    const t = v === null ? undefined : table[v];
    if (!t) return judged('unknown', unreadable, { [k]: v });
    return judged(t.status, t.says, { [k]: v });
  };
}

function macUpdatesJudge(result: unknown): Judgement {
  const f = facts(result, ['suAutoCheck', 'suCritical', 'suAutoDownload', 'suAutoInstallOs', 'suManaged']);
  const by: ManagedBy | null = f.suManaged === 'yes' ? 'mdm' : null;
  if (f.suAutoCheck === '0') return judged('fail', 'Automatic checking for updates is off.', f, by);
  if (f.suCritical === '0') return judged('fail', 'Security responses and system files are not installed automatically.', f, by);
  if (f.suAutoCheck === '1' && f.suCritical === '1') {
    return judged('pass', `macOS checks for updates and installs security responses automatically${f.suAutoInstallOs === '1' ? ', and installs macOS updates' : ''}.`, f, by);
  }
  return judged('unknown', 'The Software Update settings are not recorded on this Mac (macOS keeps no value until one is changed).', f, by);
}

function linuxFirewallJudge(result: unknown): Judgement {
  const f = facts(result, ['ufw', 'firewalld', 'nftInputDrop']);
  if (f.ufw === 'active') return judged('pass', 'ufw is active.', f);
  if (f.firewalld === 'running') return judged('pass', 'firewalld is running.', f);
  if (f.nftInputDrop === 'yes') return judged('pass', 'An nftables input chain drops what no rule accepts.', f);
  if (f.ufw !== null || f.firewalld !== null || f.nftInputDrop !== null) {
    return judged('fail', 'No firewall is on: ufw is not active, firewalld is not running and no nftables input chain drops by default (rules loaded only through iptables-legacy are not read).', f);
  }
  return judged('unknown', 'No firewall could be read (ufw, firewalld and nftables answer only to root, or are not installed).', f);
}

function linuxUpdatesJudge(result: unknown): Judgement {
  const f = facts(result, ['aptUnattended', 'uuInstalled', 'dnfAutoTimer', 'dnfApplyUpdates']);
  const apt: Judgement | null = f.aptUnattended === null ? null
    : f.uuInstalled === 'no' ? judged('fail', 'unattended-upgrades is not installed.', f)
    : f.aptUnattended === '0' ? judged('fail', 'Unattended upgrades are turned off (APT::Periodic::Unattended-Upgrade "0").', f)
    : f.aptUnattended === 'unset' ? judged('fail', 'Not set; APT\'s default: unattended upgrades off.', f)
    : f.uuInstalled === 'yes' ? judged('pass', 'unattended-upgrades is installed and turned on.', f)
    : null;
  const dnf: Judgement | null = f.dnfAutoTimer === null ? null
    : f.dnfAutoTimer === 'install' ? judged('pass', 'dnf-automatic-install.timer is enabled.', f)
    : f.dnfAutoTimer === 'none' ? judged('fail', 'No dnf-automatic timer is enabled.', f)
    : f.dnfAutoTimer === 'download' ? judged('fail', 'dnf-automatic only downloads updates; it does not install them.', f)
    : f.dnfApplyUpdates === 'yes' ? judged('pass', 'dnf-automatic.timer is enabled with apply_updates = yes.', f)
    : f.dnfApplyUpdates === 'no' ? judged('fail', 'dnf-automatic.timer is enabled, but apply_updates = no: it does not install.', f)
    : f.dnfApplyUpdates === 'unset' ? judged('fail', 'dnf-automatic.timer is enabled, but apply_updates is not set; dnf-automatic\'s default: no.', f)
    : null;
  const all = [apt, dnf].filter((x): x is Judgement => x !== null);
  return all.find((x) => x.status === 'pass') ?? all.find((x) => x.status === 'fail')
    ?? judged('unknown', 'No automatic update setting could be read (neither apt nor dnf answered).', f);
}

const SSH_ROOT_SAYS: Record<string, string> = {
  yes: 'sshd lets root sign in with a password.', no: 'sshd refuses root sign-in.',
  'prohibit-password': 'sshd lets root sign in with a key only.', 'without-password': 'sshd lets root sign in with a key only.',
  'forced-commands-only': 'sshd lets root run forced commands with a key only.',
};
function linuxSshRootJudge(result: unknown): Judgement {
  const f = facts(result, ['sshd', 'sshRootLogin']);
  if (f.sshd === 'absent') return judged('not_applicable', 'No SSH server is installed.', f);
  const v = f.sshRootLogin as string | null;
  if (v === 'default') return judged('pass', 'Not set; OpenSSH\'s default (7.0 and later): root may sign in with a key only.', f);
  if (v === null || !(v in SSH_ROOT_SAYS)) return judged('unknown', 'The SSH server\'s configuration could not be read.', f);
  return judged(v === 'yes' ? 'fail' : 'pass', SSH_ROOT_SAYS[v], f);
}
function linuxSshPasswordJudge(result: unknown): Judgement {
  const f = facts(result, ['sshd', 'sshPasswordAuth']);
  if (f.sshd === 'absent') return judged('not_applicable', 'No SSH server is installed.', f);
  if (f.sshPasswordAuth === 'no') return judged('pass', 'sshd refuses password sign-in.', f);
  if (f.sshPasswordAuth === 'yes') return judged('fail', 'sshd accepts passwords.', f);
  if (f.sshPasswordAuth === 'default') return judged('fail', 'Not set; OpenSSH\'s default: passwords are accepted.', f);
  return judged('unknown', 'The SSH server\'s configuration could not be read.', f);
}

function linuxMacJudge(result: unknown): Judgement {
  const f = facts(result, ['selinux', 'apparmor']);
  if (f.selinux === 'enforcing') return judged('pass', 'SELinux is enforcing.', f);
  if (f.apparmor === 'enforcing') return judged('pass', 'AppArmor is enforcing at least one profile.', f);
  if (f.selinux !== null && f.apparmor !== null) {
    const said = [f.selinux === 'permissive' ? 'SELinux is permissive' : 'SELinux is off', f.apparmor === 'complain' ? 'AppArmor enforces no profile' : 'AppArmor is off'];
    return judged('fail', `${said.join('; ')}.`, f);
  }
  return judged('unknown', 'The kernel\'s security modules could not be read.', f);
}

// 0.145 (sec.posix-admin-group, §137): a count of the accounts besides root
// in the admin group (macOS) or the sudo and wheel groups (Linux), never a
// name. More than THRESHOLDS.adminUsersWarn fails, as Windows' local
// administrators check warns.
//
// 0.180 (sec.posix-admin-group-complete, §170): the agents count every
// administrator (primary-group members, sudoers grants of ALL, nested macOS
// groups) and say in `adminSources` whether every source was read. A count
// is a floor unless it is `all`: over the threshold it still fails, but at or
// under it is unknown, never a pass. A report with no `adminSources` (an
// agent before 0.180) counted only direct members and is a floor too. The
// basis carries `adminSources` only when it was sent, so a pre-0.180
// failure's fingerprint is unchanged.
function adminCountJudge(can: string, unread: string, partial: string) {
  return (result: unknown): Judgement => {
    const f = facts(result, ['adminCount']);
    const src = fact(result, 'adminSources');
    const basis: R = src === null ? f : { ...f, adminSources: src };
    const v = f.adminCount as string | null;
    // Only posix-facts.ts' lists (0–10 or "more"; all, partial, unreadable); anything else is unread.
    if (v === null || !/^([0-9]|10|more)$/.test(v)) return judged('unknown', unread, basis);
    if (src !== null && src !== 'all' && src !== 'partial' && src !== 'unreadable') return judged('unknown', 'Whether every administrator was counted could not be read.', basis);
    const n = v === 'more' ? Infinity : Number(v);
    const said = v === 'more' ? 'More than ten accounts' : n === 1 ? 'One account' : `${n === 0 ? 'No' : n} accounts`;
    const note = src === 'all' ? '' : ` ${src === null ? partial : ADMIN_SOURCES_PARTIAL[src as 'partial' | 'unreadable']}`;
    // A floor says so: "at least", or "no account … was found" for none.
    const head = src === 'all' || v === 'more' ? `${said} besides root ${can}`
      : n === 0 ? `No account besides root was found that ${can}` : `At least ${said.toLowerCase()} besides root ${can}`;
    if (n > THRESHOLDS.adminUsersWarn) return judged('fail', `${head} (more than ${THRESHOLDS.adminUsersWarn}).${note}`, basis);
    if (src !== 'all') return judged('unknown', `${head}; not every source could be read, so this is not a pass.${note}`, basis);
    return judged('pass', `${said} besides root ${can} (every source was read).`, basis);
  };
}

// 0.145 (sec.posix-antivirus, §137): XProtect's definitions. Apple ships them
// every few weeks, not daily, so up to two months is current.
function macXprotectJudge(result: unknown): Judgement {
  const f = facts(result, ['xprotectAge']);
  if (f.xprotectAge === 'month') return judged('pass', 'XProtect\'s definitions were updated within the last 30 days.', f);
  if (f.xprotectAge === 'twomonths') return judged('pass', 'XProtect\'s definitions were updated 31 to 60 days ago.', f);
  if (f.xprotectAge === 'older') return judged('fail', 'XProtect\'s definitions are more than 60 days old.', f);
  return judged('unknown', 'The age of XProtect\'s definitions could not be read.', f);
}
// ClamAV is judged only where it is installed: not installed is not
// applicable (other antivirus agents are not read), never a failure.
function linuxClamavJudge(result: unknown): Judgement {
  const f = facts(result, ['clamav', 'clamDb']);
  if (f.clamav === 'absent') return judged('not_applicable', 'ClamAV is not installed (other antivirus agents are not read).', f);
  if (f.clamav !== 'present') return judged('unknown', 'Whether ClamAV is installed could not be read.', f);
  if (f.clamDb === 'week') return judged('pass', 'ClamAV\'s daily signatures were updated within the last 7 days.', f);
  if (f.clamDb === 'month') return judged('fail', 'ClamAV\'s daily signatures are 8 to 30 days old: freshclam is not updating them.', f);
  if (f.clamDb === 'older') return judged('fail', 'ClamAV\'s daily signatures are more than 30 days old: freshclam is not updating them.', f);
  return judged('unknown', 'ClamAV is installed, but the age of its daily signature database could not be read.', f);
}

// 0.145 (sec.posix-authority, §137): where another authority is detected,
// from the presence facts only (detectAuthority). A Mac's settings that a
// profile writes as managed preferences name it; every setting also reads
// the Mac's enrollment and whether any profile is installed. A Linux
// computer has no per-setting location: the configuration management traces
// can only make a setting unknown, and nothing found is none.
const MAC_TRACES: readonly AuthoritySource[] = [{ trace: 'mdmEnrolled' }, { trace: 'profilesInstalled' }];
const macAuthority = (profile?: string): AuthorityDetection => ({ sources: [...(profile ? [{ profile }] : []), ...MAC_TRACES] });
const LINUX_AUTHORITY: AuthorityDetection = { sources: [{ trace: 'cmPuppet' }, { trace: 'cmChef' }, { trace: 'cmSalt' }, { trace: 'cmAnsible' }, { trace: 'cmLandscape' }] };

const I = 'inventory_v1' as const;
const POSIX_CONTROLS: readonly Control[] = [
  // ── macOS ──
  { id: 'mac.filevault.enabled', platform: 'macos', category: 'encryption', severity: 'critical', critical: true, desired: 'state', authority: macAuthority(), title: 'FileVault disk encryption on',
    why: 'A lost or stolen Mac gives away everything on a disk FileVault does not encrypt.', fix: 'Turn on FileVault in System Settings → Privacy & Security, and keep the recovery key where the customer can find it.',
    key: INVENTORY_KEY, path: 'security.fileVault', method: I, freshnessMs: DEFAULT_FRESHNESS_MS,
    judge: factJudge('fileVault', {
      on: { status: 'pass', says: 'FileVault is on.' }, off: { status: 'fail', says: 'FileVault is off.' },
      encrypting: { status: 'fail', says: 'FileVault is still encrypting the disk.' }, decrypting: { status: 'fail', says: 'FileVault is decrypting the disk (being turned off).' },
    }, 'FileVault\'s status could not be read.') },
  { id: 'mac.gatekeeper.enabled', platform: 'macos', category: 'endpoint_protection', severity: 'high', critical: false, desired: 'state', authority: macAuthority('mpGatekeeper'), title: 'Gatekeeper on',
    why: 'Gatekeeper refuses apps that are not signed and notarised, which stops most downloaded malware from opening.', fix: 'Turn Gatekeeper back on (spctl --master-enable as an administrator, or a configuration profile).',
    key: INVENTORY_KEY, path: 'security.gatekeeper', method: I, freshnessMs: DEFAULT_FRESHNESS_MS,
    judge: factJudge('gatekeeper', { enabled: { status: 'pass', says: 'Gatekeeper is on.' }, disabled: { status: 'fail', says: 'Gatekeeper is off: apps from anywhere can open.' } }, 'Gatekeeper\'s status could not be read.') },
  { id: 'mac.sip.enabled', platform: 'macos', category: 'hardening', severity: 'high', critical: false, desired: 'state', authority: macAuthority(), title: 'System Integrity Protection on',
    why: 'System Integrity Protection stops even an administrator\'s programs from changing macOS itself.', fix: 'Turn it back on from Recovery (csrutil enable).',
    key: INVENTORY_KEY, path: 'security.sip', method: I, freshnessMs: DEFAULT_FRESHNESS_MS,
    judge: factJudge('sip', {
      enabled: { status: 'pass', says: 'System Integrity Protection is on.' }, disabled: { status: 'fail', says: 'System Integrity Protection is off.' },
      custom: { status: 'fail', says: 'System Integrity Protection has a custom configuration: some of its protections are off.' },
    }, 'System Integrity Protection\'s status could not be read.') },
  { id: 'mac.firewall.enabled', platform: 'macos', category: 'network', severity: 'high', critical: false, desired: 'state', authority: macAuthority('mpFirewall'), title: 'macOS application firewall on',
    why: 'The firewall refuses incoming connections to apps that were not allowed to receive them.', fix: 'Turn the firewall on in System Settings → Network → Firewall, or with a configuration profile.',
    key: INVENTORY_KEY, path: 'security.firewall', method: I, freshnessMs: DEFAULT_FRESHNESS_MS,
    judge: factJudge('firewall', {
      on: { status: 'pass', says: 'The application firewall is on.' }, block_all: { status: 'pass', says: 'The application firewall is on and blocks all incoming connections.' },
      off: { status: 'fail', says: 'The application firewall is off.' },
    }, 'The application firewall\'s state could not be read.') },
  { id: 'mac.updates.automatic', platform: 'macos', category: 'patching', severity: 'medium', critical: false, desired: 'state', authority: macAuthority('mpSoftwareUpdate'), title: 'macOS checks for and installs security updates',
    why: 'Security responses and system data files (XProtect among them) fix actively exploited problems between macOS releases.', fix: 'Turn on automatic checking and "Install Security Responses and system files" in System Settings → General → Software Update, or with a configuration profile.',
    key: INVENTORY_KEY, path: 'security.suAutoCheck', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: macUpdatesJudge },
  // 0.145: observations, not settings (no `desired`), as Windows' administrators and signatures.
  { id: 'mac.admins.count', platform: 'macos', category: 'identity', severity: 'medium', critical: false, partial: PARTIAL_ADMIN_COUNT.macos, title: 'Few administrators on the Mac',
    why: 'Every administrator account can install software, turn off protections and read every other account\'s files.', fix: 'Make the accounts that do not need to administer the Mac standard users (System Settings → Users & Groups), and take groups that do not need it out of the admin group.',
    key: INVENTORY_KEY, path: 'security.adminCount', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: adminCountJudge('can administer the Mac', 'The admin group could not be read.', PARTIAL_ADMIN_COUNT.macos) },
  { id: 'mac.xprotect.current', platform: 'macos', category: 'endpoint_protection', provider: 'xprotect', severity: 'medium', critical: false, title: 'XProtect definitions current',
    why: 'XProtect is macOS\'s built-in malware scanner; with old definitions it misses recent malware.', fix: 'Turn on "Install Security Responses and system files" in Software Update, and check the Mac reaches Apple\'s update servers.',
    key: INVENTORY_KEY, path: 'security.xprotectAge', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: macXprotectJudge },

  // ── Linux ──
  { id: 'linux.disk.root_encrypted', platform: 'linux', category: 'encryption', severity: 'critical', critical: true, desired: 'state', authority: LINUX_AUTHORITY, title: 'Root filesystem encrypted (LUKS)',
    why: 'A lost or stolen computer, or a disk sent for disposal, gives away everything on an unencrypted root filesystem.', fix: 'Reinstall onto an encrypted (LUKS) root, or move the system onto one; encryption cannot be turned on in place by most distributions.',
    key: INVENTORY_KEY, path: 'security.rootCrypt', method: I, freshnessMs: DEFAULT_FRESHNESS_MS,
    judge: factJudge('rootCrypt', { yes: { status: 'pass', says: 'The root filesystem is on a dm-crypt (LUKS) device.' }, no: { status: 'fail', says: 'Nothing under the root filesystem is encrypted.' } },
      'Whether the root filesystem is encrypted could not be read (not a block device, or findmnt and lsblk are missing).') },
  { id: 'linux.firewall.active', platform: 'linux', category: 'network', severity: 'high', critical: false, desired: 'state', authority: LINUX_AUTHORITY, title: 'Linux firewall active',
    why: 'Without a firewall every listening service is reachable from every network the computer joins.', fix: 'Enable ufw (ufw enable) or firewalld, or load an nftables ruleset whose input chain drops by default.',
    key: INVENTORY_KEY, path: 'security.ufw', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxFirewallJudge },
  { id: 'linux.updates.automatic', platform: 'linux', category: 'patching', severity: 'medium', critical: false, desired: 'state', authority: LINUX_AUTHORITY, title: 'Linux installs security updates automatically',
    why: 'Security fixes that wait for someone to log in and upgrade leave known holes open for days or weeks.', fix: 'Install and enable unattended-upgrades (Debian, Ubuntu) or enable dnf-automatic-install.timer (Fedora, RHEL).',
    key: INVENTORY_KEY, path: 'security.aptUnattended', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxUpdatesJudge },
  { id: 'linux.ssh.root_login', platform: 'linux', category: 'identity', severity: 'high', critical: false, desired: 'state', authority: LINUX_AUTHORITY, title: 'SSH refuses root sign-in with a password',
    why: 'Root is the one account name every attacker knows; with a password it can be guessed from anywhere sshd is reachable.', fix: 'Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config, then reload sshd.',
    key: INVENTORY_KEY, path: 'security.sshRootLogin', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxSshRootJudge },
  { id: 'linux.ssh.password_auth', platform: 'linux', category: 'identity', severity: 'medium', critical: false, desired: 'state', authority: LINUX_AUTHORITY, title: 'SSH refuses password sign-in',
    why: 'Passwords sent to sshd can be guessed or reused from another breach; keys cannot.', fix: 'Set PasswordAuthentication no in /etc/ssh/sshd_config once everyone has a key, then reload sshd.',
    key: INVENTORY_KEY, path: 'security.sshPasswordAuth', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxSshPasswordJudge },
  { id: 'linux.mac.enforcing', platform: 'linux', category: 'hardening', severity: 'medium', critical: false, desired: 'state', authority: LINUX_AUTHORITY, title: 'SELinux or AppArmor enforcing',
    why: 'Mandatory access control confines a compromised service to what its policy allows.', fix: 'Set SELinux to enforcing (/etc/selinux/config) or load and enforce the distribution\'s AppArmor profiles.',
    key: INVENTORY_KEY, path: 'security.selinux', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxMacJudge },
  // 0.145: observations, not settings (no `desired`).
  { id: 'linux.admins.count', platform: 'linux', category: 'identity', severity: 'medium', critical: false, partial: PARTIAL_ADMIN_COUNT.linux, title: 'Few accounts can become root through sudo',
    why: 'Every member of the sudo or wheel group, and everyone a sudoers line lets run any command, can become root.', fix: 'Remove the accounts that do not need root from the sudo or wheel group (gpasswd -d user group), and their lines from /etc/sudoers and /etc/sudoers.d (visudo).',
    key: INVENTORY_KEY, path: 'security.adminCount', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: adminCountJudge('can become root through sudo', 'The sudo and wheel groups and the sudoers files could not be read.', PARTIAL_ADMIN_COUNT.linux) },
  { id: 'linux.antivirus.clamav', platform: 'linux', category: 'endpoint_protection', provider: 'clamav', severity: 'medium', critical: false, title: 'ClamAV signatures current',
    why: 'An antivirus scanner with old signatures misses recent malware.', fix: 'Run the freshclam service (or its timer) so the signature database updates daily, and check the computer reaches the ClamAV mirrors.',
    key: INVENTORY_KEY, path: 'security.clamDb', method: I, freshnessMs: DEFAULT_FRESHNESS_MS, judge: linuxClamavJudge },
];

// ── The catalog ─────────────────────────────────────────────────────────────

const F = DEFAULT_FRESHNESS_MS;
const P = 'palette_v1' as const, B = 'baseline_v1' as const;
// 0.128: why nothing found is unknown, not none, for these controls.
const SECOPT_UNSEEN = 'Group Policy security options write the same value local security policy does, so Group Policy cannot be told apart from a change made on the device.';
const SECURE_BOOT_UNSEEN = 'Secure Boot is a firmware setting; firmware management tools leave nothing Windows reports.';

const WINDOWS_CONTROLS: readonly Omit<Control, 'platform'>[] = [
  // Endpoint protection: Defender status (interpret.ts)
  { id: 'win.defender.realtime', category: 'endpoint_protection', provider: 'defender', severity: 'critical', critical: true, desired: 'state', authority: { sources: [{ hint: 'defenderRealtime' }] }, title: 'Antivirus real-time protection',
    why: 'Without real-time protection, malware runs before anything looks at it.', fix: 'Turn real-time protection on in Windows Security, or check that the device\'s other antivirus is running.',
    key: 'defender_status', path: 'realTimeProtectionEnabled', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'antivirus') },
  { id: 'win.defender.tamper', category: 'endpoint_protection', provider: 'defender', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ tamper: true }] }, title: 'Defender tamper protection',
    why: 'Tamper protection stops malware with administrator rights from turning Defender off.', fix: 'Turn on tamper protection in Windows Security, or through Intune or Defender for Endpoint.',
    key: 'defender_status', path: 'isTamperProtected', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'tamper') },
  { id: 'win.defender.signatures', category: 'endpoint_protection', provider: 'defender', severity: 'high', critical: false, title: 'Antivirus signatures up to date',
    why: 'Old signatures miss recent malware.', fix: 'Check that the device reaches Windows Update or its update source, and update the signatures.',
    key: 'defender_status', path: 'signatureLastUpdated', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'signatures') },
  { id: 'win.defender.scan', category: 'endpoint_protection', provider: 'defender', severity: 'low', critical: false, title: 'A recent antivirus scan',
    why: 'A scheduled scan finds what real-time protection missed.', fix: 'Check that Defender\'s scheduled scan runs, or start a quick scan on the device.',
    key: 'defender_status', path: 'quickScanEndAt', method: P, freshnessMs: F, judge: viaInterpret('defender_status', (f) => f.id === 'scan') },
  // Network: firewall (interpret.ts)
  { id: 'win.firewall.profile.domain', category: 'network', severity: 'high', critical: false, desired: 'state', authority: { sources: [{ hint: 'firewallDomain' }] }, title: 'Firewall on: Domain profile',
    why: 'The firewall blocks unsolicited connections on a domain network.', fix: 'Turn the Domain profile on in Windows Defender Firewall, or in the Group Policy that sets it.',
    key: 'firewall_status', path: 'profiles.Domain', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'domain') },
  { id: 'win.firewall.profile.private', category: 'network', severity: 'high', critical: false, desired: 'state', authority: { sources: [{ hint: 'firewallPrivate' }] }, title: 'Firewall on: Private profile',
    why: 'The firewall blocks unsolicited connections on a home or office network.', fix: 'Turn the Private profile on in Windows Defender Firewall.',
    key: 'firewall_status', path: 'profiles.Private', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'private') },
  { id: 'win.firewall.profile.public', category: 'network', severity: 'critical', critical: true, desired: 'state', authority: { sources: [{ hint: 'firewallPublic' }] }, title: 'Firewall on: Public profile',
    why: 'On a public network anyone nearby can reach the device\'s open ports.', fix: 'Turn the Public profile on in Windows Defender Firewall.',
    key: 'firewall_status', path: 'profiles.Public', method: P, freshnessMs: F, judge: viaInterpret('firewall_status', (f) => f.id === 'public') },
  // Encryption (interpret.ts)
  { id: 'win.bitlocker.os_volume', category: 'encryption', severity: 'critical', critical: true, desired: 'state', authority: { sources: [{ hint: 'bitlockerOs' }] }, title: 'Windows volume encrypted with BitLocker',
    why: 'A lost or stolen device gives away everything on an unencrypted disk.', fix: 'Turn on BitLocker for the Windows volume, and keep its recovery key where the customer can find it.',
    key: 'bitlocker_status', path: 'volumes[OperatingSystem]', method: P, freshnessMs: F,
    judge: (result, at) => {
      const r = obj(result);
      if (r.supported === true && Array.isArray(r.volumes) && !r.volumes.some((v) => obj(v).volumeType === 'OperatingSystem')) return judged('unknown', 'No Windows volume was reported.', { key: 'bitlocker_status', finding: 'os-volume' });
      return viaInterpret('bitlocker_status', (f) => f.label.endsWith('(Windows)') || f.id === 'bitlocker')(result, at);
    } },
  // Hardening: boot (interpret.ts)
  { id: 'win.secureboot.enabled', category: 'hardening', severity: 'medium', critical: false, desired: 'state', authority: { sources: [], undetectable: SECURE_BOOT_UNSEEN }, title: 'Secure Boot on',
    why: 'Secure Boot stops a bootkit from loading before Windows.', fix: 'Turn Secure Boot on in the device\'s firmware settings.',
    key: 'secure_boot_tpm', path: 'secureBoot', method: P, freshnessMs: F, judge: viaInterpret('secure_boot_tpm', (f) => f.id === 'secure-boot') },
  { id: 'win.tpm.ready', category: 'hardening', severity: 'low', critical: false, title: 'TPM present and ready',
    why: 'BitLocker, Credential Guard and Windows 11 depend on a working TPM.', fix: 'Turn the TPM on in the firmware settings, then let Windows prepare it.',
    key: 'secure_boot_tpm', path: 'tpm', method: P, freshnessMs: F, judge: viaInterpret('secure_boot_tpm', (f) => f.id === 'tpm') },
  // Identity: administrators (interpret.ts)
  { id: 'win.admins.count', category: 'identity', severity: 'medium', critical: false, title: 'Few local administrators',
    why: 'Every administrator account is a way to take the whole device.', fix: 'Remove user accounts that do not need to be administrators from the local Administrators group.',
    key: 'local_admins', path: 'members', method: P, freshnessMs: F,
    // Only a list the agent says it read (its method) is judged; anything else is unknown, never "no administrators".
    judge: (result, at) => (['localaccounts', 'cim'].includes(String(obj(result).method)) ? viaInterpret('local_admins', (f) => f.id === 'members')(result, at) : judged('unknown', 'The Administrators group could not be read.', { key: 'local_admins', finding: null })) },

  // ── security_baseline ──
  { id: 'win.uac.enabled', category: 'hardening', severity: 'critical', critical: true, desired: 'state', authority: { sources: [{ reg: 'uacEnableLua' }], undetectable: SECOPT_UNSEEN }, title: 'User Account Control on',
    why: 'With UAC off, every program an administrator runs has full control of the device.', fix: 'Set "Run all administrators in Admin Approval Mode" to Enabled (EnableLUA = 1), then restart.',
    key: 'security_baseline', path: 'registry.uacEnableLua', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacEnableLua', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'User Account Control is on.' : 'User Account Control is off.') }) },
  { id: 'win.uac.admin_prompt', category: 'hardening', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ reg: 'uacConsentPromptBehaviorAdmin' }], undetectable: SECOPT_UNSEEN }, title: 'Administrators are asked before elevating',
    why: 'When administrators are elevated without a prompt, malware they run is elevated too.', fix: 'Set "Behavior of the elevation prompt for administrators" to prompt for consent (ConsentPromptBehaviorAdmin 1–5, not 0).',
    key: 'security_baseline', path: 'registry.uacConsentPromptBehaviorAdmin', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacConsentPromptBehaviorAdmin', defaultValue: 5, pass: (v) => v >= 1 && v <= 5, says: (v) => (v === 0 ? 'Administrators are elevated without a prompt.' : `Administrators are prompted (level ${v}).`) }) },
  { id: 'win.uac.secure_desktop', category: 'hardening', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ reg: 'uacPromptOnSecureDesktop' }], undetectable: SECOPT_UNSEEN }, title: 'Elevation prompts on the secure desktop',
    why: 'On the secure desktop, other programs cannot click the elevation prompt for the user.', fix: 'Set "Switch to the secure desktop when prompting for elevation" to Enabled (PromptOnSecureDesktop = 1).',
    key: 'security_baseline', path: 'registry.uacPromptOnSecureDesktop', method: B, freshnessMs: F,
    judge: regJudge({ id: 'uacPromptOnSecureDesktop', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Prompts use the secure desktop.' : 'Prompts do not use the secure desktop.') }) },
  { id: 'win.smb1.server_disabled', category: 'network', severity: 'high', critical: false, desired: 'state', authority: { sources: [], undetectable: 'Windows records no policy value for the SMB 1.0 server, so who turned it off or on cannot be read.' }, title: 'SMB 1.0 server off',
    why: 'SMB 1.0 is the protocol WannaCry and NotPetya spread through.', fix: 'Turn off SMB 1.0 (Windows Features → SMB 1.0/CIFS File Sharing Support).',
    key: 'security_baseline', path: 'smb1Server.enabled', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { smb1Server: null });
      const s = sub(result, 'smb1Server');
      if (s.read !== true || typeof s.enabled !== 'boolean') return judged('unknown', 'The SMB server configuration could not be read.', { read: s.read === true, enabled: null });
      return judged(s.enabled ? 'fail' : 'pass', s.enabled ? 'The SMB 1.0 server is on.' : 'The SMB 1.0 server is off.', { read: true, enabled: s.enabled });
    } },
  { id: 'win.smb1.client_disabled', category: 'network', severity: 'medium', critical: false, desired: 'state', authority: { sources: [], undetectable: 'The SMB 1.0 client is a Windows feature; nothing records who added or removed it.' }, title: 'SMB 1.0 client off',
    why: 'The SMB 1.0 client lets the device be tricked into talking SMB 1.0 to a malicious server.', fix: 'Remove the SMB 1.0/CIFS Client feature.',
    key: 'security_baseline', path: 'registry.smb1ClientStart', method: B, freshnessMs: F,
    judge: regJudge({ id: 'smb1ClientStart', defaultValue: null, nokey: 4, pass: (v) => v === 4, says: (v) => (v === 4 ? 'The SMB 1.0 client is off or not installed.' : `The SMB 1.0 client driver is installed and set to start (start type ${v}).`) }) },
  { id: 'win.ntlm.lm_compat', category: 'identity', severity: 'high', critical: false, desired: 'state', authority: { sources: [{ reg: 'lmCompatibilityLevel' }], undetectable: SECOPT_UNSEEN }, title: 'Only NTLMv2 is sent',
    why: 'LM and NTLMv1 responses can be cracked quickly from a captured sign-in.', fix: 'Set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only" or stronger (LmCompatibilityLevel 3 or more).',
    key: 'security_baseline', path: 'registry.lmCompatibilityLevel', method: B, freshnessMs: F,
    judge: regJudge({ id: 'lmCompatibilityLevel', defaultValue: 3, pass: (v) => v >= 3 && v <= 5, says: (v) => (v >= 3 ? `NTLMv2 only (level ${v}).` : `LM or NTLMv1 can be sent (level ${v}).`) }) },
  { id: 'win.rdp.nla', category: 'network', severity: 'high', critical: false, desired: 'state', authority: { sources: [{ reg: 'rdpUserAuthentication' }] }, title: 'Remote Desktop requires Network Level Authentication',
    why: 'Without Network Level Authentication, anyone who can reach the port gets a Windows sign-in screen before proving who they are.', fix: 'Turn on "Allow connections only from computers running Remote Desktop with Network Level Authentication".',
    key: 'security_baseline', path: 'registry.rdpUserAuthentication', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { rdp: null });
      const deny = effective(reading(result, 'rdpDenyConnections'));
      // fDenyTSConnections: 1 (the default) refuses Remote Desktop connections altogether.
      const denied = deny.kind === 'value' ? deny.value === 1 : deny.kind === 'absent' ? true : null;
      if (denied === null) return judged('unknown', 'Whether Remote Desktop is on could not be read.', { rdpDeny: deny.kind });
      if (denied) return judged('not_applicable', 'Remote Desktop is off.', { rdpDeny: deny.kind === 'value' ? deny.value : 'default' });
      return regJudge({ id: 'rdpUserAuthentication', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Remote Desktop is on and requires Network Level Authentication.' : 'Remote Desktop is on without Network Level Authentication.') })(result);
    } },
  { id: 'win.lsa.protection', category: 'identity', severity: 'high', critical: false, desired: 'state', authority: { sources: [{ reg: 'lsaRunAsPpl' }], undetectable: 'The Group Policy for LSA protection writes the same value a local change does.' }, title: 'LSA protection (RunAsPPL) on',
    why: 'LSA protection stops tools such as Mimikatz from reading passwords and hashes out of memory.', fix: 'Turn on "Configure LSASS to run as a protected process" (RunAsPPL = 1 or 2), then restart.',
    key: 'security_baseline', path: 'registry.lsaRunAsPpl', method: B, freshnessMs: F,
    // Not set is unknown, not off: Windows 11 22H2 and later can turn it on without this value.
    judge: regJudge({ id: 'lsaRunAsPpl', defaultValue: null, nokey: null, pass: (v) => v === 1 || v === 2, says: (v) => (v === 1 || v === 2 ? `LSA protection is on (${v === 2 ? 'without a UEFI lock' : 'with a UEFI lock'}).` : 'LSA protection is off.') }) },
  { id: 'win.credential_guard.running', category: 'identity', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ hint: 'credentialGuard' }] }, title: 'Credential Guard running',
    why: 'Credential Guard keeps sign-in secrets out of reach of malware with administrator rights.', fix: 'Turn on Credential Guard (Virtualization Based Security with Credential Guard) where the device and its edition support it.',
    key: 'security_baseline', path: 'deviceGuard.servicesRunning', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceGuard: null });
      const g = sub(result, 'deviceGuard');
      if (g.read !== true) return judged('unknown', 'Device Guard could not be read.', { read: false });
      const running = Array.isArray(g.servicesRunning) ? (g.servicesRunning as number[]) : [];
      return judged(running.includes(1) ? 'pass' : 'fail', running.includes(1) ? 'Credential Guard is running.' : 'Credential Guard is not running.', { read: true, servicesRunning: running });
    } },
  { id: 'win.vbs.running', category: 'hardening', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ hint: 'vbs' }] }, title: 'Virtualization-based security running',
    why: 'Virtualization-based security isolates Windows\' own secrets and code-integrity checks from the rest of the system.', fix: 'Turn on virtualization-based security where the hardware supports it.',
    key: 'security_baseline', path: 'deviceGuard.vbsStatus', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { deviceGuard: null });
      const g = sub(result, 'deviceGuard');
      if (g.read !== true || typeof g.vbsStatus !== 'number') return judged('unknown', 'Device Guard could not be read.', { read: g.read === true, vbsStatus: null });
      const s = g.vbsStatus as number;
      return judged(s === 2 ? 'pass' : 'fail', s === 2 ? 'Virtualization-based security is running.' : s === 1 ? 'Virtualization-based security is turned on but not running.' : 'Virtualization-based security is off.', { read: true, vbsStatus: s });
    } },
  { id: 'win.powershell.script_block_logging', category: 'logging', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ hint: 'psScriptBlockLogging' }] }, title: 'PowerShell script block logging',
    why: 'Script block logging records the PowerShell that ran, which is how most attacks are traced afterwards.', fix: 'Turn on "Turn on PowerShell Script Block Logging" in Group Policy or an MDM profile.',
    key: 'security_baseline', path: 'registry.psScriptBlockLogging', method: B, freshnessMs: F,
    // A policy-only value: not set means not turned on.
    judge: regJudge({ id: 'psScriptBlockLogging', defaultValue: 0, nokey: 0, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Script block logging is on.' : 'Script block logging is off.') }) },
  { id: 'win.powershell.module_logging', category: 'logging', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ hint: 'psModuleLogging' }] }, title: 'PowerShell module logging',
    why: 'Module logging records the commands PowerShell modules ran.', fix: 'Turn on "Turn on Module Logging" in Group Policy or an MDM profile.',
    key: 'security_baseline', path: 'registry.psModuleLogging', method: B, freshnessMs: F,
    judge: regJudge({ id: 'psModuleLogging', defaultValue: 0, nokey: 0, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Module logging is on.' : 'Module logging is off.') }) },
  { id: 'win.autorun.disabled', category: 'hardening', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ reg: 'noDriveTypeAutoRun' }], undetectable: 'Group Policy writes AutoRun\'s value in the same place a local change does.' }, title: 'AutoRun off for every drive',
    why: 'AutoRun starts programs from a USB stick or disc as soon as it is connected.', fix: 'Set "Turn off AutoPlay" to All drives (NoDriveTypeAutoRun = 255).',
    key: 'security_baseline', path: 'registry.noDriveTypeAutoRun', method: B, freshnessMs: F,
    judge: regJudge({ id: 'noDriveTypeAutoRun', defaultValue: 0x91, nokey: 'absent', pass: (v) => v === 0xff, says: (v) => (v === 0xff ? 'AutoRun is off for every drive.' : `AutoRun is still on for some drives (NoDriveTypeAutoRun ${v}).`) }) },
  { id: 'win.guest.disabled', category: 'identity', severity: 'high', critical: false, desired: 'state', authority: { sources: [], undetectable: 'Group Policy sets the Guest account through a security template, which leaves no value Windows reports.' }, title: 'Guest account off',
    why: 'An enabled Guest account lets anyone sign in without a password of their own.', fix: 'Disable the Guest account.',
    key: 'security_baseline', path: 'guest.enabled', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { guest: null });
      const g = sub(result, 'guest');
      if (g.read !== true) return judged('unknown', 'Local accounts could not be read.', { read: false });
      if (g.found !== true || typeof g.enabled !== 'boolean') return judged('unknown', 'No Guest account was found.', { read: true, found: g.found === true });
      return judged(g.enabled ? 'fail' : 'pass', g.enabled ? 'The Guest account is enabled.' : 'The Guest account is disabled.', { read: true, found: true, enabled: g.enabled });
    } },
  { id: 'win.anonymous.sam', category: 'identity', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ reg: 'restrictAnonymousSam' }], undetectable: SECOPT_UNSEEN }, title: 'No anonymous listing of accounts',
    why: 'Anonymous enumeration hands an attacker the device\'s account names.', fix: 'Enable "Network access: Do not allow anonymous enumeration of SAM accounts" (RestrictAnonymousSAM = 1).',
    key: 'security_baseline', path: 'registry.restrictAnonymousSam', method: B, freshnessMs: F,
    judge: regJudge({ id: 'restrictAnonymousSam', defaultValue: 1, pass: (v) => v === 1, says: (v) => (v === 1 ? 'Anonymous listing of accounts is refused.' : 'Anonymous listing of accounts is allowed.') }) },
  { id: 'win.anonymous.shares', category: 'identity', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ reg: 'restrictAnonymous' }], undetectable: SECOPT_UNSEEN }, title: 'No anonymous listing of accounts and shares',
    why: 'Anonymous enumeration of shares tells an attacker where the data is.', fix: 'Enable "Network access: Do not allow anonymous enumeration of SAM accounts and shares" (RestrictAnonymous = 1).',
    key: 'security_baseline', path: 'registry.restrictAnonymous', method: B, freshnessMs: F,
    judge: regJudge({ id: 'restrictAnonymous', defaultValue: 0, pass: (v) => v >= 1, says: (v) => (v >= 1 ? 'Anonymous listing of shares is refused.' : 'Anonymous listing of shares is allowed.') }) },
  { id: 'win.defender.asr', category: 'endpoint_protection', provider: 'defender', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ defender: 'asr' }] }, title: 'Attack surface reduction rules in block mode',
    why: 'Attack surface reduction rules stop common malware behaviour, such as Office starting scripts.', fix: 'Turn on attack surface reduction rules in block mode, through Intune, Group Policy or Defender for Endpoint.',
    key: 'security_baseline', path: 'defender.asrRules', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { asr: null });
      const d = sub(result, 'defender');
      const h = obj(obj(d.hints).asr);
      const by: ManagedBy | null = h.policyState === 'set' ? 'group_policy' : h.mdmState === 'set' ? 'mdm' : null;
      if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { read: false });
      if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { read: true, supported: false });
      const rules = (Array.isArray(d.asrRules) ? d.asrRules : []).map(obj);
      const blocking = rules.filter((r) => r.action === 1 || r.action === 6).length;
      const audit = rules.filter((r) => r.action === 2).length;
      return judged(blocking > 0 ? 'pass' : 'fail', blocking > 0 ? `${blocking} rule${blocking === 1 ? '' : 's'} in block or warn mode${audit ? `, ${audit} in audit` : ''}.` : rules.length ? `No rule in block mode (${audit} in audit).` : 'No attack surface reduction rule is set.', { read: true, blocking, audit, total: rules.length }, by);
    } },
  { id: 'win.defender.pua', category: 'endpoint_protection', provider: 'defender', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ defender: 'pua' }] }, title: 'Potentially unwanted apps blocked',
    why: 'Bundled adware and unwanted installers are a common first step.', fix: 'Turn on potentially unwanted app blocking (PUAProtection = 1).',
    key: 'security_baseline', path: 'defender.puaProtection', method: B, freshnessMs: F,
    judge: defenderPref('puaProtection', 'pua', (v) => v === 1, (v) => `PUA protection is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.cloud', category: 'endpoint_protection', provider: 'defender', severity: 'medium', critical: false, desired: 'state', authority: { sources: [{ defender: 'cloud' }] }, title: 'Cloud-delivered protection',
    why: 'Cloud protection catches new malware within minutes instead of at the next signature update.', fix: 'Turn on cloud-delivered protection (MAPS reporting basic or advanced).',
    key: 'security_baseline', path: 'defender.mapsReporting', method: B, freshnessMs: F,
    judge: defenderPref('mapsReporting', 'cloud', (v) => v >= 1, (v) => (v >= 1 ? `Cloud-delivered protection is on (${v === 2 ? 'advanced' : 'basic'}).` : 'Cloud-delivered protection is off.')) },
  { id: 'win.defender.network_protection', category: 'network', provider: 'defender', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ defender: 'networkProtection' }] }, title: 'Defender network protection',
    why: 'Network protection blocks connections to known malicious sites from any program.', fix: 'Turn on network protection in block mode (EnableNetworkProtection = 1).',
    key: 'security_baseline', path: 'defender.networkProtection', method: B, freshnessMs: F,
    judge: defenderPref('networkProtection', 'networkProtection', (v) => v === 1, (v) => `Network protection is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.controlled_folders', category: 'endpoint_protection', provider: 'defender', severity: 'low', critical: false, desired: 'state', authority: { sources: [{ defender: 'controlledFolderAccess' }] }, title: 'Controlled Folder Access',
    why: 'Controlled Folder Access stops unknown programs from changing documents, which is what ransomware does.', fix: 'Turn on Controlled Folder Access in block mode, and allow the programs the customer needs.',
    key: 'security_baseline', path: 'defender.controlledFolderAccess', method: B, freshnessMs: F,
    judge: defenderPref('controlledFolderAccess', 'controlledFolderAccess', (v) => v === 1, (v) => `Controlled Folder Access is ${MODE[v] ?? `set to ${v}`}.`) },
  { id: 'win.defender.exclusions', category: 'endpoint_protection', provider: 'defender', severity: 'low', critical: false, title: 'No Defender exclusions',
    why: 'Malware hides in excluded folders, and an exclusion is easy to forget.', fix: 'Review Defender\'s exclusions on the device and remove the ones that are not needed.',
    key: 'security_baseline', path: 'defender.exclusionCounts', method: B, freshnessMs: F,
    judge: (result) => {
      if (tooLarge(result)) return judged('unknown', 'The result was too large to keep.', { exclusions: null });
      const d = sub(result, 'defender');
      if (d.read !== true) return judged('unknown', 'Defender\'s preferences could not be read.', { read: false });
      if (d.supported !== true) return judged('not_applicable', 'Microsoft Defender is not installed here.', { read: true, supported: false });
      const c = obj(d.exclusionCounts);
      const n = [c.path, c.extension, c.process];
      if (n.some((x) => typeof x !== 'number')) return judged('unknown', 'Windows did not show this account the exclusions.', { read: true, counts: n });
      const total = (n as number[]).reduce((a, b) => a + b, 0);
      return judged(total === 0 ? 'pass' : 'fail', total === 0 ? 'No exclusions.' : `${total} exclusion${total === 1 ? '' : 's'} (${c.path} path, ${c.extension} extension, ${c.process} process).`, { read: true, counts: n });
    } },
  // ── 0.243: device control, reported only (sec.device-control, §239) ──
  // Settings a policy may require (audit mode only); never set by Rem0te. Who manages them cannot be read reliably, so no authority is claimed.
  { id: 'win.removable_storage.write_denied', category: 'hardening', severity: 'low', critical: false, desired: 'state',
    authority: { sources: [], undetectable: 'The removable-storage values are Group Policy\'s own keys, which a local change writes too; Defender for Endpoint device control and third-party tools leave nothing read here.' },
    title: 'Writing to removable storage denied by policy',
    why: 'A USB drive is the easiest way to carry data off a computer or bring malware onto it.', fix: 'Where the customer wants it, deny write access to removable disks by Group Policy or MDM (Removable Storage Access), or disable the USB mass-storage driver. Rem0te reports this setting and does not change it.',
    key: 'security_baseline', path: 'deviceControl.removableStorage', method: B, freshnessMs: F, judge: removableWriteJudge },
  { id: 'win.app_control.enforced', category: 'application', severity: 'low', critical: false, desired: 'state',
    authority: { sources: [], undetectable: 'AppLocker and App Control policies arrive by Group Policy, an MDM, a policy file or a script, and none of those is read here.' },
    title: 'An application control policy enforced',
    why: 'An allow list (AppLocker or App Control for Business) stops programs nobody approved from running at all, which ordinary antivirus does not.', fix: 'Where the customer wants it, enforce an AppLocker policy (with the Application Identity service running) or an App Control for Business policy, after a period in audit mode. Rem0te reports this setting and does not change it.',
    key: 'security_baseline', path: 'deviceControl.appLocker', method: B, freshnessMs: F, judge: appControlJudge },
  // ── 0.267: removable storage as a policy chooses it (sec.removable-storage, §270) ──
  // Policy only: judged when a security policy names one, from the newest
  // security_baseline, never stored as a finding and never scored (one of the
  // three always fails, whatever the device is meant to be). A policy names at
  // most one of them (policies.ts STORAGE_CHOICE). Rem0te can apply the mode a
  // policy requires through windows.storage.removable, by plan, never on its own.
  { id: 'win.removable_storage.blocked', category: 'hardening', severity: 'low', critical: false, desired: 'state', policyOnly: true,
    authority: { sources: [], undetectable: 'The removable-storage values are Group Policy\'s own keys, which a local change and Rem0te write too; a domain Group Policy object is not read here.' },
    title: 'Removable storage: block',
    why: 'Where a customer forbids USB drives, both reading and writing them should be denied.', fix: 'Request Block from the device\'s Security tab (Removable storage); it is applied by an approved action, never on its own. Or deny it by Group Policy or MDM.',
    key: 'security_baseline', path: 'deviceControl.removableStorage', method: B, freshnessMs: F, judge: storageModeJudge('block') },
  { id: 'win.removable_storage.read_only', category: 'hardening', severity: 'low', critical: false, desired: 'state', policyOnly: true,
    authority: { sources: [], undetectable: 'The removable-storage values are Group Policy\'s own keys, which a local change and Rem0te write too; a domain Group Policy object is not read here.' },
    title: 'Removable storage: read-only',
    why: 'Read-only lets people open files from a USB drive while nothing can be copied onto one.', fix: 'Request Read-only from the device\'s Security tab (Removable storage); it is applied by an approved action, never on its own. Or deny write access by Group Policy or MDM.',
    key: 'security_baseline', path: 'deviceControl.removableStorage', method: B, freshnessMs: F, judge: storageModeJudge('read_only') },
  { id: 'win.removable_storage.allowed', category: 'hardening', severity: 'low', critical: false, desired: 'state', policyOnly: true,
    authority: { sources: [], undetectable: 'The removable-storage values are Group Policy\'s own keys, which a local change and Rem0te write too; a domain Group Policy object is not read here.' },
    title: 'Removable storage: allow',
    why: 'Where a customer relies on USB drives, a policy can say they must not be blocked.', fix: 'Request Allow from the device\'s Security tab (Removable storage); it is applied by an approved action, never on its own. Or remove the denial where it is managed.',
    key: 'security_baseline', path: 'deviceControl.removableStorage', method: B, freshnessMs: F, judge: storageModeJudge('allow') },
  // ── 0.140: the computer's own certificates (sec.certificates, §132) ──
  // Observations, not settings: no policy may name them (no `desired`), and no authority is read for them.
  { id: 'win.certs.expiring', category: 'configuration', severity: 'medium', critical: false, title: 'No machine certificate expiring within 30 days',
    why: 'When a machine certificate expires, whatever uses it (Wi-Fi or VPN sign-in, a web or remote-desktop service, device authentication) stops working, often all at once.', fix: 'Renew the certificate, or check that auto-enrolment or the service that issued it renews it, before it expires.',
    key: 'security_baseline', path: 'certificates.items', method: B, freshnessMs: F, judge: certExpiryJudge('expiring') },
  { id: 'win.certs.expired', category: 'configuration', severity: 'low', critical: false, title: 'No expired machine certificates',
    why: 'An expired certificate that was never replaced is either still in use and failing, or left over and worth removing.', fix: 'Renew the certificate if something still uses it; otherwise remove it from the computer\'s Personal store.',
    key: 'security_baseline', path: 'certificates.items', method: B, freshnessMs: F, judge: certExpiryJudge('expired') },
  { id: 'win.certs.untrusted', category: 'configuration', severity: 'medium', critical: false, title: 'Machine certificates trace to a trusted root',
    why: 'A self-signed certificate, or one from a root the computer does not trust, cannot prove the computer\'s identity to anyone else, and is a common sign of a test or interception certificate left behind.', fix: 'Replace it with a certificate from the organisation\'s certificate authority, or remove it if nothing uses it.',
    key: 'security_baseline', path: 'certificates.items', method: B, freshnessMs: F, judge: certTrustJudge },
];

/** Every control: Windows' (0.120) and, from 0.126, macOS's and Linux's. */
export const CONTROLS: readonly Control[] = [...WINDOWS_CONTROLS.map((c): Control => ({ ...c, platform: 'windows' })), ...POSIX_CONTROLS];

const BY_ID = new Map(CONTROLS.map((c) => [c.id, c]));
export function controlById(id: string): Control | undefined { return BY_ID.get(id); }
/** The Windows controls that read one diagnostics key (the diagnostics path, §114). */
export function controlsForKey(key: string): Control[] { return CONTROLS.filter((c) => c.platform === 'windows' && c.key === key && !c.policyOnly); }
/** One platform's controls, in catalog order (0.267: the policy-only ones left out). */
export function controlsForPlatform(platform: ControlPlatform): Control[] { return CONTROLS.filter((c) => c.platform === platform && !c.policyOnly); }
/** 0.267 (§270): the controls that are stored as findings and scored: every one but the policy-only ones. */
export const FINDING_CONTROLS: readonly Control[] = CONTROLS.filter((c) => !c.policyOnly);
/** The diagnostics keys that feed Windows findings. */
export const ASSESSED_KEYS = [...new Set(CONTROLS.filter((c) => c.platform === 'windows').map((c) => c.key))];

// ── Freshness, coverage, fingerprint ────────────────────────────────────────

/** Stale counts as unknown. `now` and `checkedAt` are passed in (0.127: `checkedAt` may be epoch ms); an unparsable time is stale. */
export function isStale(control: Pick<Control, 'freshnessMs'>, checkedAt: Date | string | number | null, now: number): boolean {
  if (!checkedAt) return true;
  const t = new Date(checkedAt).getTime();
  return !Number.isFinite(t) || now - t > control.freshnessMs;
}
export function effectiveStatus(control: Pick<Control, 'freshnessMs'>, status: string, checkedAt: Date | string | number | null, now: number): ControlStatus {
  if (!(CONTROL_STATUSES as readonly string[]).includes(status)) return 'unknown';
  if (status === 'not_applicable') return isStale(control, checkedAt, now) ? 'unknown' : 'not_applicable';
  return isStale(control, checkedAt, now) ? 'unknown' : (status as ControlStatus);
}

// ── Authority (0.128, sec.policy-authority, §121) ───────────────────────────

/** Defender's tamper protection source (catalog.ts TAMPER_SOURCES) as an authority. Anything not here is unknown. */
const TAMPER_AUTHORITY: ReadonlyMap<string, Authority> = new Map([['UI', 'none'], ['Signatures', 'none'], ['Intune', 'mdm'], ['ATP', 'defender_portal'], ['ConfigMgr', 'configmgr']]);
/** When more than one authority is present, the one named. */
const AUTHORITY_PRIORITY: readonly Authority[] = ['mdm', 'group_policy', 'configmgr', 'defender_portal'];

/**
 * Who manages a setting, from a security_baseline result (sanitised). Only
 * presence decides: a value present names its authority; every source read
 * and absent is none; anything unread, a result too large to keep, an agent
 * before 0.128 (no authority section), or a setting another authority can
 * manage invisibly (`undetectable`) is unknown. Never none by default.
 */
export function detectAuthority(d: AuthorityDetection, result: unknown): Authority {
  const r = obj(result);
  if (r.tooLarge === true) return 'unknown';
  const found = new Set<Authority>();
  let unread = false;
  const look = (who: Authority, st: unknown) => { if (st === 'set') found.add(who); else if (st !== 'absent' && st !== 'nokey') unread = true; };
  for (const s of d.sources) {
    if ('reg' in s) {
      const x = obj(obj(r.registry)[s.reg]);
      if (!('policyState' in x) && !('mdmState' in x)) unread = true;
      if ('policyState' in x) look('group_policy', x.policyState);
      if ('mdmState' in x) look('mdm', x.mdmState);
    } else if ('defender' in s) {
      const dd = obj(r.defender), h = obj(obj(dd.hints)[s.defender]);
      if (dd.read !== true || !('policyState' in h)) unread = true;
      else { look('group_policy', h.policyState); look('mdm', h.mdmState); }
    } else if ('hint' in s) {
      const a = obj(r.authority), h = obj(obj(a.hints)[s.hint]);
      if (a.read !== true || !('policyState' in h)) unread = true;
      else { look('group_policy', h.policyState); look('mdm', h.mdmState); }
    } else if ('profile' in s || 'trace' in s) {
      const v = 'profile' in s ? r[s.profile] : r[s.trace];
      if (v === 'yes' && 'profile' in s) found.add('mdm');
      else if (v !== 'no') unread = true;
    } else {
      const a = obj(r.authority);
      const t = a.read === true && typeof a.tamperSource === 'string' ? TAMPER_AUTHORITY.get(a.tamperSource) : undefined;
      if (t === undefined) unread = true;
      else if (t !== 'none') found.add(t);
    }
  }
  for (const p of AUTHORITY_PRIORITY) if (found.has(p)) return p;
  if (unread || d.undetectable || d.sources.length === 0) return 'unknown';
  // 0.147 (§139): an enrolled device's MDM can set this through a location not on the list, so nothing found is not known.
  if (mdmEnrolment(r) === 'enrolled') return 'unknown';
  return 'none';
}

/**
 * 0.147 (sec.authority-enrolment-read, §139): the device's MDM enrolment, as
 * the security_baseline result reports it (catalog.ts MDM_ENROLLMENT, presence
 * only). `enrolled` only from a read authority section saying `set`;
 * `not_enrolled` only from `absent` or `nokey`; anything else (an agent
 * before 0.147, unreadable, a result too large to keep) is `unknown`, never
 * "not enrolled".
 */
export type MdmEnrolment = 'enrolled' | 'not_enrolled' | 'unknown';
export function mdmEnrolment(result: unknown): MdmEnrolment {
  const r = obj(result);
  if (r.tooLarge === true) return 'unknown';
  const a = obj(r.authority);
  if (a.read !== true) return 'unknown';
  if (a.mdmEnrollment === 'set') return 'enrolled';
  return a.mdmEnrollment === 'absent' || a.mdmEnrollment === 'nokey' ? 'not_enrolled' : 'unknown';
}

/** A stored authority as it reads now: anything not on the list, or older than the control's freshness limit, is unknown. */
export function effectiveAuthority(control: Pick<Control, 'freshnessMs'>, stored: string | null | undefined, checkedAt: Date | string | number | null, now: number): Authority {
  if (!stored || !(AUTHORITIES as readonly string[]).includes(stored)) return 'unknown';
  return isStale(control, checkedAt, now) ? 'unknown' : (stored as Authority);
}

/** Decided ÷ applicable, over effective statuses. Unknown is applicable and undecided; not applicable is neither. */
export function coverageOf(statuses: ControlStatus[]): { decided: number; applicable: number; passed: number; failed: number; unknown: number; notApplicable: number } {
  const passed = statuses.filter((s) => s === 'pass').length, failed = statuses.filter((s) => s === 'fail').length;
  const unknown = statuses.filter((s) => s === 'unknown').length, notApplicable = statuses.filter((s) => s === 'not_applicable').length;
  return { decided: passed + failed, applicable: passed + failed + unknown, passed, failed, unknown, notApplicable };
}

function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v as R).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as R)[k])}`).join(',')}}`;
}
/** sha256 over the canonical [control id, status, basis], as host-security's fingerprintOf. */
export function fingerprintOf(controlId: string, status: ControlStatus, basis: unknown): string {
  return createHash('sha256').update(canonical([controlId, status, basis])).digest('hex');
}

/**
 * The Diagnostics tab's reading of a security_baseline result: its controls
 * as items, in the shape interpret.ts gives the other palette keys. Pass is
 * Healthy, fail is Warning (Critical for a critical control), unknown is
 * Unknown and not applicable is Unsupported.
 */
export function baselineInterpretation(result: unknown, evidenceAt: string | null) {
  const findings = controlsForKey('security_baseline').map((c) => {
    const j = c.judge(result, evidenceAt);
    const state: HealthState = j.status === 'pass' ? 'healthy' : j.status === 'fail' ? (c.critical || c.severity === 'critical' ? 'critical' : 'warning') : j.status === 'unknown' ? 'unknown' : 'unsupported';
    return { id: c.id, label: c.title, state, detail: j.managedBy ? `${j.evidence} Set by ${j.managedBy === 'mdm' ? 'an MDM' : 'Group Policy'}.` : j.evidence, evidenceAt };
  });
  const rank: Record<HealthState, number> = { critical: 4, warning: 3, unknown: 2, unsupported: 1, healthy: 0 };
  const overall = findings.length ? findings.reduce<HealthState>((a, f) => (rank[f.state] > rank[a] ? f.state : a), 'healthy') : 'unknown';
  return { version: CONTROLS_VERSION, overall, findings };
}

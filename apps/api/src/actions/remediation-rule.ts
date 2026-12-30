import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../integration/crypto';
import { APPROVALS_REQUIRED, SERVICE_CONTROL, SERVICE_NAME_RE, SERVICE_START, catalogEntry, serviceDisplayNameOk, serviceRefusal, type Plan, type Risk } from './catalog';
import { SCRIPT_RUN_ACTION, argumentsProblem, canonical, definitionSha256 } from './script-run';
import { AutomationComputer, ScriptTask } from './automation-policy';
import { MAX_POLICY_DAYS, POLICY_PROPOSAL_DAYS, expiryMsOf, expiryProblem } from './patch-policy';

/**
 * Automatic remediation rules (0.266, §269, au.remediation).
 *
 * "When monitor M (or an alert of these kinds, at least this severity) is
 * open on a computer in scope S, run catalog action A with these exact
 * parameters." Shared, as code, by the portal and the approval signer, like
 * automation-policy.ts. Pure: no clock but the one passed in, no I/O, no
 * Nest, no Prisma. It is on build-approval-signer.mjs's allowed list.
 *
 * The document is approved once on the approval signer, by passkeys, in the
 * number the action's risk needs (APPROVALS_REQUIRED: one approver for a low
 * risk action, two for a high risk one), or activated there at admission in
 * direct mode (§58). After that the signer signs a remediation plan on its
 * own, but only a plan `evaluateRemediationPlan` finds inside the document
 * AND that passes the signer's ordinary admission (`admitPlan`: catalog,
 * business mode and sign-off, the script allowlist, pauses):
 *
 *   action      exactly the task's action id, version and parameters (a
 *               script: exactly the allowlisted block); nothing else;
 *   computer    one per plan, of the rule's business; a named computer by
 *               its enrolled identity; a workstation-only rule only a
 *               workstation; the plan's risk the catalog's own for it;
 *   trigger     the alert the portal names matches the rule's trigger
 *               (monitor key, kinds, minimum severity);
 *   rate        from the signer's own ledger, never the portal's: no plan
 *               while the same computer's previous one is open, a cooldown
 *               per computer, at most `maxPerHour` plans per rule, at most
 *               `maxPerDevicePerDay` per computer, at most
 *               `maxAttemptsPerAlert` per alert;
 *   standing    not revoked, not expired, the stored approval verifies,
 *               the quorum still holds (a direct-mode rule stops counting
 *               when the business leaves direct mode).
 *
 * What the signer cannot know, it does not claim: whether the alert is real
 * (the portal names it), or whether a site or device group really holds the
 * computer (the portal resolves membership; the signer checks the business).
 * A compromised portal can therefore at most run the approved action, with
 * the approved parameters, on a computer of the approved business (or the
 * named computers), at the approved rate. The approval page says so.
 *
 * Nothing here creates a second way to run anything: a remediation is an
 * ordinary signed plan, and the agent verifies it exactly as any other.
 */

export const REMEDIATION_SCHEMA = 'rem0te-remediation-rule/1';
/** Domain separation for the document's digest and for the signer's signature over an approved one. */
export const REMEDIATION_DIGEST_PREFIX = 'rem0te-remediation-rule-v1\n';
export const REMEDIATION_SIGNING_PREFIX = 'rem0te-remediation-rule-approved-v1\n';
export const MAX_REMEDIATION_DAYS = MAX_POLICY_DAYS;
export const REMEDIATION_PROPOSAL_DAYS = POLICY_PROPOSAL_DAYS;
/** A remediation plan is for now: valid at most this long after it is signed. */
export const REMEDIATION_PLAN_MINUTES = 60;
/** The signer keeps its ledger this long; no decision looks further back than a day, except attempts per alert. */
export const REMEDIATION_LEDGER_KEEP_DAYS = 8;
/** Named computers a rule may list. */
export const MAX_REMEDIATION_COMPUTERS = 25;
export const LIMITS = {
  cooldownMinutes: { min: 5, max: 1440 },
  maxAttemptsPerAlert: { min: 1, max: 5 },
  maxPerHour: { min: 1, max: 20 },
  maxPerDevicePerDay: { min: 1, max: 12 },
  verifyMinutes: { min: 2, max: 120 },
} as const;
export const SEVERITIES = ['INFO', 'WARNING', 'CRITICAL'] as const;
export type RemediationSeverity = (typeof SEVERITIES)[number];
export const SEVERITY_RANK: Record<RemediationSeverity, number> = { INFO: 0, WARNING: 1, CRITICAL: 2 };
/** The signer accepts plans this many minutes off its clock. */
const CLOCK_SKEW_MS = 5 * 60_000;

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const Hex32 = z.string().regex(/^[a-f0-9]{32}$/);
const Iso = z.string().datetime();
/** A monitor's key, as monitoring/engine.ts RULE_KEY (copied: the signer does not load the engine). */
export const MONITOR_KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** An alert kind: a MonitorKind name (or SITE_OUTAGE, which no rule may name: it has no computer). */
const KIND_RE = /^[A-Z][A-Z_]{2,39}$/;

// ── The trigger ─────────────────────────────────────────────────────────────

/**
 * Which alerts fire the rule. `monitorKey` names one monitor (the same key at
 * every scope); `kinds` names alert kinds. At least one of the two; when
 * both are given, an alert must match both. `minSeverity` always applies.
 */
export const RemediationTrigger = z.object({
  monitorKey: z.string().regex(MONITOR_KEY_RE).nullable(),
  kinds: z.array(z.string().regex(KIND_RE)).max(5),
  minSeverity: z.enum(SEVERITIES),
}).strict();
export type RemediationTrigger = z.infer<typeof RemediationTrigger>;

/** The alert a plan is for, as the portal names it. Checked against the trigger; the signer cannot know more. */
export const AlertRef = z.object({
  alertId: Id,
  monitorKey: z.string().regex(MONITOR_KEY_RE),
  kind: z.string().regex(KIND_RE),
  severity: z.enum(SEVERITIES),
}).strict();
export type AlertRef = z.infer<typeof AlertRef>;

export function triggerMatches(t: RemediationTrigger, a: Pick<AlertRef, 'monitorKey' | 'kind' | 'severity'>): boolean {
  if (t.monitorKey === null && t.kinds.length === 0) return false;
  if (t.monitorKey !== null && t.monitorKey !== a.monitorKey) return false;
  if (t.kinds.length && !t.kinds.includes(a.kind)) return false;
  const want = SEVERITY_RANK[t.minSeverity], got = SEVERITY_RANK[a.severity as RemediationSeverity];
  return got !== undefined && want !== undefined && got >= want;
}

// ── The scope ───────────────────────────────────────────────────────────────

export const RemediationScope = z.discriminatedUnion('kind', [
  /** Every computer of the rule's business. */
  z.object({ kind: z.literal('business') }).strict(),
  /** One site of the business. The portal resolves it; the signer checks the business. */
  z.object({ kind: z.literal('site'), siteId: Id, siteName: z.string().min(1).max(120) }).strict(),
  /** One device group of the business. The portal resolves it; the signer checks the business. */
  z.object({ kind: z.literal('group'), groupId: Id, groupName: z.string().min(1).max(120) }).strict(),
  /** Named computers, bound to their enrolled identity: the signer checks each. */
  z.object({ kind: z.literal('computers'), computers: z.array(AutomationComputer).min(1).max(MAX_REMEDIATION_COMPUTERS) }).strict(),
]);
export type RemediationScope = z.infer<typeof RemediationScope>;

// ── The action ──────────────────────────────────────────────────────────────

/** Start the Print Spooler (windows.service.start@1): low risk on one workstation, high on anything else. */
export const SpoolerTask = z.object({ kind: z.literal('spooler_start'), params: z.object({ service: z.literal('Spooler') }).strict() }).strict();
/** Start or restart one named Windows service (windows.service.control@1). Never stop, never its start type. */
export const SERVICE_TASK_OPS = ['start', 'restart'] as const;
export const ServiceTask = z.object({
  kind: z.literal('service'),
  params: z.object({ service: z.string().regex(SERVICE_NAME_RE), displayName: z.string().refine(serviceDisplayNameOk), op: z.enum(SERVICE_TASK_OPS) }).strict(),
}).strict();
export const RemediationTask = z.discriminatedUnion('kind', [SpoolerTask, ServiceTask, ScriptTask]);
export type RemediationTask = z.infer<typeof RemediationTask>;

/** The catalog action a task's plans name. */
export function remediationAction(t: Pick<RemediationTask, 'kind'>): { id: string; version: number } {
  if (t.kind === 'spooler_start') return { id: SERVICE_START.id, version: SERVICE_START.version };
  if (t.kind === 'service') return { id: SERVICE_CONTROL.id, version: SERVICE_CONTROL.version };
  return { id: SCRIPT_RUN_ACTION, version: 1 };
}

/**
 * The risk the rule is approved at: the catalog's own risk for the worst
 * computer the rule may name. A workstation-only rule is judged on one
 * workstation; any other on a server. So the Print Spooler start on
 * workstations needs one approver; everything else here needs two.
 */
export function ruleRisk(doc: Pick<RemediationDoc, 'task' | 'workstationsOnly'>): Risk {
  const a = remediationAction(doc.task);
  const entry = catalogEntry(a.id, a.version);
  if (!entry) return 'high';
  return entry.risk([{ deviceClass: doc.workstationsOnly ? 'WORKSTATION' : 'SERVER' }]);
}

// ── The document ────────────────────────────────────────────────────────────

export const RemediationLimits = z.object({
  /** After a plan for a computer under this rule, none for that computer for this long. */
  cooldownMinutes: z.number().int().min(LIMITS.cooldownMinutes.min).max(LIMITS.cooldownMinutes.max),
  /** Plans per alert; after this many the alert is left for a person. */
  maxAttemptsPerAlert: z.number().int().min(LIMITS.maxAttemptsPerAlert.min).max(LIMITS.maxAttemptsPerAlert.max),
  /** Plans per rule in any hour. */
  maxPerHour: z.number().int().min(LIMITS.maxPerHour.min).max(LIMITS.maxPerHour.max),
  /** Plans per computer under this rule in any 24 hours. */
  maxPerDevicePerDay: z.number().int().min(LIMITS.maxPerDevicePerDay.min).max(LIMITS.maxPerDevicePerDay.max),
}).strict();
export type RemediationLimits = z.infer<typeof RemediationLimits>;

export const RemediationDoc = z.object({
  schema: z.literal(REMEDIATION_SCHEMA),
  ruleId: Hex32,
  name: z.string().min(3).max(120),
  businessId: Id,
  businessName: z.string().max(120),
  trigger: RemediationTrigger,
  scope: RemediationScope,
  /** Only computers whose class is WORKSTATION. */
  workstationsOnly: z.boolean(),
  task: RemediationTask,
  limits: RemediationLimits,
  /** How long after the action's result the monitor has to clear before the attempt counts as "did not clear the alert". */
  verifyMinutes: z.number().int().min(LIMITS.verifyMinutes.min).max(LIMITS.verifyMinutes.max),
  createdAt: Iso,
  /** Every rule expires: at most 90 days. There is no "never" for a rule that acts on its own. */
  expiresAt: Iso,
  createdBy: z.object({ userId: Id, name: z.string().max(120) }).strict(),
  reason: z.string().min(3).max(500),
}).strict();
export type RemediationDoc = z.infer<typeof RemediationDoc>;

export function remediationDigest(doc: RemediationDoc): string {
  return createHash('sha256').update(REMEDIATION_DIGEST_PREFIX).update(canonicalJson(doc)).digest('hex');
}

export interface RemediationApproval { userId: string; name: string; role: 'approver' | 'customer'; credentialSha256: string; at: string }

/** The bytes the signer signs when a rule reaches its quorum: the document and who approved it. */
export function remediationSigningBytes(doc: RemediationDoc, approvals: RemediationApproval[]): Buffer {
  return Buffer.from(REMEDIATION_SIGNING_PREFIX + canonicalJson({ digest: remediationDigest(doc), approvals }), 'utf8');
}

type Problem = { ok: true } | { ok: false; reason: string; message: string };
const bad = (reason: string, message: string): Problem => ({ ok: false, reason, message });

/** Rules a schema cannot say. Checked by the portal before it proposes, and by the signer before it admits. */
export function validateRemediationDoc(doc: RemediationDoc, now: Date): Problem {
  if ('expiry' in (doc as Record<string, unknown>)) return bad('expiry_unknown', 'A remediation rule always has an expiry date.');
  const ex = expiryProblem(doc, now, MAX_REMEDIATION_DAYS, 'remediation rule');
  if (ex) return bad(ex.reason, ex.message);
  if (Date.parse(doc.createdAt) > now.getTime() + CLOCK_SKEW_MS) return bad('bad_created', 'The rule is dated in the future.');
  const t = doc.trigger;
  if (t.monitorKey === null && t.kinds.length === 0) return bad('trigger_empty', 'Name a monitor or at least one alert kind.');
  if (new Set(t.kinds).size !== t.kinds.length) return bad('trigger_duplicate', 'An alert kind is named twice.');
  if (t.kinds.includes('SITE_OUTAGE')) return bad('trigger_no_computer', 'A site outage has no computer to act on.');
  const task = doc.task;
  if (task.kind === 'service') {
    const r = serviceRefusal(task.params.service, task.params.op);
    if (r) return bad(`service_${r.code}`, r.reason);
  } else if (task.kind === 'script') {
    const s = task.script;
    if (task.params.sha256 !== s.contentSha256 || task.params.scriptVersionId !== s.versionId) return bad('script_mismatch', 'The script parameters do not name the allowlisted version.');
    if (definitionSha256(s) !== s.definitionSha256) return bad('script_mismatch', 'The script block does not hash to its definition.');
    if (s.businessId !== null && s.businessId !== doc.businessId) return bad('script_wrong_business', 'This script belongs to another business.');
    const why = argumentsProblem(s.parameters, task.params.parameters);
    if (why) return bad('arguments_not_allowed', `The arguments do not match the script's declared parameters: ${why}.`);
  } else if (task.kind !== 'spooler_start') return bad('task_unknown', 'The action is not one this version knows.');
  if (doc.scope.kind === 'computers') {
    const cs = doc.scope.computers;
    if (new Set(cs.map((c) => c.endpointId)).size !== cs.length || new Set(cs.map((c) => c.rustdeskId)).size !== cs.length) return bad('duplicate_target', 'A computer is named twice.');
    // 0.311 (§316): a management ID names a Proxmox VE node in a discovery schedule only; a remediation rule names RustDesk computers.
    if (cs.some((c) => c.managementId !== undefined || c.rustdeskId === '')) return bad('target_management_id', 'A remediation rule names computers by their RustDesk ID.');
  }
  if (doc.limits.maxPerDevicePerDay < doc.limits.maxAttemptsPerAlert) return bad('limits_inconsistent', 'The daily limit per computer is lower than the attempts per alert; no alert could have its attempts.');
  return { ok: true };
}

/**
 * The quorum a rule needs: as many distinct approvers (not its author) as
 * the catalog requires for the rule's risk, and a customer sign-off where the
 * business requires one. In direct mode (§58) none: the signer activates it
 * at admission, and it stops counting when the business leaves direct mode.
 */
export function remediationQuorum(doc: Pick<RemediationDoc, 'createdBy' | 'task' | 'workstationsOnly'>, approvals: RemediationApproval[], customerSignoff: boolean, direct = false): boolean {
  if (direct) return !customerSignoff;
  const approvers = new Set(approvals.filter((a) => a.role === 'approver' && a.userId !== doc.createdBy.userId).map((a) => a.userId));
  if (approvers.size < APPROVALS_REQUIRED[ruleRisk(doc)]) return false;
  if (customerSignoff && !approvals.some((a) => a.role === 'customer' && a.userId !== doc.createdBy.userId && !approvers.has(a.userId))) return false;
  return true;
}

// ── The signer's decision ───────────────────────────────────────────────────

export type RemediationStatus = 'AWAITING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED' | 'EXPIRED';
/** One plan the signer signed under a rule: its ledger, on the signer's own disk. */
export interface RemediationLedgerEntry {
  jobId: string;
  endpointId: string;
  alertId: string;
  signedAt: string; notBefore: string; notAfter: string;
  planSha256: string;
}
export interface RemediationState {
  doc: RemediationDoc;
  digest: string;
  status: RemediationStatus;
  approvals: RemediationApproval[];
  /** Did this signer's signature over (doc, approvals) verify? Computed by the signer with its own key. */
  signatureValid: boolean;
  revokedAt: string | null;
  ledger: RemediationLedgerEntry[];
}
export interface RemediationPlanRequest { plan: Plan; ruleDigest: string; alert: unknown }
export type RemediationDecision = { ok: true; alert: AlertRef } | { ok: false; code: string; message: string };

const no = (code: string, message: string): RemediationDecision => ({ ok: false, code, message });

/**
 * Is this plan inside the remediation rule? Every refusal is its own code,
 * because each is a different thing a compromised portal might try. The
 * signer runs its ordinary admission (admitPlan) as well: the catalog, the
 * business's mode, the script allowlist and the pauses decide there.
 */
export function evaluateRemediationPlan(s: RemediationState, r: RemediationPlanRequest, opts: { now: Date; customerSignoff: boolean; direct?: boolean }): RemediationDecision {
  const { doc } = s, p = r.plan, now = opts.now;
  // The rule itself.
  if (s.revokedAt || s.status === 'REVOKED') return no('rule_revoked', 'This remediation rule was revoked; nothing more is signed under it.');
  if (remediationDigest(doc) !== s.digest || r.ruleDigest !== s.digest) return no('rule_digest_mismatch', 'The rule digest does not match the approved rule.');
  const exp = expiryMsOf(doc);
  if (exp === null || !Number.isFinite(exp)) return no('expiry_unknown', 'The rule\'s expiry is not one this signer knows; nothing is signed under it.');
  if (now.getTime() >= exp) return no('rule_expired', 'This remediation rule has expired. Approve a new one.');
  if (s.status !== 'ACTIVE') return no('rule_not_active', `This remediation rule is ${s.status.toLowerCase().replace(/_/g, ' ')}.`);
  if (!s.signatureValid) return no('rule_signature_invalid', 'The stored rule does not verify against this signer\'s key.');
  if (!remediationQuorum(doc, s.approvals, false, opts.direct === true)) return no('rule_not_approved', `This rule does not carry the ${APPROVALS_REQUIRED[ruleRisk(doc)]} approval(s) its action needs from people other than its author (a rule activated in direct mode stops counting when the business leaves direct mode).`);
  if (!remediationQuorum(doc, s.approvals, opts.customerSignoff, opts.direct === true)) return no('rule_mismatch', 'This business now requires customer sign-off, which this rule was not approved with. Approve a new rule.');

  // The action: exactly the approved one.
  const want = remediationAction(doc.task);
  if (p.action.id !== want.id || p.action.version !== want.version) return no('action_not_in_rule', `This rule signs ${want.id}@${want.version} only.`);
  if (canonical(p.params) !== canonical(doc.task.params)) return no('params_not_in_rule', 'The plan\'s parameters are not exactly the rule\'s.');
  if (doc.task.kind === 'script') {
    if (!p.script || canonical(p.script) !== canonical(doc.task.script)) return no('script_not_in_rule', 'The plan does not run the script version this rule names.');
  } else if (p.script) return no('script_not_in_rule', 'This rule runs no script.');
  if (p.display?.software || p.display?.deployment || (p.display?.updates ?? []).length) return no('bad_display', 'A remediation plan names no software, deployment or update.');
  if (p.display?.policy?.id !== doc.ruleId || p.display.policy.digest !== s.digest) return no('bad_display', 'The plan must name this rule.');
  if (p.requestedBy.userId !== doc.createdBy.userId || p.requestedBy.via !== 'portal') return no('requester_mismatch', 'A remediation plan is requested on behalf of the rule\'s author, through the portal.');
  if (p.origin.kind !== 'technician') return no('origin_mismatch', 'A remediation plan is the rule\'s own, never an AI suggestion.');

  // The computer: one, of this business, in the rule's scope as far as this signer can tell.
  if (p.targets.length !== 1) return no('one_computer', 'A remediation plan names one computer.');
  const tg = p.targets[0];
  if (tg.businessId !== doc.businessId) return no('computer_not_in_rule', `${tg.hostname} is not a computer of ${doc.businessName}.`);
  if (doc.scope.kind === 'computers') {
    const c = doc.scope.computers.find((x) => x.endpointId === tg.endpointId);
    if (!c || tg.rustdeskId !== c.rustdeskId || tg.deviceSecretSha256 !== c.deviceSecretSha256) return no('computer_not_in_rule', `${tg.hostname} is not named by this rule, or is not the computer that was approved (its enrolled identity differs).`);
  } else if (!['business', 'site', 'group'].includes(doc.scope.kind)) return no('computer_not_in_rule', 'The rule\'s scope is not a kind this signer knows.');
  if (doc.workstationsOnly && tg.deviceClass !== 'WORKSTATION') return no('computer_not_in_rule', `${tg.hostname} is not a workstation, and this rule acts on workstations only.`);
  const entry = catalogEntry(want.id, want.version);
  const planRisk = entry ? entry.risk(p.targets) : 'high';
  if (p.policy.risk !== planRisk) return no('risk_mismatch', 'The plan\'s risk is not the catalog\'s for this computer.');
  if (APPROVALS_REQUIRED[planRisk] > APPROVALS_REQUIRED[ruleRisk(doc)]) return no('risk_above_rule', 'This computer makes the action higher risk than the rule was approved for.');

  // The alert, as named.
  const a = AlertRef.safeParse(r.alert);
  if (!a.success) return no('alert_invalid', 'The plan must name the alert it is for (id, monitor, kind and severity).');
  if (!triggerMatches(doc.trigger, a.data)) return no('trigger_mismatch', 'The alert named does not match this rule\'s trigger.');

  // When: now, and briefly.
  const nb = Date.parse(p.window.notBefore), na = Date.parse(p.window.notAfter);
  if (nb < now.getTime() - CLOCK_SKEW_MS || nb > now.getTime() + CLOCK_SKEW_MS) return no('window_not_now', 'A remediation plan starts when it is signed.');
  if (!(na > nb) || na - nb > REMEDIATION_PLAN_MINUTES * 60_000) return no('window_too_long', `A remediation plan is valid for at most ${REMEDIATION_PLAN_MINUTES} minutes.`);
  if (na > exp) return no('rule_expired', 'The plan would run past the rule\'s expiry.');

  // The rate, from this signer's own ledger.
  const t = now.getTime(), L = doc.limits;
  const mine = s.ledger.filter((e) => e.endpointId === tg.endpointId);
  const open = mine.find((e) => Date.parse(e.notAfter) > t);
  if (open) return no('previous_run_open', `An earlier remediation of ${tg.hostname} under this rule (${open.jobId}) is still open until ${open.notAfter}.`);
  const last = mine.reduce((m, e) => Math.max(m, Date.parse(e.signedAt)), 0);
  if (last && t - last < L.cooldownMinutes * 60_000) return no('cooldown', `${tg.hostname} was remediated under this rule at ${new Date(last).toISOString()}; the rule waits ${L.cooldownMinutes} minute(s) between attempts on one computer.`);
  const lastHour = s.ledger.filter((e) => t - Date.parse(e.signedAt) < 3_600_000).length;
  if (lastHour >= L.maxPerHour) return no('rule_rate_limit', `${lastHour} plan(s) were signed under this rule in the last hour; it allows ${L.maxPerHour}.`);
  const today = mine.filter((e) => t - Date.parse(e.signedAt) < 86_400_000).length;
  if (today >= L.maxPerDevicePerDay) return no('device_rate_limit', `${tg.hostname} has had ${today} remediation(s) under this rule in 24 hours; the rule allows ${L.maxPerDevicePerDay}.`);
  const tries = s.ledger.filter((e) => e.alertId === a.data.alertId).length;
  if (tries >= L.maxAttemptsPerAlert) return no('attempts_exhausted', `This alert has had ${tries} attempt(s); the rule allows ${L.maxAttemptsPerAlert}. It is left for a person.`);
  return { ok: true, alert: a.data };
}

/** The ledger entry the signer appends when it signs a plan under a rule. */
export function remediationLedgerEntry(p: Plan, alertId: string, signedAt: Date, planSha256: string): RemediationLedgerEntry {
  return { jobId: p.jobId, endpointId: p.targets[0].endpointId, alertId, signedAt: signedAt.toISOString(), notBefore: p.window.notBefore, notAfter: p.window.notAfter, planSha256 };
}

// ── In words (the approval page and the portal) ─────────────────────────────

export function remediationTaskInWords(t: RemediationTask): string {
  if (t.kind === 'spooler_start') return 'Start the Print Spooler (windows.service.start@1)';
  if (t.kind === 'service') return `${t.params.op === 'restart' ? 'Restart' : 'Start'} the Windows service ${t.params.service} ("${t.params.displayName}") (windows.service.control@1)`;
  if (t.kind === 'script') {
    const args = Object.entries(t.params.parameters ?? {});
    return `Run the approved script "${t.script.name}" version ${t.script.version}${args.length ? ` with ${args.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ')}` : ' with no arguments'} (windows.script.run@1)`;
  }
  return 'an unrecognised action (nothing runs)';
}

export function triggerInWords(t: RemediationTrigger): string {
  const parts: string[] = [];
  if (t.monitorKey) parts.push(`the monitor "${t.monitorKey}"`);
  if (t.kinds.length) parts.push(`an alert of kind ${t.kinds.join(' or ')}`);
  return `When ${parts.join(' and ') || 'nothing'} is open at ${t.minSeverity.toLowerCase()} severity or above`;
}

export function scopeInWords(s: RemediationScope, businessName: string, workstationsOnly: boolean): string {
  const w = workstationsOnly ? ' (workstations only)' : '';
  if (s.kind === 'business') return `on any computer of ${businessName}${w}`;
  if (s.kind === 'site') return `on a computer of the site "${s.siteName}" of ${businessName}${w}; the approval signer cannot see sites and checks only the business`;
  if (s.kind === 'group') return `on a member of the device group "${s.groupName}" of ${businessName}${w}; the approval signer cannot see groups and checks only the business`;
  if (s.kind === 'computers') return `on ${s.computers.map((c) => c.hostname).join(', ')}${w}`;
  return 'on no computer (an unrecognised scope)';
}

export function limitsInWords(l: RemediationLimits, verifyMinutes: number): string {
  return `at most ${l.maxAttemptsPerAlert} attempt(s) per alert, ${l.cooldownMinutes} minute(s) apart on one computer, ${l.maxPerDevicePerDay} per computer per day and ${l.maxPerHour} per hour for the rule; an attempt counts only if the monitor clears within ${verifyMinutes} minute(s) of the action's result`;
}

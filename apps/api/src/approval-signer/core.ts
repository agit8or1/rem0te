/**
 * The approval signer's decision logic (v0.26). Pure: no HTTP, no clock but
 * the one passed in, no database — the portal's database is exactly what this
 * process must not trust.
 *
 * What it holds that the portal does not:
 *   - the job-approval signing key (Ed25519), readable only by this process's
 *     Unix user;
 *   - the roster: who may approve, for which businesses, identified by their
 *     passkey's public key — enrolled by an operator ceremony, never read
 *     from the portal at decision time;
 *   - the policy: which businesses require customer sign-off, and (0.40)
 *     which are in direct mode.
 *
 * So a compromised portal or database can propose a plan, but cannot make it
 * signed: every signature needs fresh, user-verified passkey assertions from
 * roster members over the exact plan this process rendered, from distinct
 * people who are not the requester, in the number the catalog and this
 * process's own policy require.
 *
 * Direct mode (0.40) is the exception its operator chooses, per business,
 * with this process's CLI and nothing else: a plan for such a business is
 * signed at admission, after every other check here, with no approvers.
 * There a compromised portal CAN have plans signed — what an RMM's own agent
 * normally allows — and what still bounds it is this process's catalog,
 * pauses, allowlist and revocations, and the agent's own checks.
 */
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomInt, sign as edSign, timingSafeEqual, verify as edVerify, type KeyObject } from 'node:crypto';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { canonicalJson } from '../integration/crypto';
import {
  APPROVALS_REQUIRED, DIRECT, ENVELOPE_SCHEMA, PLAN_SIGNING_PREFIX, Plan, REBOOT_SCHEDULE, catalogEntry, planDigest, validatePlanAction, type Envelope,
} from '../actions/catalog';
import {
  POLICY_PROPOSAL_DAYS, PolicyDoc, RingEvidence as RingEvidenceSchema, expiryMsOf, evaluatePolicyPlan, occurrenceAt, policyDigest, policyQuorum, policySigningBytes, validatePolicyDoc,
  type LedgerEntry, type PolicyApproval, type PolicyComputer, type PolicyDecision, type PolicyPlanRequest, type PolicyStatus,
} from '../actions/patch-policy';
import { resultKeyFingerprint } from '../actions/device-result';
import {
  AUTOMATION_PROPOSAL_DAYS, AutomationDoc, RESTART_LEDGER_KEEP_DAYS, automationDigest, automationLedgerEntry, automationQuorum, automationSigningBytes, evaluateAutomationPlan, validateAutomationDoc,
  type AutomationApproval, type AutomationLedgerEntry, type AutomationStatus,
} from '../actions/automation-policy';
import { parseAllowance, retryApprovalDigest, retryPlanProblem, retryRefusal, type RetryAllowance } from '../actions/retry';
import {
  SCRIPT_ALLOWLIST_APPROVALS, isScriptRunAction, ScriptProposal, ScriptReviewRequest, argumentsProblem, canonical, classifyContentRisk, contentProblem, scriptBlockOf, sha256Hex,
  type ReviewAttestation,
} from '../actions/script-run';

export type Role = 'approver' | 'customer';
export interface RosterMember {
  userId: string;
  name: string;
  /** base64url credential id, as WebAuthn reports it. */
  credentialId: string;
  /** base64url COSE public key. */
  publicKey: string;
  counter: number;
  /** Business ids, or '*' for every business. */
  approve: string[];
  /** Business ids this person may sign off for as the customer. Never '*'. */
  customer: string[];
  addedAt: string;
  disabled?: boolean;
  /**
   * 0.220 (§215): the RP ID the passkey was created for, when known: the
   * signer's own (enrolled on its page) or the portal's (from an export that
   * names it). A passkey signs only for that RP ID.
   */
  rpId?: string;
  /** 0.220: 'invite' when enrolled on this signer's page; absent for an export. */
  enrolledVia?: 'invite' | 'export';
}
export interface Roster { members: RosterMember[] }
/** One business's rules. `approval` (0.40) is 'direct' or 'signed'; absent is 'signed'. */
export interface BusinessPolicy { customerSignoff: boolean; approval?: 'direct' | 'signed' }
export interface Policy { default: BusinessPolicy; businesses: Record<string, BusinessPolicy> }
export type ApprovalMode = 'direct' | 'signed';

export type JobStatus = 'AWAITING_APPROVAL' | 'SIGNED' | 'REJECTED' | 'CANCELED' | 'EXPIRED';
export interface Decision { userId: string; name: string; role: Role; decision: 'approve' | 'reject'; credentialSha256: string; at: string }
export interface JobRecord {
  jobId: string;
  status: JobStatus;
  plan: Plan;
  digest: string;
  decisions: Decision[];
  envelope: Envelope | null;
  createdAt: string;
  updatedAt: string;
  /**
   * 0.116 (§110): retries the approvers allowed when they approved it. Set
   * once, at the proposal; the approvers' passkeys sign it (approvalDigest).
   */
  retry?: RetryAllowance;
  /** 0.116: every retry signed under this job, per computer. */
  retries?: { jobId: string; endpointIds: string[]; signedAt: string; notBefore: string; notAfter: string }[];
  /** 0.116: on a retry, the job whose approval it carries. */
  retryOf?: string;
  /**
   * 0.304 (pm.linux-schedule-signer-window): admitted under a signed Linux
   * maintenance schedule, inside this segment of its window. Set once, here.
   */
  linuxSchedule?: { scheduleId: string; name: string; digest: string; phase: string; zone: string; segment: { start: string; end: string } };
}
/**
 * One single-use WebAuthn challenge. `kind: 'policy'` (0.32) is a policy
 * decision and `kind: 'script'` (0.34) an allowlist decision; `jobId` is then
 * the policy's or the entry's id; `kind: 'automation'` (0.58) an automation
 * policy decision, `jobId` its id; `kind: 'review'` (0.213, §208) a
 * reviewer's attestation of a library version, `jobId` the review request;
 * `kind: 'enrol'` (0.220, §215) an approver creating a passkey on this
 * process's page, `jobId` the invite; `kind: 'remediation'` (0.266, §269) a
 * remediation rule decision, `jobId` the rule's id; `kind: 'linux-schedule'`
 * (0.304) a Linux maintenance schedule decision, `jobId` the schedule's id;
 * `kind: 'third-party'` (0.317, §328) a curated third-party update policy
 * decision, `jobId` the policy's id.
 */
export interface Challenge { id: string; kind?: 'policy' | 'script' | 'automation' | 'review' | 'enrol' | 'remediation' | 'linux-schedule' | 'third-party'; jobId: string; digest: string; decision: 'approve' | 'reject'; role: Role; expiresAt: string; used: boolean }

export class Refused extends Error { constructor(public code: string, msg?: string) { super(msg ?? code); } }

export const credentialSha256 = (m: Pick<RosterMember, 'credentialId' | 'publicKey'>) =>
  createHash('sha256').update(`${m.credentialId}:${m.publicKey}`).digest('hex');
/** What the approver reads aloud at enrolment: the first 16 hex of the credential hash, in groups. */
export const fingerprint = (m: Pick<RosterMember, 'credentialId' | 'publicKey'>) => credentialSha256(m).slice(0, 16).replace(/(.{4})(?!$)/g, '$1-');


export { planDigest };

/**
 * What an approver's passkey signs for this job (0.116): the plan digest,
 * or, when the job allows retries, the digest and the allowance together.
 */
export function approvalDigest(j: Pick<JobRecord, 'digest' | 'retry'>): string {
  return j.retry ? retryApprovalDigest(j.digest, j.retry) : j.digest;
}

/**
 * The retry allowance a proposal asks for (0.116), or null for none. Only
 * for a catalog action that is safe to repeat (§89), never a script, and
 * only from the portal: a ClientSt0r proposal never carries one.
 */
export function admitRetryAllowance(plan: Plan, raw: unknown): RetryAllowance | null {
  if (raw === undefined || raw === null) return null;
  const a = parseAllowance(raw);
  if (!a) throw new Refused('invalid_retry', 'a retry allowance is { max: 1 or 2, withinHours: 24 }');
  const entry = catalogEntry(plan.action.id, plan.action.version);
  const why = entry ? retryRefusal(entry) : 'not a catalog action';
  if (why) throw new Refused('retry_not_allowed', why);
  if (plan.requestedBy.via !== 'portal') throw new Refused('retry_not_allowed', 'only a request made in the portal may allow retries');
  return a;
}

/**
 * Sign a retry of an approved job (0.116, §110), with that job's approvals
 * and nobody asked again. The retry is admitted like any plan (the caller's
 * admitPlan, pause and policy), then held to the allowance: the same action,
 * parameters, reason, requester, origin, policy and display, computers of
 * the approved plan with their approved identity, at most `max` retries per
 * computer, and a window that ends within the allowance's hours of the
 * approved one. Every approver must still be on the roster for the
 * business: a person removed since approves nothing more.
 */
export function signRetry(
  parent: JobRecord, plan: Plan, digest: string, roster: Roster, k: { key: KeyObject; kid: string }, now: Date,
): JobRecord {
  if (parent.retryOf) throw new Refused('retry_not_allowed', 'only the original job allows retries, never a retry');
  if (!parent.retry) throw new Refused('retry_not_allowed', 'this job was not approved with retries');
  if (parent.status !== 'SIGNED' || !parent.envelope) throw new Refused('retry_not_allowed', `this job is ${parent.status.toLowerCase()}`);
  const ledger = parent.retries ?? [];
  const used = (id: string) => ledger.filter((e) => e.endpointIds.includes(id)).length;
  const problem = retryPlanProblem(parent.plan, parent.retry, plan, used, now);
  if (problem) throw new Refused(problem.code, problem.message);
  const approvals = parent.decisions.filter((d) => d.decision === 'approve');
  for (const d of approvals) {
    const m = roster.members.find((x) => credentialSha256(x) === d.credentialSha256 && x.userId === d.userId);
    if (!m || !rolesFor(m, plan).includes(d.role)) throw new Refused('approver_removed', `${d.name} is no longer on the roster for this business, so the approval no longer stands`);
  }
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest, decisions: approvals, envelope: null,
    createdAt: now.toISOString(), updatedAt: now.toISOString(), retryOf: parent.jobId,
  };
  signJob(job, k, now);
  parent.retries = [...ledger, { jobId: plan.jobId, endpointIds: plan.targets.map((t) => t.endpointId), signedAt: now.toISOString(), notBefore: plan.window.notBefore, notAfter: plan.window.notAfter }];
  parent.updatedAt = now.toISOString();
  return job;
}

/**
 * The WebAuthn challenge for one decision: a hash over the challenge id, the
 * plan digest, the decision and the role. So the passkey's signature itself
 * covers the exact plan the approver was shown — not only this process's
 * record of which plan a random challenge belonged to.
 */
export function webauthnChallenge(c: Pick<Challenge, 'id' | 'digest' | 'decision' | 'role'>): string {
  return createHash('sha256').update(`rem0te-approval-v1\n${c.id}\n${c.digest}\n${c.decision}\n${c.role}`).digest('base64url');
}

/**
 * A business's rules, read so that only a deliberate setting counts: direct
 * only when the stored value is exactly 'direct', and never together with
 * customer sign-off — the CLI refuses that pair, and a hand-edited file that
 * holds it gets customer sign-off, the stricter of the two.
 */
export function policyFor(policy: Policy, businessId: string): { customerSignoff: boolean; approval: ApprovalMode } {
  const p = policy.businesses[businessId] ?? policy.default;
  const customerSignoff = p.customerSignoff === true;
  return { customerSignoff, approval: p.approval === DIRECT && !customerSignoff ? DIRECT : 'signed' };
}

/**
 * 0.172 (§162): how many people could approve a plan for one business, and
 * how many could sign off as its customer: counts only, for the portal's
 * read-only preview ("who may approve it"). Who they are stays here, as with
 * the 0.32 capabilities count; a disabled member counts for nothing, and the
 * same person with two passkeys counts once. The answer never decides
 * anything: recordDecision still checks every decision against the roster.
 */
export function approverCounts(roster: Roster, policy: Policy, businessId: string): { approval: ApprovalMode; customerSignoff: boolean; approvers: number; customerApprovers: number } {
  const live = roster.members.filter((m) => !m.disabled);
  const approvers = new Set(live.filter((m) => m.approve.includes('*') || m.approve.includes(businessId)).map((m) => m.userId));
  const customers = new Set(live.filter((m) => m.customer.includes(businessId)).map((m) => m.userId));
  return { ...policyFor(policy, businessId), approvers: approvers.size, customerApprovers: customers.size };
}

/** Script allowlist entries are this signer's own, for every business: they follow its `default` mode. */
export function allowlistDirect(policy: Policy): boolean {
  return policyFor({ default: policy.default, businesses: {} }, '-').approval === DIRECT;
}

/**
 * Accept a plan from the portal. Everything the portal claims about policy is
 * re-derived here. A script run (0.34) must name an ACTIVE entry of this
 * process's own allowlist, carry exactly that entry's block, and pass its
 * arguments against the entry's declared parameters — this process's copy,
 * not the portal's.
 */
export function admitPlan(
  raw: unknown, policy: Policy, now: Date, scripts?: (id: string) => ScriptAllowRecord | null, softwareRevoked: (entryId: string) => boolean = () => false,
): { plan: Plan; digest: string } {
  const parsed = Plan.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_plan', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const p = parsed.data;
  if (p.approvers.length || p.signedAt) throw new Refused('invalid_plan', 'a proposed plan carries no approvals');
  const v = validatePlanAction(p);
  if (!v.ok) throw new Refused(v.reason);
  const businesses = new Set(p.targets.map((t) => t.businessId));
  if (businesses.size !== 1) throw new Refused('one_business_per_plan');
  const biz = policyFor(policy, p.targets[0].businessId);
  if (p.policy.customerSignoff !== biz.customerSignoff) throw new Refused('policy_mismatch', `customer sign-off is ${biz.customerSignoff ? 'required' : 'not required'} for this business`);
  const direct = biz.approval === DIRECT;
  if ((p.policy.approval === DIRECT) !== direct) throw new Refused('policy_mismatch', `this business is in ${direct ? 'direct' : 'signed'} approval mode on the approval signer`);
  if (p.policy.approvalsRequired !== (direct ? 0 : APPROVALS_REQUIRED[p.policy.risk])) throw new Refused('policy_mismatch', 'approvals required does not match the catalog risk and the approval mode');
  if (Date.parse(p.window.notAfter) <= now.getTime()) throw new Refused('window_closed');
  // 0.309.1: a Linux script run is held to the same allowlist.
  if (isScriptRunAction(p.action.id)) assertScriptAllowed(p, scripts);
  assertSoftwareAllowed(p, softwareRevoked);
  return { plan: p, digest: planDigest(p) };
}

/**
 * A software plan (0.36) must name the catalog entry it comes from — the
 * agent keys a software revocation by that id — and an install from an
 * entry this signer holds revoked is never signed. An uninstall still is:
 * removing a withdrawn package is what an archive is usually for.
 */
export function assertSoftwareAllowed(p: Plan, softwareRevoked: (entryId: string) => boolean) {
  if (!SOFTWARE_ACTIONS.includes(p.action.id)) return;
  const id = p.display?.software?.entryId;
  if (!id) throw new Refused('software_entry_missing', 'a software plan must name the catalog entry that is its source');
  if (p.action.id === SOFTWARE_INSTALL_ACTION && softwareRevoked(id)) throw new Refused('software_revoked', 'this software catalog entry was archived; nothing from it is installed any more');
}
export const SOFTWARE_INSTALL_ACTION = 'windows.software.install';
const SOFTWARE_ACTIONS = [SOFTWARE_INSTALL_ACTION, 'windows.software.uninstall'];

/** A script-run plan against this signer's allowlist. Throws unless it may be signed. */
export function assertScriptAllowed(p: Plan, scripts?: (id: string) => ScriptAllowRecord | null) {
  const s = p.script;
  const entry = s && scripts ? scripts(s.allowlistId) : null;
  if (!s || !entry) throw new Refused('script_not_allowlisted', 'this script version is not on the approval signer\'s allowlist');
  const st = effectiveScriptStatus(entry);
  if (st === 'REVOKED') throw new Refused('script_revoked', `this script was removed from the allowlist${entry.revokeReason ? `: ${entry.revokeReason}` : ''}`);
  if (st !== 'ACTIVE') throw new Refused('script_not_allowlisted', `this script's allowlist entry is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (canonical(s) !== canonical(scriptBlockOf(entry.proposal))) throw new Refused('script_mismatch', 'the plan does not describe the allowlisted script exactly');
  const why = argumentsProblem(entry.proposal.parameters, (p.params as { parameters?: unknown }).parameters);
  if (why) throw new Refused('arguments_not_allowed', why);
}

/** Who this member may act as for this plan, if anything. */
export function rolesFor(m: RosterMember, plan: Plan): Role[] {
  if (m.disabled) return [];
  const biz = plan.targets[0].businessId;
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(biz)) out.push('approver');
  if (m.customer.includes(biz)) out.push('customer');
  return out;
}

/** Record one verified decision; returns the new status. Throws on anything that does not count. */
export function recordDecision(job: JobRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date): JobStatus {
  if (job.status !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this plan is ${job.status.toLowerCase()}`);
  if (Date.parse(job.plan.window.notAfter) <= now.getTime()) { job.status = 'EXPIRED'; throw new Refused('window_closed'); }
  if (!rolesFor(m, job.plan).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === job.plan.requestedBy.userId) throw new Refused('requester_cannot_approve', 'the person who asked cannot approve it');
  // SAME_PERSON (0.34): whoever wrote a script's content approves neither
  // its review in the library nor a run of it here. The agent checks again.
  if (job.plan.script?.contributors.includes(m.userId)) throw new Refused('contributor_cannot_approve', 'you wrote or edited this script, so someone else must approve running it');
  if (job.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  job.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  job.updatedAt = now.toISOString();
  if (decision === 'reject') { job.status = 'REJECTED'; return job.status; }
  return quorumMet(job) ? 'SIGNED' : 'AWAITING_APPROVAL';
}

export function quorumMet(job: JobRecord): boolean {
  const approve = job.decisions.filter((d) => d.decision === 'approve');
  const approvers = new Set(approve.filter((d) => d.role === 'approver').map((d) => d.userId));
  const customers = new Set(approve.filter((d) => d.role === 'customer').map((d) => d.userId));
  if (approvers.size < job.plan.policy.approvalsRequired) return false;
  if (job.plan.policy.customerSignoff && ![...customers].some((c) => !approvers.has(c))) return false;
  return true;
}

export function loadSigningKey(pem: string): { key: KeyObject; kid: string; publicRaw: Buffer } {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('approval signing key must be Ed25519');
  const der = createPublicKey(key).export({ type: 'spki', format: 'der' });
  const publicRaw = Buffer.from(der.subarray(der.length - 32));
  return { key, kid: createHash('sha256').update(publicRaw).digest('hex').slice(0, 16), publicRaw };
}

/** Sign the plan with the decisions that made the quorum. */
export function signJob(job: JobRecord, k: { key: KeyObject; kid: string }, now: Date): Envelope {
  const approvers = job.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));
  const plan: Plan = { ...job.plan, approvers, signedAt: now.toISOString() };
  const bytes = Buffer.from(canonicalJson(plan), 'utf8');
  const sig = edSign(null, Buffer.concat([Buffer.from(PLAN_SIGNING_PREFIX, 'utf8'), bytes]), k.key);
  const env: Envelope = { schema: ENVELOPE_SCHEMA, kid: k.kid, plan: bytes.toString('base64'), sig: sig.toString('base64') };
  job.envelope = env; job.status = 'SIGNED'; job.updatedAt = now.toISOString();
  return env;
}

/** The TUF target agents fetch to learn which keys may sign plans (approval/keys.json). */
export function keysDocument(keys: { kid: string; publicRaw: Buffer }[]) {
  return { schema: 'rem0te-approval-keys/1', keys: keys.map((k) => ({ kid: k.kid, ed25519: k.publicRaw.toString('base64') })) };
}

// ── Patch policies (v0.32) ──────────────────────────────────────────────────
// A policy is approved here, by the same roster and passkeys as a plan, and
// then lets this process sign ring plans on its own — only plans that
// actions/patch-policy.ts finds inside it. Revocation is an act on this
// process, never a question it asks the portal: a compromised portal would
// simply answer "still active".

export interface PolicyRecord {
  policyId: string;
  status: PolicyStatus;
  doc: PolicyDoc;
  digest: string;
  decisions: Decision[];
  /** base64 Ed25519 over policySigningBytes(doc, approvals), set when the quorum is met. */
  signature: string | null;
  kid: string | null;
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  /** 0.40: activated at admission because the business was in direct mode; it carries no approvals. */
  direct?: true;
  /** Every plan signed under it: the ring order is decided from this, not from the portal. */
  ledger: LedgerEntry[];
  /** The last refusals, for the operator. */
  refusals: { at: string; jobId: string; code: string; message: string }[];
  createdAt: string;
  updatedAt: string;
}

/** Accept a proposed policy from the portal. */
export function admitPolicy(raw: unknown, now: Date): { doc: PolicyDoc; digest: string } {
  const parsed = PolicyDoc.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_policy', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const v = validatePolicyDoc(parsed.data, now);
  if (!v.ok) throw new Refused(v.reason, v.message);
  return { doc: parsed.data, digest: policyDigest(parsed.data) };
}

export function policyRolesFor(m: RosterMember, doc: PolicyDoc): Role[] {
  if (m.disabled) return [];
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(doc.businessId)) out.push('approver');
  if (m.customer.includes(doc.businessId)) out.push('customer');
  return out;
}

export const approvalsOf = (r: Pick<PolicyRecord, 'decisions'>): PolicyApproval[] =>
  r.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));

/** What the record's status is now: revocation and expiry are facts of this process's clock and disk. */
export function effectivePolicyStatus(r: PolicyRecord, now: Date): PolicyStatus {
  if (r.revokedAt) return 'REVOKED';
  if (r.status === 'REJECTED') return 'REJECTED';
  // 0.63: Infinity for a signed "never"; an unreadable expiry (null) is EXPIRED, never "never".
  { const exp = expiryMsOf(r.doc); if (exp === null || now.getTime() >= exp) return 'EXPIRED'; }
  if (r.status === 'AWAITING_APPROVAL' && now.getTime() >= Date.parse(r.createdAt) + POLICY_PROPOSAL_DAYS * 86_400_000) return 'EXPIRED';
  return r.status;
}

/** Record one verified decision on a policy. Throws on anything that does not count. */
export function recordPolicyDecision(r: PolicyRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date, customerSignoff: boolean): PolicyStatus {
  const st = effectivePolicyStatus(r, now);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!policyRolesFor(m, r.doc).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === r.doc.createdBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed the policy cannot approve it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  return policyQuorum(r.doc, approvalsOf(r), customerSignoff) ? 'ACTIVE' : 'AWAITING_APPROVAL';
}

/** Sign the policy with the approvals that made the quorum; it is then active. */
export function signPolicy(r: PolicyRecord, k: { key: KeyObject; kid: string }, now: Date) {
  r.signature = edSign(null, policySigningBytes(r.doc, approvalsOf(r)), k.key).toString('base64');
  r.kid = k.kid; r.status = 'ACTIVE'; r.updatedAt = now.toISOString();
}

export function verifyPolicy(r: PolicyRecord, publicKey: KeyObject): boolean {
  if (!r.signature) return false;
  try { return edVerify(null, policySigningBytes(r.doc, approvalsOf(r)), publicKey, Buffer.from(r.signature, 'base64')); } catch { return false; }
}

/**
 * Decide a plan the portal proposes under a policy. On success the plan is
 * signed with the policy's approvers as its approvers — the agent then
 * checks them as it checks any plan's: two, distinct, not the requester —
 * and the ledger records it. In direct mode (0.40) the plan says so, and a
 * policy activated in direct mode has no approvers to carry. Everything the portal says about the policy,
 * the risk and the approvals is re-derived here.
 */
export function signUnderPolicy(
  r: PolicyRecord, raw: { plan?: unknown; policyDigest?: unknown; evidence?: unknown }, k: { key: KeyObject; kid: string },
  business: Policy, now: Date, pins: DevicePins = () => null,
): { job: JobRecord; entry: LedgerEntry } {
  const { plan, digest } = admitPlan(raw.plan, business, now);
  // v0.34: a computer's result key is whatever this signer pinned for it
  // first. A policy naming another key for the same computer signs nothing.
  const changed = pinConflicts(r.doc.rings.flat(), pins);
  if (changed.length) throw new Refused('device_key_changed', deviceKeyChangedMessage(changed));
  const ev = raw.evidence == null ? null : RingEvidenceSchema.safeParse(raw.evidence);
  if (ev && !ev.success) throw new Refused('bad_evidence', ev.error.issues.slice(0, 2).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const biz = policyFor(business, r.doc.businessId);
  const req: PolicyPlanRequest = { plan, policyDigest: typeof raw.policyDigest === 'string' ? raw.policyDigest : '', evidence: ev ? ev.data! : null };
  const decision: PolicyDecision = evaluatePolicyPlan({
    doc: r.doc, digest: r.digest, status: effectivePolicyStatus(r, now), approvals: approvalsOf(r),
    signatureValid: verifyPolicy(r, createPublicKey(k.key)), revokedAt: r.revokedAt, ledger: r.ledger,
  }, req, { now, customerSignoff: biz.customerSignoff, direct: biz.approval === DIRECT });
  if (!decision.ok) throw new Refused(decision.code, decision.message);
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest,
    decisions: r.decisions.filter((d) => d.decision === 'approve'), envelope: null, createdAt: now.toISOString(), updatedAt: now.toISOString(),
  };
  signJob(job, k, now);
  const planSha256 = createHash('sha256').update(Buffer.from(job.envelope!.plan, 'base64')).digest('hex');
  if (plan.action.id === REBOOT_SCHEDULE.id) {
    // 0.54: a restart under the policy's restart rule. Its ledger entry is
    // keyed by the restart window's occurrence, never by a deployment or ring.
    const occ = occurrenceAt(new Date(plan.window.notBefore), r.doc.restart!.window)!;
    const entry: LedgerEntry = {
      jobId: plan.jobId, kind: 'restart', restartWindow: occ.start.toISOString(), deploymentId: `restart:${occ.start.toISOString()}`, ring: 0, signedAt: now.toISOString(),
      notBefore: plan.window.notBefore, notAfter: plan.window.notAfter, endpointIds: plan.targets.map((t) => t.endpointId), updates: [], planSha256,
    };
    r.ledger.push(entry); r.updatedAt = now.toISOString();
    return { job, entry };
  }
  const p = plan.params as { updates: { updateId: string; revision: number }[] };
  const entry: LedgerEntry = {
    jobId: plan.jobId, deploymentId: plan.display!.deployment!.id, ring: plan.display!.deployment!.ring, signedAt: now.toISOString(),
    notBefore: plan.window.notBefore, notAfter: plan.window.notAfter, endpointIds: plan.targets.map((t) => t.endpointId), updates: p.updates.map((u) => `${u.updateId}@${u.revision}`),
    // Each computer's signed result must name exactly these bytes (v0.34).
    planSha256,
  };
  r.ledger.push(entry); r.updatedAt = now.toISOString();
  return { job, entry };
}

// ── Automation policies (0.58) ──────────────────────────────────────────────
// A recurring script run or software install, approved here once by the
// same roster and passkeys as a plan (or activated at admission in direct
// mode), after which this process signs each occurrence's plan on its own —
// only plans actions/automation-policy.ts finds inside the document, and only
// after the ordinary admission (admitPlan) with this process's own script
// allowlist and software revocations. Revocation is an act on this process.

export interface AutomationRecord {
  policyId: string;
  status: AutomationStatus;
  doc: AutomationDoc;
  digest: string;
  decisions: Decision[];
  /** base64 Ed25519 over automationSigningBytes(doc, approvals), set when the quorum is met. */
  signature: string | null;
  kid: string | null;
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  /** Activated at admission because the business was in direct mode; it carries no approvals. */
  direct?: true;
  /** Every plan signed under it: overlap and the per-occurrence limit are decided from this, not from the portal. */
  ledger: AutomationLedgerEntry[];
  refusals: { at: string; jobId: string; code: string; message: string }[];
  createdAt: string;
  updatedAt: string;
}

/**
 * Accept a proposed automation policy. Beyond the document's own rules, the
 * task must be runnable here now: a script version ACTIVE on this signer's
 * allowlist with exactly that block and arguments its declarations accept,
 * or a software catalog entry this signer has not revoked (an install).
 */
export function admitAutomation(
  raw: unknown, now: Date, scripts: (id: string) => ScriptAllowRecord | null, softwareRevoked: (entryId: string) => boolean,
): { doc: AutomationDoc; digest: string } {
  const parsed = AutomationDoc.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_automation', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const doc = parsed.data;
  const v = validateAutomationDoc(doc, now);
  if (!v.ok) throw new Refused(v.reason, v.message);
  const t = doc.task;
  if (t.kind === 'script') {
    const entry = scripts(t.script.allowlistId);
    if (!entry) throw new Refused('script_not_allowlisted', 'this script version is not on the approval signer\'s allowlist');
    const st = effectiveScriptStatus(entry);
    if (st === 'REVOKED') throw new Refused('script_revoked', `this script was removed from the allowlist${entry.revokeReason ? `: ${entry.revokeReason}` : ''}`);
    if (st !== 'ACTIVE') throw new Refused('script_not_allowlisted', `this script's allowlist entry is ${st.toLowerCase().replace(/_/g, ' ')}`);
    if (canonical(t.script) !== canonical(scriptBlockOf(entry.proposal))) throw new Refused('script_mismatch', 'the policy does not describe the allowlisted script exactly');
    const why = argumentsProblem(entry.proposal.parameters, t.params.parameters);
    if (why) throw new Refused('arguments_not_allowed', why);
  } else if (t.kind === 'software' && t.operation === 'install' && softwareRevoked(t.display.entryId)) {
    throw new Refused('software_revoked', 'this software catalog entry was archived; nothing from it is installed any more');
  }
  return { doc, digest: automationDigest(doc) };
}

export function automationRolesFor(m: RosterMember, doc: AutomationDoc): Role[] {
  if (m.disabled) return [];
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(doc.businessId)) out.push('approver');
  if (m.customer.includes(doc.businessId)) out.push('customer');
  return out;
}

export const automationApprovalsOf = (r: Pick<AutomationRecord, 'decisions'>): AutomationApproval[] =>
  r.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));

export function effectiveAutomationStatus(r: AutomationRecord, now: Date): AutomationStatus {
  if (r.revokedAt) return 'REVOKED';
  if (r.status === 'REJECTED') return 'REJECTED';
  // 0.63: Infinity for a signed "never"; an unreadable expiry (null) is EXPIRED, never "never".
  { const exp = expiryMsOf(r.doc); if (exp === null || now.getTime() >= exp) return 'EXPIRED'; }
  if (r.status === 'AWAITING_APPROVAL' && now.getTime() >= Date.parse(r.createdAt) + AUTOMATION_PROPOSAL_DAYS * 86_400_000) return 'EXPIRED';
  return r.status;
}

/**
 * Record one verified decision. Its author cannot approve it, nor (SAME_PERSON,
 * as for a one-off run) anyone who wrote the script it runs: the agent would
 * refuse every plan carrying such an approver.
 */
export function recordAutomationDecision(r: AutomationRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date, customerSignoff: boolean): AutomationStatus {
  const st = effectiveAutomationStatus(r, now);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this automation policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!automationRolesFor(m, r.doc).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === r.doc.createdBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed the policy cannot approve it');
  if (r.doc.task.kind === 'script' && r.doc.task.script.contributors.includes(m.userId)) throw new Refused('contributor_cannot_approve', 'you wrote or edited this script, so someone else must approve running it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  return automationQuorum(r.doc, automationApprovalsOf(r), customerSignoff) ? 'ACTIVE' : 'AWAITING_APPROVAL';
}

export function signAutomation(r: AutomationRecord, k: { key: KeyObject; kid: string }, now: Date) {
  r.signature = edSign(null, automationSigningBytes(r.doc, automationApprovalsOf(r)), k.key).toString('base64');
  r.kid = k.kid; r.status = 'ACTIVE'; r.updatedAt = now.toISOString();
}

export function verifyAutomation(r: AutomationRecord, publicKey: KeyObject): boolean {
  if (!r.signature) return false;
  try { return edVerify(null, automationSigningBytes(r.doc, automationApprovalsOf(r)), publicKey, Buffer.from(r.signature, 'base64')); } catch { return false; }
}

/**
 * Decide a plan the portal proposes under an automation policy. First the
 * ordinary admission — the catalog, the business's mode and sign-off, the
 * script allowlist (ACTIVE, unrevoked, exact block, arguments) and software
 * revocations, all from this process's own state — then the document. On
 * success the plan is signed with the policy's approvers as its approvers
 * (none in direct mode), and the ledger records it.
 */
export function signUnderAutomation(
  r: AutomationRecord, raw: { plan?: unknown; policyDigest?: unknown }, k: { key: KeyObject; kid: string },
  business: Policy, now: Date, scripts: (id: string) => ScriptAllowRecord | null, softwareRevoked: (entryId: string) => boolean,
): { job: JobRecord; entry: AutomationLedgerEntry } {
  const { plan, digest } = admitPlan(raw.plan, business, now, scripts, softwareRevoked);
  const biz = policyFor(business, r.doc.businessId);
  const decision = evaluateAutomationPlan({
    doc: r.doc, digest: r.digest, status: effectiveAutomationStatus(r, now), approvals: automationApprovalsOf(r),
    signatureValid: verifyAutomation(r, createPublicKey(k.key)), revokedAt: r.revokedAt, ledger: r.ledger,
  }, { plan, policyDigest: typeof raw.policyDigest === 'string' ? raw.policyDigest : '' }, { now, customerSignoff: biz.customerSignoff, direct: biz.approval === DIRECT });
  if (!decision.ok) throw new Refused(decision.code, decision.message);
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest,
    decisions: r.decisions.filter((d) => d.decision === 'approve'), envelope: null, createdAt: now.toISOString(), updatedAt: now.toISOString(),
  };
  signJob(job, k, now);
  const planSha256 = createHash('sha256').update(Buffer.from(job.envelope!.plan, 'base64')).digest('hex');
  const entry = automationLedgerEntry(plan, decision.occurrence, now, planSha256);
  // 0.60: a restart window signs one plan per computer per night; its decisions
  // look back one occurrence at most, so entries older than a week are dropped
  // rather than rewriting an ever-longer file on every plan.
  if (r.doc.task.kind === 'restart') {
    const keep = now.getTime() - RESTART_LEDGER_KEEP_DAYS * 86_400_000;
    r.ledger = r.ledger.filter((e) => Date.parse(e.notAfter) > keep);
  }
  r.ledger.push(entry); r.updatedAt = now.toISOString();
  return { job, entry };
}

// ── Device result keys (v0.34) ──────────────────────────────────────────────
// A patch policy binds each computer to the key it signs its results with.
// The key reaches the portal from the computer's own signed scans, and the
// portal puts it in the policy; two approvers approving the policy is what
// makes this process trust it. From then on it is pinned here, write-once,
// to that computer's enrolled identity (endpoint, RustDesk ID, device-secret
// hash): a later policy naming another key for the same computer is refused
// (`device_key_changed`) until the operator forgets the pin. So a portal
// compromised after a computer's first approved policy cannot substitute a
// key of its choosing. Before that first approval it could, which is the
// trust-on-first-use window docs/staged-patching.md describes: comparing the
// fingerprint on the approval page with `rem0te-agent.exe status` on the
// computer closes it.

export { resultKeyFingerprint };

export interface DevicePin { identity: string; endpointId: string; hostname: string; resultKey: string; policyId: string; pinnedAt: string }
/** The pinned key for an identity, or null. */
export type DevicePins = (identity: string) => DevicePin | null;

export const deviceIdentity = (c: Pick<PolicyComputer, 'endpointId' | 'rustdeskId' | 'deviceSecretSha256'>) =>
  createHash('sha256').update(`rem0te-device-identity-v1\n${c.endpointId}\n${c.rustdeskId}\n${c.deviceSecretSha256}`).digest('hex');

/** Computers in a policy whose key is not the one pinned for them. */
export function pinConflicts(computers: PolicyComputer[], pins: DevicePins): { computer: PolicyComputer; pin: DevicePin }[] {
  const out: { computer: PolicyComputer; pin: DevicePin }[] = [];
  for (const c of computers) {
    if (!c.resultKey) continue;
    const pin = pins(deviceIdentity(c));
    if (pin && pin.resultKey !== c.resultKey) out.push({ computer: c, pin });
  }
  return out;
}

export function deviceKeyChangedMessage(changed: { computer: PolicyComputer; pin: DevicePin }[]): string {
  const c = changed[0];
  return `${c.computer.hostname}: this policy names a result key other than the one pinned for this computer on ${c.pin.pinnedAt} (policy ${c.pin.policyId}). If the computer really has a new key, the signer's operator removes the pin (device-key forget) and a new policy is approved.${changed.length > 1 ? ` ${changed.length - 1} more computer(s) likewise.` : ''}`;
}

/** The pins an approved policy makes: every computer with a key and no pin yet. */
export function newPins(r: PolicyRecord, pins: DevicePins, now: Date): DevicePin[] {
  return r.doc.rings.flat()
    .filter((c) => c.resultKey && !pins(deviceIdentity(c)))
    .map((c) => ({ identity: deviceIdentity(c), endpointId: c.endpointId, hostname: c.hostname, resultKey: c.resultKey!, policyId: r.policyId, pinnedAt: now.toISOString() }));
}

// ── The script allowlist (v0.34) ────────────────────────────────────────────
// The signer's own list of script hashes it will sign a run of, on its own
// disk. The portal proposes an entry (the content and what the library says
// about it); this process hashes the content itself, and two roster
// approvers who did not write it read it on this process's origin and add
// it. Nothing over HTTP edits an entry, and revocation is one-way: a revoked
// content hash can never be proposed again.

export type ScriptStatus = 'AWAITING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED';
/** The library's automatic approver (script-library/access.ts AUTO_APPROVER_ID; unit-approval-signer checks they agree). Never a person. */
export const LIBRARY_AUTO_APPROVER_ID = 'rem0te-auto-approval';
export interface ScriptAllowRecord {
  id: string;
  status: Exclude<ScriptStatus, 'REVOKED'>;
  proposal: ScriptProposal;
  /** Computed here from the content, never taken from the portal. */
  contentSha256: string;
  definitionSha256: string;
  decisions: Decision[];
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  /** 0.40: made ACTIVE at admission because the signer's default mode was direct. */
  direct?: true;
  /** 0.213 (§208): the reviewer whose passkey attestation this process verified at admission. */
  reviewAttestedBy?: { userId: string; name: string; credentialSha256: string; requestId: string };
  /** 0.216 (§211): high risk by this process's own judgement, when the portal's label said less. */
  signerHighRisk?: { basis: 'remembered' | 'classified'; rules: string[] };
  /** 0.221 (§216): a version below high of a script this process had seen high; coveredBy null: this entry's own independent review. */
  riskLowered?: { sinceVersion: number; sinceVersionId: string; coveredBy: { versionId: string; version: number; userId: string } | null };
  createdAt: string;
  updatedAt: string;
}

// ── High-risk content (0.216, §211, sec.script-risk-relabel-signer) ────────
// The portal's risk label is the portal's word. A portal under an attacker's
// control could propose high-risk bytes labelled low, and in direct mode
// nothing would ask for the reviewer's attestation. So this process decides
// for itself whether content is high risk, from two things the portal cannot
// change after the fact:
//   - its own classification of the bytes, by the library's static-check
//     rules (actions/script-run.ts classifyContentRisk: deterministic line
//     patterns, the same code the library uses to ask for the review);
//   - its memory: every content hash it has seen declared high (in a
//     proposal or a review request) or classified high, kept write-once in
//     its own directory (store.rememberHighRisk), across restarts.
// A proposal is high risk if its label, the memory or the classification
// says so. What it cannot see: high-risk content it has never been shown as
// high and that no rule matches (a portal that never declared it). The
// library's per-script rule (a risk lowered from high), which needs the
// script's history, is the per-script history below (0.221, §216).

/** What this process remembers about a content hash. */
export interface HighRiskMark { basis: 'declared' | 'classified'; via: 'proposal' | 'review_request'; rules: string[]; at: string }
export type HighRiskBasis = 'declared' | 'remembered' | 'classified';

/**
 * Is this content high risk, and why: the label first, then the
 * classification, then the memory. `remembered` reads the store; pure otherwise.
 */
export function contentRiskOf(p: { risk: string; content: string }, remembered: (contentSha256: string) => boolean): { high: boolean; basis: HighRiskBasis | null; rules: string[] } {
  const c = classifyContentRisk(p.content);
  if (p.risk === 'high') return { high: true, basis: 'declared', rules: c.rules };
  if (c.high) return { high: true, basis: 'classified', rules: c.rules };
  if (remembered(sha256Hex(p.content))) return { high: true, basis: 'remembered', rules: [] };
  return { high: false, basis: null, rules: [] };
}

/** What to remember of a proposal or review request, before anything else is decided about it (null: nothing). */
export function highRiskMarkOf(p: { risk: string; content: string }, via: HighRiskMark['via'], now: Date): { contentSha256: string; mark: HighRiskMark } | null {
  const c = classifyContentRisk(p.content);
  if (p.risk !== 'high' && !c.high) return null;
  return { contentSha256: sha256Hex(p.content), mark: { basis: p.risk === 'high' ? 'declared' : 'classified', via, rules: c.rules, at: now.toISOString() } };
}

/**
 * 0.216 (§211): refuse a proposal labelled below high whose content this
 * process judges high (classified, or remembered), unless it carries what a
 * high-risk one must: a library review by someone who contributed none of it
 * (every mode), and in direct mode that reviewer's verified passkey
 * attestation. A proposal labelled high is the label checks' (admitScriptProposal).
 */
export function assertContentRisk(p: ScriptProposal, direct: boolean, attested: AttestedReview | null, remembered: (contentSha256: string) => boolean): { high: boolean; basis: HighRiskBasis | null; rules: string[] } {
  const risk = contentRiskOf(p, remembered);
  if (!risk.high || p.risk === 'high') return risk;
  if (p.reviewedBy.userId === LIBRARY_AUTO_APPROVER_ID || p.contributors.some((c) => c.userId === p.reviewedBy.userId)) {
    throw new Refused('independent_review_required', `a high-risk script is added only after someone who did not write or edit it approved it in the library${whyHigh(risk)}`);
  }
  if (direct && (!attested || attested.userId !== p.reviewedBy.userId)) {
    throw new Refused('review_attestation_required', `in direct mode a high-risk script is added only with its independent reviewer's passkey attestation, made on this signer's page${whyHigh(risk)}`);
  }
  return risk;
}

const whyHigh = (r: { basis: HighRiskBasis | null; rules: string[] }) =>
  r.basis === 'remembered' ? ' (this signer has seen this exact content declared or classified high risk before, whatever it is labelled now)'
    : r.basis === 'classified' ? ` (this signer's own checks classify the content as high risk: ${r.rules.join(', ')}, whatever it is labelled)` : '';

// ── A risk lowered from high (0.221, §216, sec.script-risk-lowered-signer) ──
// The library's per-script rule: a version that lowers a script's risk from
// high needs a second person once (reviewReason risk_lowered). §211 catches
// the same bytes relabelled and bytes its rules classify high, but a new
// version of a high-risk script, with new bytes no rule matches, labelled low
// and approved automatically by a lying portal would still be admitted in
// direct mode. So this process keeps its own history per script (by the
// script id the proposals and review requests name), write-once:
//   - every version it has seen high, by its label, its classification or
//     its memory of the content (a proposal or a review request, admitted or
//     refused);
//   - every independent review it verified itself on its own page, of a
//     version it judged below high (the reviewer's passkey attestation).
// Each mark carries a sequence number this process assigns, so "since" is
// its own order of events, not the portal's version numbers or a clock. A
// new entry for a script with a high mark, judged below high, needs an
// independent review marked after the newest high mark (one covers every
// later low version: "a second person once"), or its own independent review
// (every mode) and, in direct mode, that reviewer's verified attestation.

/** A version of a script this process has seen high risk. */
export interface ScriptHighMark { seq: number; scriptId: string; versionId: string; version: number; contentSha256: string; basis: HighRiskBasis; via: 'proposal' | 'review_request' | 'entry'; at: string }
/** An independent review this process verified, of a version it judged below high. `entry`: from an entry admitted before 0.221 (the seed). */
export interface ScriptReviewMark { seq: number; scriptId: string; versionId: string; version: number; contentSha256: string; userId: string; requestId: string | null; via: 'attestation' | 'entry'; at: string }
export interface ScriptHistory { highs: ScriptHighMark[]; reviews: ScriptReviewMark[] }
export interface RiskLowered { since: ScriptHighMark; coveredBy: ScriptReviewMark | null }

/** Is this a version of a script this process has seen high, and has an independent review been verified since its newest high mark? Pure. */
export function riskLoweredOf(p: { scriptId: string }, h: ScriptHistory): RiskLowered | null {
  const highs = h.highs.filter((m) => m.scriptId === p.scriptId);
  if (!highs.length) return null;
  const since = highs.reduce((a, b) => (b.seq > a.seq ? b : a));
  const coveredBy = h.reviews.filter((r) => r.scriptId === p.scriptId && r.seq > since.seq
    && !highs.some((x) => x.versionId === r.versionId || x.contentSha256 === r.contentSha256))
    .sort((a, b) => a.seq - b.seq)[0] ?? null;
  return { since, coveredBy };
}

/**
 * 0.221 (§216): refuse a new entry, judged below high, for a script this
 * process has seen high, with no independent review verified since, unless
 * it carries what the library asks of it: a review by someone who
 * contributed none of it (every mode) and, in direct mode, that reviewer's
 * verified passkey attestation. Call it only for a proposal judged below high
 * (a high one is assertContentRisk's and admitScriptProposal's).
 */
export function assertRiskLowered(p: ScriptProposal, direct: boolean, attested: AttestedReview | null, h: ScriptHistory): RiskLowered | null {
  const l = riskLoweredOf(p, h);
  if (!l || l.coveredBy) return l;
  const why = ` (this signer saw version ${l.since.version} of this script as high risk at ${l.since.at} and has verified no independent review of it since)`;
  if (p.reviewedBy.userId === LIBRARY_AUTO_APPROVER_ID || p.contributors.some((c) => c.userId === p.reviewedBy.userId)) {
    throw new Refused('independent_review_required', `a version that lowers a script's risk from high is added only after someone who did not write or edit it approved it in the library${why}`);
  }
  if (direct && (!attested || attested.userId !== p.reviewedBy.userId)) {
    throw new Refused('review_attestation_required', `in direct mode a version that lowers a script's risk from high is added only with its independent reviewer's passkey attestation, made on this signer's page${why}`);
  }
  return l;
}

/**
 * Accept a proposed allowlist entry. In direct mode (0.40: the signer's
 * `default` policy) it is ACTIVE at once, and a library review by the
 * script's own author is accepted — the portal allows that only in the same
 * mode. Everything about the content is checked the same way. The content is hashed here and must match what the portal claims. */
export function admitScriptProposal(raw: unknown, now: Date, direct = false, attested: AttestedReview | null = null): ScriptAllowRecord {
  const parsed = ScriptProposal.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_script', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const p = parsed.data;
  const bad = contentProblem(p.content);
  if (bad) throw new Refused('invalid_script', bad);
  const sha = sha256Hex(p.content);
  if (sha !== p.contentSha256) throw new Refused('hash_mismatch', `the content hashes to ${sha}, not the ${p.contentSha256} the portal named`);
  if (!direct && p.contributors.some((c) => c.userId === p.reviewedBy.userId)) throw new Refused('invalid_script', 'the library reviewer is listed as a contributor');
  // 0.206 (§200, the owner's decision of 2026-12-15): a high-risk script is
  // admitted only with an independent library review, in every mode —
  // direct mode included, where nothing else stands between a proposal and
  // an ACTIVE entry. Not the automatic approver, not one of its contributors.
  // The portal refuses first (access.ts proposable); this holds if it does not.
  if (p.risk === 'high' && (p.reviewedBy.userId === LIBRARY_AUTO_APPROVER_ID || p.contributors.some((c) => c.userId === p.reviewedBy.userId))) {
    throw new Refused('independent_review_required', 'a high-risk script is added only after someone who did not write or edit it approved it in the library');
  }
  // 0.213 (§208, sec.script-review-attestation): in direct mode, where
  // nothing else stands between a proposal and an ACTIVE entry, a high-risk
  // script is admitted only with the reviewer's own passkey attestation,
  // verified by this process against its roster (verifyReviewAttestation,
  // before this is called). The portal's word for who reviewed it is not
  // enough. In signed mode two roster approvers still decide here; an
  // attestation that is sent is verified all the same.
  if (direct && p.risk === 'high' && (!attested || attested.userId !== p.reviewedBy.userId)) {
    throw new Refused('review_attestation_required', 'in direct mode a high-risk script is added only with its independent reviewer\'s passkey attestation, made on this signer\'s page');
  }
  // 0.216 (§211, sec.script-risk-relabel-signer): the same two rules when the
  // label says less but this process says high: its own classification of
  // the bytes here (pure), and its memory of the content hash in server.ts,
  // which calls assertContentRisk again with the store right after this.
  const risk = assertContentRisk(p, direct, attested, () => false);
  if (p.reviewAttestation && (!attested || attested.challengeId !== p.reviewAttestation.challengeId)) throw new Refused('review_attestation_invalid', 'the review attestation was not verified');
  const block = scriptBlockOf(p);
  return {
    id: p.allowlistId, status: direct ? 'ACTIVE' : 'AWAITING_APPROVAL', proposal: p, contentSha256: block.contentSha256, definitionSha256: block.definitionSha256,
    decisions: [], revokedAt: null, revokedBy: null, revokeReason: null, ...(direct ? { direct: true as const } : {}),
    ...(risk.basis === 'remembered' || risk.basis === 'classified' ? { signerHighRisk: { basis: risk.basis, rules: risk.rules } } : {}),
    createdAt: now.toISOString(), updatedAt: now.toISOString(),
  };
}

export const effectiveScriptStatus = (r: ScriptAllowRecord): ScriptStatus => (r.revokedAt ? 'REVOKED' : r.status);

/** 0.213: an entry's proposal as compared for a resend: without the attestation, which a resend may add (§208). */
export function proposalIdentity(p: ScriptProposal): string {
  const { reviewAttestation: _ignored, ...rest } = p;
  return canonical(rest);
}

// ── Review attestations (0.213, §208, sec.script-review-attestation) ───────
// The independent reviewer of a high-risk library version signs their
// approval with their passkey, on this process's origin, over a challenge
// that binds the request, the version id, the content hash this process
// computed, and the decision. The portal stores the assertion with the
// review and forwards it with the proposal; this process verifies it again,
// against its own roster's public key, before it admits the entry. A portal
// that lies about who reviewed a script cannot make the reviewer's
// authenticator sign, and cannot move a signature to other content.

/** How long a review request waits for its reviewer's passkey. */
export const REVIEW_REQUEST_TTL_MS = 24 * 3_600_000;
export type ReviewStatus = 'AWAITING_ATTESTATION' | 'ATTESTED' | 'EXPIRED';
export interface ReviewEvidence extends ReviewAttestation { userId: string; name: string; credentialSha256: string; at: string }
export interface ScriptReviewRecord {
  id: string;
  request: ScriptReviewRequest;
  /** Computed here from the content. */
  contentSha256: string;
  createdAt: string;
  expiresAt: string;
  attestation: ReviewEvidence | null;
}
/** Who an attestation verified as, for admitScriptProposal. */
export interface AttestedReview { userId: string; credentialSha256: string; challengeId: string; requestId: string }

/** What the reviewer's passkey signs (with the challenge id, decision and role: webauthnChallenge). */
export function reviewAttestationDigest(requestId: string, versionId: string, contentSha256: string): string {
  return createHash('sha256').update(`rem0te-script-review-v1\n${requestId}\n${versionId}\n${contentSha256}`).digest('hex');
}

export function reviewStatus(r: ScriptReviewRecord, now: Date): ReviewStatus {
  if (r.attestation) return 'ATTESTED';
  return Date.parse(r.expiresAt) <= now.getTime() ? 'EXPIRED' : 'AWAITING_ATTESTATION';
}

/** Accept a request for a reviewer's attestation. The content is hashed here and must match what the portal named. */
export function admitReviewRequest(raw: unknown, now: Date): ScriptReviewRecord {
  const parsed = ScriptReviewRequest.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_review', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const q = parsed.data;
  const bad = contentProblem(q.content);
  if (bad) throw new Refused('invalid_review', bad);
  const sha = sha256Hex(q.content);
  if (sha !== q.contentSha256) throw new Refused('hash_mismatch', `the content hashes to ${sha}, not the ${q.contentSha256} the portal named`);
  if (q.reviewer.userId === LIBRARY_AUTO_APPROVER_ID || q.contributors.some((c) => c.userId === q.reviewer.userId)) {
    throw new Refused('contributor_cannot_approve', 'an independent review is made by someone who did not write or edit the script');
  }
  return { id: randomBytes(16).toString('hex'), request: q, contentSha256: sha, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + REVIEW_REQUEST_TTL_MS).toISOString(), attestation: null };
}

/** May this roster member attest a review of a script of this business ('*' for a global one)? The same rule as adding it. */
export function reviewRolesFor(m: RosterMember, businessId: string | null): Role[] {
  if (m.disabled) return [];
  return m.approve.includes('*') || (businessId !== null && m.approve.includes(businessId)) ? ['approver'] : [];
}

/** Who may attest this request: the reviewer it names, enrolled here as an approver for its business, who wrote none of it. */
function assertMayAttest(m: RosterMember, q: ScriptReviewRequest | ScriptProposal, reviewerId: string) {
  if (m.userId !== reviewerId) throw new Refused('not_authorized', 'this passkey is not the reviewer\'s: the review was requested for someone else');
  if (!reviewRolesFor(m, q.businessId).length) throw new Refused('not_authorized', q.businessId ? 'this passkey is not on the roster as an approver for this business' : 'a global script is attested by approvers for every business');
  if (m.userId === LIBRARY_AUTO_APPROVER_ID || q.contributors.some((c) => c.userId === m.userId)) throw new Refused('contributor_cannot_approve', 'you wrote or edited this script, so someone else must review it');
}

/** Record a verified attestation (the passkey was verified over this request's challenge by the caller). */
export function recordReviewAttestation(r: ScriptReviewRecord, m: RosterMember, c: Pick<Challenge, 'id'>, assertion: { response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string } }, now: Date): void {
  const st = reviewStatus(r, now);
  if (st !== 'AWAITING_ATTESTATION') throw new Refused('not_awaiting', `this review is ${st.toLowerCase().replace(/_/g, ' ')}`);
  assertMayAttest(m, r.request, r.request.reviewer.userId);
  r.attestation = {
    requestId: r.id, challengeId: c.id, credentialId: m.credentialId,
    clientDataJSON: assertion.response.clientDataJSON, authenticatorData: assertion.response.authenticatorData, signature: assertion.response.signature,
    ...(assertion.response.userHandle ? { userHandle: assertion.response.userHandle } : {}),
    userId: m.userId, name: m.name, credentialSha256: credentialSha256(m), at: now.toISOString(),
  };
}

/**
 * Verify the attestation a proposal carries, from nothing the portal says
 * but the assertion itself: the review request must be one this process
 * issued and recorded as attested, for this version and this content; the
 * passkey must be on the roster now (not disabled), belong to the reviewer
 * the proposal names, be an approver for its business and not a
 * contributor; and the signature must verify, with this process's origin,
 * RP ID and user verification, over the challenge recomputed here. The
 * signature counter is not compared again (it was when the attestation was
 * made, and the same passkey has signed other things since); a replay is
 * stopped by the single use the caller records (store.bindAttestation).
 */
export async function verifyReviewAttestation(p: ScriptProposal, review: ScriptReviewRecord | null, roster: Roster, rp: { origin: string; rpId: string }): Promise<AttestedReview> {
  const a = p.reviewAttestation;
  const invalid = (why: string) => new Refused('review_attestation_invalid', why);
  if (!a) throw invalid('the proposal carries no attestation');
  if (!review || !review.attestation) throw invalid('this signer recorded no attested review with that id');
  const sha = sha256Hex(p.content);
  if (review.request.versionId !== p.versionId || review.contentSha256 !== sha) throw invalid('the attestation is for another version or other content');
  if (review.attestation.challengeId !== a.challengeId || review.attestation.credentialId !== a.credentialId) throw invalid('the attestation is not the one this signer recorded for that review');
  const m = roster.members.find((x) => x.credentialId === a.credentialId);
  if (!m || m.disabled) throw invalid('the passkey that made the attestation is not an enrolled approver on this signer');
  try { assertMayAttest(m, p, p.reviewedBy.userId); } catch (e) { throw invalid((e as Error).message); }
  const expectedChallenge = webauthnChallenge({ id: a.challengeId, digest: reviewAttestationDigest(a.requestId, p.versionId, sha), decision: 'approve', role: 'approver' });
  let ok: boolean;
  try {
    const v = await verifyAuthenticationResponse({
      response: {
        id: a.credentialId, rawId: a.credentialId, type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) },
      },
      expectedChallenge, expectedOrigin: rp.origin, expectedRPID: rp.rpId, requireUserVerification: true,
      credential: { id: m.credentialId, publicKey: new Uint8Array(Buffer.from(m.publicKey, 'base64url')), counter: 0 },
    });
    ok = v.verified;
  } catch (e) { throw invalid(`the passkey signature does not verify: ${(e as Error).message.slice(0, 120)}`); }
  if (!ok) throw invalid('the passkey signature does not verify');
  return { userId: m.userId, credentialSha256: credentialSha256(m), challengeId: a.challengeId, requestId: a.requestId };
}

/** Who may decide an entry: an approver for the script's business, or for every business ('*') for a global script. */
export function scriptRolesFor(m: RosterMember, r: ScriptAllowRecord): Role[] {
  if (m.disabled) return [];
  const biz = r.proposal.businessId;
  return m.approve.includes('*') || (biz !== null && m.approve.includes(biz)) ? ['approver'] : [];
}

/** Record one verified decision on an entry. Throws on anything that does not count. */
export function recordScriptDecision(r: ScriptAllowRecord, m: RosterMember, decision: 'approve' | 'reject', now: Date): ScriptStatus {
  const st = effectiveScriptStatus(r);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this script is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!scriptRolesFor(m, r).length) throw new Refused('not_authorized', r.proposal.businessId ? 'this passkey is not on the roster as an approver for this business' : 'a global script is added by approvers for every business');
  if (m.userId === r.proposal.proposedBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed it cannot approve it');
  if (r.proposal.contributors.some((c) => c.userId === m.userId)) throw new Refused('contributor_cannot_approve', 'you wrote or edited this script, so someone else must approve it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role: 'approver', decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  if (new Set(r.decisions.filter((d) => d.decision === 'approve').map((d) => d.userId)).size >= SCRIPT_ALLOWLIST_APPROVALS) r.status = 'ACTIVE';
  return r.status;
}

// ── The revocation statement (v0.36) ───────────────────────────────────────
// What an agent needs to refuse a plan that was signed before its script or
// software entry was withdrawn: every revoked script CONTENT hash and every
// revoked (archived) software catalog entry id, signed with the job-approval
// key. The portal relays it and can withhold it, but cannot forge it, drop an
// entry from it, or pass an old one off as new:
//
//   seq   the number of revocations it lists. Revocations are permanent, so
//         the set only grows and seq only rises; an agent refuses a lower
//         seq than it holds (rollback) and any statement that leaves out an
//         entry it already holds.
//   asOf  when this process signed it. An agent runs a plan only with a
//         statement whose asOf is not older than the plan's signedAt — both
//         are this process's clock — so a plan signed after a revocation can
//         never run on an agent that has not seen that revocation, and a
//         portal that never relays a statement gets nothing run at all.
//
// The domain prefix keeps this signature from ever being a plan's or a
// policy's, though the key is the same.

export const REVOCATION_SCHEMA = 'rem0te-revocations/1';
export const REVOCATION_ENVELOPE_SCHEMA = 'rem0te-revocations-envelope/1';
export const REVOCATION_SIGNING_PREFIX = 'rem0te-revocations-v1\n';
/** The agent refuses a statement listing more (internal/action/revocation.go MaxRevocations). */
export const MAX_REVOCATIONS = 5000;
export const SOFTWARE_ENTRY_ID = /^[A-Za-z0-9_-]{8,64}$/;
const HEX64 = /^[a-f0-9]{64}$/;

export interface RevocationSet { scripts: string[]; software: string[] }
export interface RevocationStatement extends RevocationSet { schema: typeof REVOCATION_SCHEMA; seq: number; asOf: string }
export interface RevocationEnvelope { schema: typeof REVOCATION_ENVELOPE_SCHEMA; kid: string; statement: string; sig: string }

const sortedUnique = (xs: string[]) => [...new Set(xs)].sort();

/**
 * The set to publish: everything held before, plus everything on disk now.
 * A revocation file that has gone missing (it is never deleted by this
 * process) therefore stays revoked: the statement never shrinks.
 */
export function mergeRevocations(prev: RevocationSet | null, cur: RevocationSet): RevocationSet {
  const scripts = sortedUnique([...(prev?.scripts ?? []), ...cur.scripts].filter((h) => HEX64.test(h)));
  const software = sortedUnique([...(prev?.software ?? []), ...cur.software].filter((id) => SOFTWARE_ENTRY_ID.test(id)));
  if (scripts.length + software.length > MAX_REVOCATIONS) throw new Error(`more than ${MAX_REVOCATIONS} revocations: agents would refuse the statement`);
  return { scripts, software };
}

export function revocationStatement(set: RevocationSet, now: Date): RevocationStatement {
  return { schema: REVOCATION_SCHEMA, seq: set.scripts.length + set.software.length, asOf: now.toISOString(), scripts: set.scripts, software: set.software };
}

export function signRevocations(st: RevocationStatement, k: { key: KeyObject; kid: string }): RevocationEnvelope {
  const bytes = Buffer.from(canonicalJson(st), 'utf8');
  const sig = edSign(null, Buffer.concat([Buffer.from(REVOCATION_SIGNING_PREFIX, 'utf8'), bytes]), k.key);
  return { schema: REVOCATION_ENVELOPE_SCHEMA, kid: k.kid, statement: bytes.toString('base64'), sig: sig.toString('base64') };
}

/** The statement inside an envelope, if this key signed it and it is well-formed; else null. The agent's own check is revocation.go. */
export function verifyRevocations(env: unknown, k: { kid: string; publicKey: KeyObject }): RevocationStatement | null {
  const e = env as Partial<RevocationEnvelope> | null;
  if (!e || e.schema !== REVOCATION_ENVELOPE_SCHEMA || e.kid !== k.kid || typeof e.statement !== 'string' || typeof e.sig !== 'string') return null;
  const bytes = Buffer.from(e.statement, 'base64');
  let ok: boolean;
  try { ok = edVerify(null, Buffer.concat([Buffer.from(REVOCATION_SIGNING_PREFIX, 'utf8'), bytes]), k.publicKey, Buffer.from(e.sig, 'base64')); } catch { ok = false; }
  if (!ok) return null;
  let st: RevocationStatement;
  try { st = JSON.parse(bytes.toString('utf8')) as RevocationStatement; } catch { return null; }
  if (st.schema !== REVOCATION_SCHEMA || !Array.isArray(st.scripts) || !Array.isArray(st.software) || st.seq !== st.scripts.length + st.software.length || Number.isNaN(Date.parse(st.asOf))) return null;
  return st;
}

// ── Approver enrolment on this signer's own page (0.220, §215) ────────────
// sec.approval-rp-id-portal-passkeys. A WebAuthn credential signs only for
// the RP ID it was created for. A passkey made on the portal (its RP ID, e.g.
// remote.example.com) therefore cannot sign on this process's page when
// APPROVAL_RP_ID is a sibling (approve.example.com). So an approver can
// create one here, under this process's RP ID, through an operator-gated
// ceremony that never involves the portal:
//
//   1. the operator CLI writes an invite: exactly one person (user id, name)
//      and exactly their roles, a single-use code (only its hash is kept),
//      and an expiry of at most a day;
//   2. the approver opens /enrol/<invite> on this origin, proves the code,
//      and creates a user-verified, discoverable passkey under this RP ID.
//      This process verifies the registration and records it on the invite,
//      never on the roster (the serving process does not write roster.json);
//   3. the approver reads the fingerprint shown on that page to the
//      operator, who confirms it with the CLI; only then is the member on the
//      roster, with the invite's roles.
//
// A compromised portal has no route to any of it. Someone without the code
// cannot register; someone who intercepts the code and registers first uses
// up the invite (the approver's own attempt then fails, and they say so) and
// their fingerprint is not the one the approver reads out.

export const INVITE_DEFAULT_MINUTES = 30;
export const INVITE_MAX_MINUTES = 24 * 60;
/** Wrong codes before an invite is locked for good. */
export const INVITE_MAX_FAILURES = 5;
/** How long after the passkey was created the operator may confirm it. */
export const INVITE_CONFIRM_MS = 24 * 3_600_000;
/** 32 symbols, none of them easily misread (no I, O, 0 or 1): 5 bits each. */
const INVITE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const INVITE_CODE_CHARS = 20;
export const INVITE_ID = /^[a-f0-9]{32}$/;
export const ROSTER_USER_ID = /^[A-Za-z0-9_-]{4,64}$/;

export type InviteStatus = 'OPEN' | 'REGISTERED' | 'CONFIRMED' | 'CANCELLED' | 'LOCKED' | 'EXPIRED';
export interface EnrolRegistration { credentialId: string; publicKey: string; rpId: string; origin: string; at: string; fingerprint: string; aaguid: string }
export interface EnrolInvite {
  id: string;
  userId: string;
  name: string;
  approve: string[];
  customer: string[];
  /** sha256 of the invite id and the normalised code; the code itself is never written. */
  codeSha256: string;
  createdAt: string;
  expiresAt: string;
  createdBy: string;
  failures: number;
  registration: EnrolRegistration | null;
}
/** The operator's last word on an invite: a write-once file of its own. */
export interface InviteOutcome { outcome: 'confirmed' | 'cancelled'; at: string; by: string; reason?: string }

export function newInviteCode(): string {
  let s = '';
  for (let i = 0; i < INVITE_CODE_CHARS; i++) s += INVITE_ALPHABET[randomInt(INVITE_ALPHABET.length)];
  return s.replace(/(.{5})(?!$)/g, '$1-');
}
export const normaliseInviteCode = (code: string) => code.toUpperCase().replace(/[^A-Z0-9]/g, '');
export function inviteCodeHash(inviteId: string, code: string): string {
  return createHash('sha256').update(`rem0te-enrol-v1\n${inviteId}\n${normaliseInviteCode(code)}`).digest('hex');
}
export function inviteCodeMatches(inv: Pick<EnrolInvite, 'id' | 'codeSha256'>, code: unknown): boolean {
  if (typeof code !== 'string' || code.length > 64) return false;
  const a = Buffer.from(inviteCodeHash(inv.id, code), 'hex');
  const b = Buffer.from(inv.codeSha256, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}

export function inviteStatus(inv: EnrolInvite, outcome: InviteOutcome | null, now: Date): InviteStatus {
  if (outcome) return outcome.outcome === 'confirmed' ? 'CONFIRMED' : 'CANCELLED';
  if (inv.registration) return 'REGISTERED';
  if (inv.failures >= INVITE_MAX_FAILURES) return 'LOCKED';
  return Date.parse(inv.expiresAt) <= now.getTime() ? 'EXPIRED' : 'OPEN';
}

/** The digest an enrolment challenge binds (with webauthnChallenge): the invite and the one person it is for. */
export function enrolDigest(inv: Pick<EnrolInvite, 'id' | 'userId'>): string {
  return createHash('sha256').update(`rem0te-enrol-v1\n${inv.id}\n${inv.userId}`).digest('hex');
}
/** The WebAuthn user handle for an approver on this signer: stable per person, so a second passkey on the same authenticator replaces the first there. */
export const enrolUserHandle = (userId: string) => createHash('sha256').update(`rem0te-approver-v1\n${userId}`).digest('base64url');

/** The roles an invite grants, checked as `roster add` checks them. Returns a refusal message or null. */
export function inviteRolesProblem(approve: string[], customer: string[]): string | null {
  if (customer.includes('*')) return 'customer sign-off is per business; "*" is not allowed';
  if (!approve.length && !customer.length) return 'give --approve and/or --customer';
  const bad = [...approve.filter((b) => b !== '*'), ...customer].find((b) => !/^[A-Za-z0-9_-]{4,64}$/.test(b));
  return bad ? `${bad} is not a business id` : null;
}

export function newInvite(p: { userId: string; name: string; approve: string[]; customer: string[]; minutes: number; createdBy: string }, now: Date): { invite: EnrolInvite; code: string } {
  if (!ROSTER_USER_ID.test(p.userId)) throw new Refused('bad_request', '--user must be the approver\'s portal user id');
  const name = p.name.trim().slice(0, 120);
  if (!name) throw new Refused('bad_request', '--name is required');
  const roles = inviteRolesProblem(p.approve, p.customer);
  if (roles) throw new Refused('bad_request', roles);
  if (!Number.isInteger(p.minutes) || p.minutes < 5 || p.minutes > INVITE_MAX_MINUTES) throw new Refused('bad_request', `--minutes is 5 to ${INVITE_MAX_MINUTES}`);
  const id = randomBytes(16).toString('hex');
  const code = newInviteCode();
  return {
    code,
    invite: {
      id, userId: p.userId, name, approve: p.approve, customer: p.customer, codeSha256: inviteCodeHash(id, code),
      createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + p.minutes * 60_000).toISOString(), createdBy: p.createdBy,
      failures: 0, registration: null,
    },
  };
}

/** The roster member a confirmed invite adds: the invite's person and roles, the passkey created on this signer's page. */
export function memberFromInvite(inv: EnrolInvite, now: Date): RosterMember {
  const r = inv.registration;
  if (!r) throw new Refused('not_registered', 'no passkey has been created for this invite yet');
  return {
    userId: inv.userId, name: inv.name, credentialId: r.credentialId, publicKey: r.publicKey, counter: 0,
    approve: inv.approve, customer: inv.customer, addedAt: now.toISOString(), rpId: r.rpId, enrolledVia: 'invite',
  };
}

/**
 * Can a passkey created for `credentialRpId` sign on a page whose RP ID is
 * `signerRpId`? Only when they are the same: the browser asks the
 * authenticator for the page's RP ID, and this process checks the assertion
 * against its own. A shared parent domain works by both being that parent
 * (WEBAUTHN_RP_ID = APPROVAL_RP_ID = example.com). Returns why not, or null.
 */
export function rpIdProblem(credentialRpId: string, signerRpId: string): string | null {
  const a = credentialRpId.trim().toLowerCase(), b = signerRpId.trim().toLowerCase();
  if (a === b) return null;
  return `this passkey was created for the RP ID ${a} (the portal's), and the approval signer's page asks for ${b}. A passkey signs only for the RP ID it was created for, so it could never approve anything here. `
    + 'Either enrol the approver on the signer\'s own page (roster invite), or give the portal and the signer the same RP ID (a parent domain both share; changing the portal\'s invalidates its existing passkeys). See docs/approved-actions.md, "Sibling domains".';
}

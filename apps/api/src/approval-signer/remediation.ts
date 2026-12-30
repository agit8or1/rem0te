/**
 * Automatic remediation rules on the approval signer (0.266, §269).
 *
 * A rule is approved here once, by the same roster and passkeys as a plan —
 * as many approvers as the catalog requires for the rule's action
 * (actions/remediation-rule.ts ruleRisk) — or activated at admission in
 * direct mode (§58). After that this process signs remediation plans on its
 * own, but only plans actions/remediation-rule.ts finds inside the rule, and
 * only after the ordinary admission (admitPlan) with this process's own
 * script allowlist and pauses. The rate limits are decided from this
 * process's ledger, never from the portal's word. Revocation is an act on
 * this process and is one-way.
 *
 * Pure apart from the signing key: no HTTP, no clock but the one passed in.
 */
import { createHash, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from 'node:crypto';
import { DIRECT } from '../actions/catalog';
import { expiryMsOf } from '../actions/patch-policy';
import { argumentsProblem, canonical, scriptBlockOf } from '../actions/script-run';
import {
  REMEDIATION_LEDGER_KEEP_DAYS, REMEDIATION_PROPOSAL_DAYS, RemediationDoc, evaluateRemediationPlan, remediationDigest, remediationLedgerEntry, remediationQuorum, remediationSigningBytes,
  validateRemediationDoc, type RemediationApproval, type RemediationLedgerEntry, type RemediationStatus,
} from '../actions/remediation-rule';
import {
  Refused, admitPlan, credentialSha256, effectiveScriptStatus, policyFor, signJob,
  type Decision, type JobRecord, type Policy, type Role, type RosterMember, type ScriptAllowRecord,
} from './core';

export interface RemediationRecord {
  ruleId: string;
  status: RemediationStatus;
  doc: RemediationDoc;
  digest: string;
  decisions: Decision[];
  /** base64 Ed25519 over remediationSigningBytes(doc, approvals), set when the quorum is met. */
  signature: string | null;
  kid: string | null;
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  /** Activated at admission because the business was in direct mode; it carries no approvals. */
  direct?: true;
  /** Every plan signed under it: the cooldown and every limit are decided from this, not from the portal. */
  ledger: RemediationLedgerEntry[];
  refusals: { at: string; jobId: string; code: string; message: string }[];
  createdAt: string;
  updatedAt: string;
}

/**
 * Accept a proposed rule. Beyond the document's own rules, a script task
 * must be runnable here now: a version ACTIVE on this signer's allowlist,
 * with exactly that block and arguments its declarations accept.
 */
export function admitRemediation(raw: unknown, now: Date, scripts: (id: string) => ScriptAllowRecord | null): { doc: RemediationDoc; digest: string } {
  const parsed = RemediationDoc.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_remediation', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const doc = parsed.data;
  const v = validateRemediationDoc(doc, now);
  if (!v.ok) throw new Refused(v.reason, v.message);
  const t = doc.task;
  if (t.kind === 'script') {
    const entry = scripts(t.script.allowlistId);
    if (!entry) throw new Refused('script_not_allowlisted', 'this script version is not on the approval signer\'s allowlist');
    const st = effectiveScriptStatus(entry);
    if (st === 'REVOKED') throw new Refused('script_revoked', `this script was removed from the allowlist${entry.revokeReason ? `: ${entry.revokeReason}` : ''}`);
    if (st !== 'ACTIVE') throw new Refused('script_not_allowlisted', `this script's allowlist entry is ${st.toLowerCase().replace(/_/g, ' ')}`);
    if (canonical(t.script) !== canonical(scriptBlockOf(entry.proposal))) throw new Refused('script_mismatch', 'the rule does not describe the allowlisted script exactly');
    const why = argumentsProblem(entry.proposal.parameters, t.params.parameters);
    if (why) throw new Refused('arguments_not_allowed', why);
  }
  return { doc, digest: remediationDigest(doc) };
}

export function remediationRolesFor(m: RosterMember, doc: RemediationDoc): Role[] {
  if (m.disabled) return [];
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(doc.businessId)) out.push('approver');
  if (m.customer.includes(doc.businessId)) out.push('customer');
  return out;
}

export const remediationApprovalsOf = (r: Pick<RemediationRecord, 'decisions'>): RemediationApproval[] =>
  r.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));

export function effectiveRemediationStatus(r: RemediationRecord, now: Date): RemediationStatus {
  if (r.revokedAt) return 'REVOKED';
  if (r.status === 'REJECTED') return 'REJECTED';
  { const exp = expiryMsOf(r.doc); if (exp === null || !Number.isFinite(exp) || now.getTime() >= exp) return 'EXPIRED'; }
  if (r.status === 'AWAITING_APPROVAL' && now.getTime() >= Date.parse(r.createdAt) + REMEDIATION_PROPOSAL_DAYS * 86_400_000) return 'EXPIRED';
  return r.status;
}

/**
 * Record one verified decision. Its author cannot approve it, nor anyone who
 * wrote the script it runs (SAME_PERSON: the agent would refuse every plan
 * carrying such an approver), nor anyone twice.
 */
export function recordRemediationDecision(r: RemediationRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date, customerSignoff: boolean): RemediationStatus {
  const st = effectiveRemediationStatus(r, now);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this remediation rule is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!remediationRolesFor(m, r.doc).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === r.doc.createdBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed the rule cannot approve it');
  if (r.doc.task.kind === 'script' && r.doc.task.script.contributors.includes(m.userId)) throw new Refused('contributor_cannot_approve', 'you wrote or edited this script, so someone else must approve running it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  return remediationQuorum(r.doc, remediationApprovalsOf(r), customerSignoff) ? 'ACTIVE' : 'AWAITING_APPROVAL';
}

export function signRemediation(r: RemediationRecord, k: { key: KeyObject; kid: string }, now: Date) {
  r.signature = edSign(null, remediationSigningBytes(r.doc, remediationApprovalsOf(r)), k.key).toString('base64');
  r.kid = k.kid; r.status = 'ACTIVE'; r.updatedAt = now.toISOString();
}

export function verifyRemediation(r: RemediationRecord, publicKey: KeyObject): boolean {
  if (!r.signature) return false;
  try { return edVerify(null, remediationSigningBytes(r.doc, remediationApprovalsOf(r)), publicKey, Buffer.from(r.signature, 'base64')); } catch { return false; }
}

/**
 * Decide a remediation plan the portal proposes under a rule. First the
 * ordinary admission — the catalog, the business's mode and sign-off, the
 * script allowlist — from this process's own state, then the rule and its
 * limits from this process's own ledger. On success the plan is signed with
 * the rule's approvers as its approvers (none in direct mode), and the
 * ledger records it.
 */
export function signUnderRemediation(
  r: RemediationRecord, raw: { plan?: unknown; ruleDigest?: unknown; alert?: unknown }, k: { key: KeyObject; kid: string },
  business: Policy, now: Date, scripts: (id: string) => ScriptAllowRecord | null,
): { job: JobRecord; entry: RemediationLedgerEntry } {
  const { plan, digest } = admitPlan(raw.plan, business, now, scripts);
  const biz = policyFor(business, r.doc.businessId);
  const decision = evaluateRemediationPlan({
    doc: r.doc, digest: r.digest, status: effectiveRemediationStatus(r, now), approvals: remediationApprovalsOf(r),
    signatureValid: verifyRemediation(r, createPublicKey(k.key)), revokedAt: r.revokedAt, ledger: r.ledger,
  }, { plan, ruleDigest: typeof raw.ruleDigest === 'string' ? raw.ruleDigest : '', alert: raw.alert }, { now, customerSignoff: biz.customerSignoff, direct: biz.approval === DIRECT });
  if (!decision.ok) throw new Refused(decision.code, decision.message);
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest,
    decisions: r.decisions.filter((d) => d.decision === 'approve'), envelope: null, createdAt: now.toISOString(), updatedAt: now.toISOString(),
  };
  signJob(job, k, now);
  const planSha256 = createHash('sha256').update(Buffer.from(job.envelope!.plan, 'base64')).digest('hex');
  const entry = remediationLedgerEntry(plan, decision.alert.alertId, now, planSha256);
  // Decisions look back a day (attempts per alert: as long as the ledger is kept), so older entries are dropped.
  const keep = now.getTime() - REMEDIATION_LEDGER_KEEP_DAYS * 86_400_000;
  r.ledger = [...r.ledger.filter((e) => Date.parse(e.signedAt) > keep), entry];
  r.updatedAt = now.toISOString();
  return { job, entry };
}

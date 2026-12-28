/**
 * Signed Linux maintenance schedules on the approval signer (0.304,
 * pm.linux-schedule-signer-window; the owner's decision of 2026-12-27).
 *
 * A schedule is approved here once, by the same roster, passkeys and quorum
 * as a Windows patch policy (two approvers who did not propose it, plus
 * customer sign-off where this business requires it), or activated at
 * admission in direct mode. It never signs anything by itself: a plan asked
 * for under it is admitted as any plan (admitPlan), then refused unless
 * actions/linux-schedule-doc.ts finds it inside the signed window, and then
 * waits for its own approvers exactly as before (signed at admission only in
 * direct mode). Revocation is an act on this process and is one-way.
 *
 * Pure apart from the signing key: no HTTP, no clock but the one passed in.
 */
import { createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from 'node:crypto';
import { DIRECT } from '../actions/catalog';
import {
  LINUX_SCHEDULE_PROPOSAL_DAYS, LinuxScheduleDoc, evaluateLinuxSchedulePlan, linuxScheduleDigest, linuxScheduleQuorum, linuxScheduleSigningBytes, validateLinuxScheduleDoc,
  type LinuxScheduleApproval, type LinuxScheduleStatus,
} from '../actions/linux-schedule-doc';
import { Refused, admitPlan, credentialSha256, policyFor, signJob, type Decision, type JobRecord, type Policy, type Role, type RosterMember, type ScriptAllowRecord } from './core';

export interface LinuxScheduleRecord {
  scheduleId: string;
  status: LinuxScheduleStatus;
  doc: LinuxScheduleDoc;
  digest: string;
  decisions: Decision[];
  /** base64 Ed25519 over linuxScheduleSigningBytes(doc, approvals), set when the quorum is met. */
  signature: string | null;
  kid: string | null;
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  direct?: true;
  /** Plans admitted under it: job id, phase, zone and the segment they were checked against. */
  ledger: { jobId: string; phase: string; zone: string; segmentStart: string; segmentEnd: string; at: string }[];
  refusals: { at: string; jobId: string; code: string; message: string }[];
  createdAt: string;
  updatedAt: string;
}

export const LINUX_SCHEDULE_LEDGER_KEEP = 500;

export function admitLinuxSchedule(raw: unknown, now: Date): { doc: LinuxScheduleDoc; digest: string } {
  const parsed = LinuxScheduleDoc.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_schedule', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const v = validateLinuxScheduleDoc(parsed.data, now);
  if (!v.ok) throw new Refused(v.reason, v.message);
  return { doc: parsed.data, digest: linuxScheduleDigest(parsed.data) };
}

export function linuxScheduleRolesFor(m: RosterMember, doc: LinuxScheduleDoc): Role[] {
  if (m.disabled) return [];
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(doc.businessId)) out.push('approver');
  if (m.customer.includes(doc.businessId)) out.push('customer');
  return out;
}

export const linuxScheduleApprovalsOf = (r: Pick<LinuxScheduleRecord, 'decisions'>): LinuxScheduleApproval[] =>
  r.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));

export function effectiveLinuxScheduleStatus(r: LinuxScheduleRecord, now: Date): LinuxScheduleStatus {
  if (r.revokedAt) return 'REVOKED';
  if (r.status === 'REJECTED') return 'REJECTED';
  if (r.status === 'AWAITING_APPROVAL' && now.getTime() >= Date.parse(r.createdAt) + LINUX_SCHEDULE_PROPOSAL_DAYS * 86_400_000) return 'EXPIRED';
  return r.status;
}

export function recordLinuxScheduleDecision(r: LinuxScheduleRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date, customerSignoff: boolean): LinuxScheduleStatus {
  const st = effectiveLinuxScheduleStatus(r, now);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this maintenance schedule is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!linuxScheduleRolesFor(m, r.doc).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === r.doc.createdBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed the schedule cannot approve it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  return linuxScheduleQuorum(r.doc, linuxScheduleApprovalsOf(r), customerSignoff) ? 'ACTIVE' : 'AWAITING_APPROVAL';
}

export function signLinuxSchedule(r: LinuxScheduleRecord, k: { key: KeyObject; kid: string }, now: Date) {
  r.signature = edSign(null, linuxScheduleSigningBytes(r.doc, linuxScheduleApprovalsOf(r)), k.key).toString('base64');
  r.kid = k.kid; r.status = 'ACTIVE'; r.updatedAt = now.toISOString();
}

export function verifyLinuxSchedule(r: LinuxScheduleRecord, publicKey: KeyObject): boolean {
  if (!r.signature) return false;
  try { return edVerify(null, linuxScheduleSigningBytes(r.doc, linuxScheduleApprovalsOf(r)), publicKey, Buffer.from(r.signature, 'base64')); } catch { return false; }
}

/**
 * Admit a plan asked for under a signed schedule. The ordinary admission
 * first (catalog, business mode and sign-off, allowlist), then the window.
 * The job is an ordinary one: signed now only in direct mode, otherwise it
 * waits for its own approvers, and carries the schedule so its page says so.
 */
export function admitUnderLinuxSchedule(
  r: LinuxScheduleRecord, raw: { plan?: unknown; scheduleDigest?: unknown; phase?: unknown; zone?: unknown }, k: { key: KeyObject; kid: string },
  business: Policy, now: Date, scripts?: (id: string) => ScriptAllowRecord | null, softwareRevoked?: (entryId: string) => boolean,
): JobRecord {
  const { plan, digest } = admitPlan(raw.plan, business, now, scripts, softwareRevoked);
  const biz = policyFor(business, r.doc.businessId);
  const direct = biz.approval === DIRECT;
  const decision = evaluateLinuxSchedulePlan({
    doc: r.doc, digest: r.digest, status: effectiveLinuxScheduleStatus(r, now),
    signatureValid: verifyLinuxSchedule(r, createPublicKey(k.key)),
    quorum: r.direct ? direct && !biz.customerSignoff : linuxScheduleQuorum(r.doc, linuxScheduleApprovalsOf(r), biz.customerSignoff),
  }, { plan, scheduleDigest: typeof raw.scheduleDigest === 'string' ? raw.scheduleDigest : '', phase: raw.phase, zone: raw.zone });
  if (!decision.ok) throw new Refused(decision.code, decision.message);
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest, decisions: [], envelope: null, createdAt: now.toISOString(), updatedAt: now.toISOString(),
    linuxSchedule: { scheduleId: r.scheduleId, name: r.doc.name, digest: r.digest, phase: decision.phase, zone: decision.zone, segment: decision.segment },
  };
  if (plan.policy.approval === DIRECT) signJob(job, k, now);
  r.ledger = [...r.ledger, { jobId: plan.jobId, phase: decision.phase, zone: decision.zone, segmentStart: decision.segment.start, segmentEnd: decision.segment.end, at: now.toISOString() }].slice(-LINUX_SCHEDULE_LEDGER_KEEP);
  r.updatedAt = now.toISOString();
  return job;
}

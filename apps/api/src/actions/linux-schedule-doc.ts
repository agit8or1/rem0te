import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../integration/crypto';
import { APPROVALS_REQUIRED, type Plan } from './catalog';
import { LinuxSchedule, PHASES, Timezone, describeWindow, openSegment, type Phase } from '../linux-maintenance/schedule';

/**
 * Signed Linux maintenance schedules (0.304, pm.linux-schedule-signer-window;
 * the owner's decision of 2026-12-27).
 *
 * Shared, as code, by the portal and the approval signer. Pure: no clock but
 * the one passed in, no I/O, no Nest, no Prisma. On build-approval-signer.mjs's
 * allowed list, with linux-maintenance/schedule.ts, which it reads windows with.
 *
 * A Linux maintenance policy's schedule (its scan, download, install and
 * reboot windows, its excluded weekdays) and the zones it is read in are
 * approved once on the approval signer, by the patch policy's quorum (two
 * approvers other than the proposer, plus customer sign-off where required),
 * or activated there at admission in direct mode. From then on a plan the
 * portal asks for under it (`/internal/v1/linux-schedules/:id/plans`) is
 * refused unless its whole validity [notBefore, notAfter] lies inside one
 * open segment of that phase's window, in a zone the document names, with
 * excluded weekdays cut out of install and reboot (schedule.ts openSegment,
 * the function the portal's sweep uses). The action must be the phase's
 * (a scan preview may run in the download and install windows).
 *
 * What it does not change: every plan still needs its own approvers, as
 * before, unless the business is in direct mode. A signed schedule bounds
 * when; it never stands in for an approval. Blackouts stay the portal's hold
 * (the signer does not know them). A schedule never signed, or edited since
 * (its digest no longer matches), is the portal's hold only, and its plans say so.
 */

export const LINUX_SCHEDULE_DOC_SCHEMA = 'rem0te-linux-schedule/1';
export const LINUX_SCHEDULE_DIGEST_PREFIX = 'rem0te-linux-schedule-v1\n';
export const LINUX_SCHEDULE_SIGNING_PREFIX = 'rem0te-linux-schedule-approved-v1\n';
/** How long a proposed schedule waits for its approvals before it lapses (the patch policy's). */
export const LINUX_SCHEDULE_PROPOSAL_DAYS = 7;
export const MAX_SCHEDULE_ZONES = 20;

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const Hex32 = z.string().regex(/^[a-f0-9]{32}$/);

export const LinuxScheduleDoc = z.object({
  schema: z.literal(LINUX_SCHEDULE_DOC_SCHEMA),
  /** The signer's record id; a new one for every revision proposed. */
  scheduleId: Hex32,
  businessId: Id,
  businessName: z.string().max(120),
  /** The portal's LinuxMaintenancePolicy id and the revision this document is. */
  policyId: Id,
  revision: z.number().int().min(1),
  name: z.string().min(1).max(120),
  schedule: LinuxSchedule,
  /** The zones the windows are read in: the policy's own, or its customer's and sites'. */
  zones: z.array(Timezone).min(1).max(MAX_SCHEDULE_ZONES).refine((z) => new Set(z).size === z.length, 'a zone is listed twice'),
  createdBy: z.object({ userId: Id, name: z.string().max(120) }).strict(),
  reason: z.string().min(3).max(500),
  createdAt: z.string().datetime(),
}).strict();
export type LinuxScheduleDoc = z.infer<typeof LinuxScheduleDoc>;

export function linuxScheduleDigest(doc: LinuxScheduleDoc): string {
  return createHash('sha256').update(LINUX_SCHEDULE_DIGEST_PREFIX).update(canonicalJson(doc)).digest('hex');
}

/**
 * The digest of what a document covers, without its id, author, reason or
 * date: two proposals of the same schedule and zones have the same one. The
 * portal compares it with the signed record's to know whether the schedule
 * it runs is still the one approved.
 */
export function linuxScheduleCoverage(d: Pick<LinuxScheduleDoc, 'businessId' | 'policyId' | 'schedule' | 'zones'>): string {
  return createHash('sha256').update('rem0te-linux-schedule-coverage-v1\n').update(canonicalJson({ businessId: d.businessId, policyId: d.policyId, schedule: d.schedule, zones: [...d.zones].sort() })).digest('hex');
}

export interface LinuxScheduleApproval { userId: string; name: string; role: 'approver' | 'customer'; credentialSha256: string; at: string }

export function linuxScheduleSigningBytes(doc: LinuxScheduleDoc, approvals: LinuxScheduleApproval[]): Buffer {
  return Buffer.from(LINUX_SCHEDULE_SIGNING_PREFIX + canonicalJson({ digest: linuxScheduleDigest(doc), approvals }), 'utf8');
}

/** The patch policy's quorum: two approvers who did not propose it, plus a distinct customer where required; direct mode none. */
export function linuxScheduleQuorum(doc: Pick<LinuxScheduleDoc, 'createdBy'>, approvals: LinuxScheduleApproval[], customerSignoff: boolean, direct = false): boolean {
  if (direct) return !customerSignoff;
  const approvers = new Set(approvals.filter((a) => a.role === 'approver' && a.userId !== doc.createdBy.userId).map((a) => a.userId));
  if (approvers.size < APPROVALS_REQUIRED.high) return false;
  if (customerSignoff && !approvals.some((a) => a.role === 'customer' && a.userId !== doc.createdBy.userId && !approvers.has(a.userId))) return false;
  return true;
}

/** Rules a schema cannot say. Checked by the portal before it proposes and by the signer before it admits. */
export function validateLinuxScheduleDoc(doc: LinuxScheduleDoc, now: Date): { ok: true } | { ok: false; reason: string; message: string } {
  if (Date.parse(doc.createdAt) > now.getTime() + 5 * 60_000) return { ok: false, reason: 'bad_created', message: 'The schedule is dated in the future.' };
  if (!PHASES.some((p) => doc.schedule[p])) return { ok: false, reason: 'schedule_empty', message: 'The schedule has no window: there is nothing to approve.' };
  if (doc.schedule.timezone && (doc.zones.length !== 1 || doc.zones[0] !== doc.schedule.timezone)) return { ok: false, reason: 'zones_mismatch', message: 'A schedule with its own time zone is read in that zone only.' };
  return { ok: true };
}

export type LinuxScheduleStatus = 'AWAITING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED' | 'EXPIRED';

/** The actions a phase's window may sign. A scan only reads; the download and install phases ask for a preview scan first. */
export const PHASE_ACTIONS: Record<Phase, readonly string[]> = {
  scan: ['linux.packages.scan@1'],
  download: ['linux.packages.scan@1', 'linux.packages.download@1'],
  install: ['linux.packages.scan@1', 'linux.packages.install@1'],
  reboot: ['linux.reboot@1'],
};

/** What the portal asks for a scheduled plan under, when its schedule is signed and unchanged since. */
export interface LinuxScheduleBinding { scheduleId: string; digest: string; phase: Phase; zone: string }

export interface LinuxSchedulePlanRequest { plan: Plan; scheduleDigest: string; phase: unknown; zone: unknown }
export type LinuxScheduleDecision = { ok: true; phase: Phase; zone: string; segment: { start: string; end: string } } | { ok: false; code: string; message: string };

const no = (code: string, message: string): LinuxScheduleDecision => ({ ok: false, code, message });

/**
 * Is this plan inside the signed schedule? The standing of the record (status,
 * signature, quorum) is decided by the caller and passed in; everything about
 * the plan is decided here from the document alone.
 */
export function evaluateLinuxSchedulePlan(
  s: { doc: LinuxScheduleDoc; digest: string; status: LinuxScheduleStatus; signatureValid: boolean; quorum: boolean },
  r: LinuxSchedulePlanRequest,
): LinuxScheduleDecision {
  if (s.status !== 'ACTIVE') return no('schedule_not_active', `This maintenance schedule is ${s.status.toLowerCase().replace(/_/g, ' ')} on the approval signer.`);
  if (!s.signatureValid) return no('schedule_signature_invalid', 'The approval of this schedule does not verify on the approval signer.');
  if (!s.quorum) return no('schedule_quorum_lost', 'This schedule\'s approval no longer meets this business\'s rules (it left direct mode, or now needs customer sign-off). Approve it again.');
  if (r.scheduleDigest !== s.digest) return no('schedule_digest_mismatch', 'The plan names another version of this schedule.');
  const phase = typeof r.phase === 'string' && (PHASES as readonly string[]).includes(r.phase) ? r.phase as Phase : null;
  if (!phase) return no('bad_phase', 'The plan names no maintenance phase.');
  const w = s.doc.schedule[phase];
  if (!w) return no('phase_not_scheduled', `The signed schedule has no ${phase} window.`);
  const zone = typeof r.zone === 'string' && s.doc.zones.includes(r.zone) ? r.zone : null;
  if (!zone) return no('zone_not_signed', 'The plan names a time zone the signed schedule does not.');
  const p = r.plan;
  if (!PHASE_ACTIONS[phase].includes(`${p.action.id}@${p.action.version}`)) return no('action_not_in_phase', `${p.action.id}@${p.action.version} is not asked for in the ${phase} window.`);
  if (p.targets.some((t) => t.businessId !== s.doc.businessId)) return no('business_mismatch', `The plan names a computer outside ${s.doc.businessName}.`);
  const nb = new Date(p.window.notBefore), na = new Date(p.window.notAfter);
  const open = openSegment(phase, s.doc.schedule, zone, [], nb);
  if (!open) return no('outside_signed_window', `The plan starts at ${nb.toISOString()}, outside the signed ${phase} window (${describeWindow(w)}, ${zone}${phase === 'install' || phase === 'reboot' ? ', excluded weekdays cut out' : ''}).`);
  if (na.getTime() > open.segment.end.getTime()) return no('outside_signed_window', `The plan is valid until ${na.toISOString()}, past the end of the signed ${phase} window at ${open.segment.end.toISOString()}.`);
  return { ok: true, phase, zone, segment: { start: open.segment.start.toISOString(), end: open.segment.end.toISOString() } };
}

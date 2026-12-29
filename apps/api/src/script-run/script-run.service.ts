import { AUTO_APPROVER_ID, AUTO_APPROVER_NAME, AUTO_PROPOSER_ID, AUTO_PROPOSER_NAME, independentlyApproved, proposable } from '../script-library/access';
import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { Prisma, type Script, type ScriptAllowlistEntry, type ScriptCountersign, type ScriptProposalState, type ScriptVersion } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { PLATFORM_PERM } from '../rbac/platform-permissions';
import { ActionsService } from '../actions/actions.service';
import { SignerClient, type SignerScriptListing } from '../actions/signer.client';
import { RevocationRelay } from '../actions/revocations.controller';
import { LINUX_SCRIPT_RUN, MAX_RING_TARGETS, MAX_WINDOW_HOURS, SCRIPT_RUN } from '../actions/catalog';
import { assertFresh } from '../security-controls/review';
import { Schedule, scheduledPlanWindow } from '../common/schedule';
import { PROPOSE_BATCH, PROPOSE_LEASE_MS, REVOKE_BATCH, nextCursor, proposalOutcome } from './proposal-queue';
import { ELIGIBLE } from './proposal-sql';
import {
  MAX_SCRIPT_OUTPUT_BYTES, SCRIPT_OUTPUT_RETENTION_DAYS, TIMEOUT_MINUTES, ReviewAttestation, ScriptRunParams, argumentsProblem, type ParameterDecl, type ScriptBlock, type ScriptProposal, type ScriptReviewRequest,
} from '../actions/script-run';

/**
 * Running approved library scripts (0.34, docs/script-library.md).
 *
 * The portal's part is small on purpose. It proposes an APPROVED library
 * version to the approval signer's own allowlist (the signer's approvers add
 * it, after reading the content on the signer's origin), and it requests a
 * run: a windows.script.run@1 plan through ActionsService.createPlan, the
 * same path — scope, access level, containment, readiness, one at a time —
 * as every other catalog action. It holds no key, cannot add to the
 * allowlist, cannot approve a run, and cannot change what runs: the agent
 * hashes the delivered content against the signed SHA-256.
 *
 * Who may do what:
 *   see readiness  — whoever may see the version in the library (scripts:author
 *                    or scripts:review in its business; for a global script, a
 *                    Platform Admin or independent reviewer, or a business's
 *                    authors and reviewers for an approved version)
 *   propose/revoke — scripts:review in the script's business; for a global
 *                    script, a Platform Admin or independent reviewer
 *   request a run  — the above visibility AND actions:request (higher risk) on
 *                    every computer, decided per computer by createPlan
 *
 * Output is stored by ActionsService.recordResults (ScriptRunOutput) and
 * pruned here after SCRIPT_OUTPUT_RETENTION_DAYS (SCRIPT_OUTPUT_SWEEP=off
 * stops the sweep).
 */

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
export const RunDto = z.object({
  scriptVersionId: Id,
  endpointIds: z.array(Id).min(1).max(MAX_RING_TARGETS),
  parameters: z.record(z.string(), z.unknown()).default({}),
  timeoutMinutes: z.number().int(),
  reason: z.string().trim().min(3).max(500),
  startsInMinutes: z.number().int().min(0).max(24 * 60).default(0),
  windowHours: z.number().int().min(1).max(MAX_WINDOW_HOURS).default(4),
  /** 0.58: a one-time run at a date and time in a named zone, at most 14 days ahead: the plan's signed notBefore (§65). */
  schedule: Schedule.optional(),
}).strict();
export const RevokeDto = z.object({ reason: z.string().trim().min(3).max(300) }).strict();

type VersionRow = ScriptVersion & { script: Script & { customer: { name: string } | null } };
const LIVE: string[] = ['AWAITING_APPROVAL', 'ACTIVE'];
const SWEEP_EVERY_MS = 6 * 3600_000;
/** 0.197: how often approved versions are proposed and deleted scripts' entries revoked. */
const AUTO_PROPOSE_EVERY_MS = 60_000;
const INDEPENDENT_REVIEW_REQUIRED = 'This version needs an independent review (high risk, high-risk content, or a risk lowered from high) and has none: someone who did not write or edit it must approve it in the library first. Direct mode does not change that.';
/** 0.213 (§208). */
const REVIEW_ATTESTATION_REQUIRED = 'This version\'s independent review is not signed with the reviewer\'s passkey. The reviewer signs it on the approval signer\'s page (Sign your review with passkey, on the version page); until then it is not proposed. Direct mode does not change that.';
const PASSKEY_REQUIRED = 'You have no passkey. An independent review of a version like this is signed with your passkey on the approval signer: add one under Account → Passkeys, and ask the approval signer\'s operator to enrol it on the roster. Until then you cannot review it.';
export const OrphanRevokeDto = z.object({ reason: z.string().trim().min(3).max(300) }).strict();

function bad(e: z.ZodError) {
  return new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
}

@Injectable()
export class ScriptRunService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('ScriptRun');
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private autoTimer: ReturnType<typeof setInterval> | null = null;
  private autoBusy = false;
  /** 0.206: this process's name on a proposal lease (ScriptProposalState). */
  private readonly instance = randomBytes(8).toString('hex');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly relay: RevocationRelay,
  ) {}

  // ── Retention ───────────────────────────────────────────────────────────

  onModuleInit() {
    // 0.197: SCRIPT_AUTO_PROPOSE=off is for test stacks that propose by hand.
    if (process.env.SCRIPT_AUTO_PROPOSE !== 'off') this.autoTimer = setInterval(() => { void this.autoPropose(); }, AUTO_PROPOSE_EVERY_MS);
    if (process.env.SCRIPT_OUTPUT_SWEEP === 'off') return;
    this.first = setTimeout(() => { void this.prune(); }, 60_000);
    this.timer = setInterval(() => { void this.prune(); }, SWEEP_EVERY_MS);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); if (this.autoTimer) clearInterval(this.autoTimer); }

  // ── 0.197: proposing approved scripts, and revoking deleted ones ─────────

  /**
   * The owner's decision of 2026-12-13: every approved script is proposed to
   * the approval signer without anyone pressing Enable. The signer's own rule
   * decides what that means: with its default policy in direct mode the entry
   * is active at once; otherwise it waits for its passkey approvers. Only the
   * newest approved version of a script that is not deleted, and only one
   * with no entry yet (a revoked one is never proposed again). A deleted
   * script's live entries are revoked on the signer, and agents told.
   *
   * 0.206 (§200): never a version that needs an independent review and has
   * none (access.ts proposable), whatever the signer's mode. Eligibility is
   * decided in the database and walked from a persistent cursor, so versions
   * that are superseded, refused or backing off can never starve one behind
   * them; each proposal is a ScriptProposalState row (lease, bounded retries
   * with exponential backoff, last error), so two instances or two passes
   * never send it twice and an interrupted one is resent verbatim and
   * recognised by the signer. Returns what it did.
   */
  async autoPropose(now = Date.now()): Promise<{ proposed: number; revoked: number; failed: number }> {
    if (this.autoBusy || !this.signer.configured()) return { proposed: 0, revoked: 0, failed: 0 };
    this.autoBusy = true;
    let proposed = 0, revoked = 0, failed = 0;
    try {
      const ids = await this.proposalCandidates(new Date(now));
      // Read again through the model with the same rules: a version that
      // changed since the query (approved anew, proposed by hand, its script
      // deleted) is left for the next pass.
      const candidates = await this.prisma.scriptVersion.findMany({
        where: { id: { in: ids }, status: 'APPROVED', allowlistEntries: { none: {} }, script: { deletedAt: null } },
        include: { script: { include: { customer: { select: { name: true } } } }, countersign: true },
        orderBy: [{ scriptId: 'asc' }, { version: 'desc' }],
      });
      const newest = new Map<string, number>();
      for (const v of await this.prisma.scriptVersion.groupBy({ by: ['scriptId'], where: { status: 'APPROVED', scriptId: { in: [...new Set(candidates.map((c) => c.scriptId))] } }, _max: { version: true } })) {
        newest.set(v.scriptId, v._max.version ?? 0);
      }
      for (const v of candidates) {
        if (newest.get(v.scriptId) !== v.version) continue;
        if (!proposable({ ...v, countersigned: !!v.countersign })) continue;
        // 0.213 (§208): nor one whose independent review is not signed with the reviewer's passkey.
        if (v.reviewRequired && !(await this.reviewAttestation(v, v.countersign ?? null))) continue;
        try {
          await this.sendProposal(v, { userId: AUTO_PROPOSER_ID });
          proposed++;
        } catch (e) {
          failed++;
          this.log.warn(`automatic proposal of ${v.script.name} v${v.version} not made: ${(e as Error).message}`);
        }
      }
      // 0.206: the revocation sweep walks from its own cursor too, so entries
      // the signer will not revoke cannot hold back the ones behind them.
      const from = await this.cursor('revoke');
      const doomedWhere = (id: Prisma.StringFilter) => ({ status: { in: LIVE }, id, scriptVersion: { script: { deletedAt: { not: null } } } });
      const doomed = await this.prisma.scriptAllowlistEntry.findMany({
        where: doomedWhere({ gt: from }), include: { scriptVersion: { include: { script: true } } }, orderBy: { id: 'asc' }, take: REVOKE_BATCH,
      });
      if (doomed.length < REVOKE_BATCH && from) {
        doomed.push(...await this.prisma.scriptAllowlistEntry.findMany({
          where: doomedWhere({ lte: from }), include: { scriptVersion: { include: { script: true } } }, orderBy: { id: 'asc' }, take: REVOKE_BATCH - doomed.length,
        }));
      }
      for (const e of doomed) {
        const reason = `Script deleted: ${e.scriptVersion.script.deleteReason ?? 'no reason given'}`.slice(0, 300);
        const r = await this.signer.revokeScript(e.id, reason).catch((err: Error) => ({ status: 0, body: { error: err.message } as { status?: string; revokedAt?: string; error?: string } }));
        if (r.status !== 200 || r.body.status !== 'REVOKED') { this.log.warn(`revoking deleted script entry ${e.id} failed: ${r.body.error ?? r.status}`); continue; }
        this.relay.invalidate();
        await this.prisma.scriptAllowlistEntry.update({ where: { id: e.id }, data: { status: 'REVOKED', revokedAt: r.body.revokedAt ? new Date(r.body.revokedAt) : new Date(), revokeReason: reason } });
        await this.audit.log({
          tenantId: e.scriptVersion.script.tenantId ?? undefined, customerId: e.scriptVersion.script.customerId ?? undefined,
          action: 'SCRIPT_ALLOWLIST_REVOKED', resource: 'script_version', resourceId: e.scriptVersionId,
          meta: { allowlistId: e.id, contentSha256: e.contentSha256, reason, automatic: true, deleted: true },
        });
        revoked++;
      }
      await this.saveCursor('revoke', nextCursor(doomed.map((e) => e.id)));
      if (proposed || revoked || failed) this.log.log(`automatic: proposed ${proposed} script version(s), ${failed} not proposed this pass, revoked ${revoked} entr${revoked === 1 ? 'y' : 'ies'} of deleted scripts`);
    } catch (e) {
      this.log.warn(`automatic script proposal sweep failed: ${(e as Error).message}`);
    } finally {
      this.autoBusy = false;
    }
    return { proposed, revoked, failed };
  }

  /**
   * 0.206: the versions the sweep may propose now, decided in the database:
   * the newest approved version of a script that is not deleted, with no
   * allowlist entry, proposable (no independent review lacking), and not
   * leased by another instance, backing off or given up. At most
   * PROPOSE_BATCH, walking in script id order from where the last pass
   * stopped and wrapping round, so each gets its turn.
   */
  private async proposalCandidates(now: Date): Promise<string[]> {
    const from = await this.cursor('propose');
    const page = (range: Prisma.Sql, limit: number) => this.prisma.$queryRaw<{ id: string; scriptId: string }[]>`
      SELECT v."id", v."scriptId" FROM "ScriptVersion" v JOIN "Script" s ON s."id" = v."scriptId"
       WHERE ${range} AND ${ELIGIBLE(now)}
       ORDER BY v."scriptId" ASC LIMIT ${limit}`;
    const rows = await page(Prisma.sql`v."scriptId" > ${from}`, PROPOSE_BATCH);
    if (rows.length < PROPOSE_BATCH && from) rows.push(...await page(Prisma.sql`v."scriptId" <= ${from}`, PROPOSE_BATCH - rows.length));
    await this.saveCursor('propose', nextCursor(rows.map((r) => r.scriptId)));
    return rows.map((r) => r.id);
  }

  private async cursor(name: 'propose' | 'revoke'): Promise<string> {
    return (await this.prisma.scriptSweepCursor.findUnique({ where: { name } }))?.cursor ?? '';
  }
  private async saveCursor(name: 'propose' | 'revoke', cursor: string) {
    await this.prisma.scriptSweepCursor.upsert({ where: { name }, create: { name, cursor }, update: { cursor } });
  }

  /** Delete run output older than the retention period. The run's summary on its ActionTarget stays. */
  async prune(now = new Date()): Promise<number> {
    try {
      const r = await this.prisma.scriptRunOutput.deleteMany({ where: { createdAt: { lt: new Date(now.getTime() - SCRIPT_OUTPUT_RETENTION_DAYS * 86_400_000) } } });
      if (r.count) this.log.log(`pruned ${r.count} script output record(s) older than ${SCRIPT_OUTPUT_RETENTION_DAYS} days`);
      return r.count;
    } catch (e) { this.log.warn(`script output prune failed: ${(e as Error).message}`); return 0; }
  }

  // ── Who may do what (the library's rules, applied to one version) ─────────

  private hasBusinessCap(actor: ActorContext, cap: Capability): boolean {
    if (actor.isPlatformAdmin) return true;
    if (!actor.businessId) return false;
    // A grant naming computers confers no library rights (as in the library).
    if (actor.technician) return actor.technician.businessId === actor.businessId && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(cap));
    return actor.capabilities.includes(cap);
  }
  private platformReviewer(actor: ActorContext) { return actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.APPROVALS_REVIEW); }
  private libraryUser(actor: ActorContext) { return this.hasBusinessCap(actor, CAP.SCRIPTS_AUTHOR) || this.hasBusinessCap(actor, CAP.SCRIPTS_REVIEW) || this.hasBusinessCap(actor, CAP.SCRIPTS_ENABLE); }

  /** The version, if this person may see it in the library. Anything else is a 404, as there. */
  private async load(actor: ActorContext, versionId: string): Promise<VersionRow> {
    const v = typeof versionId === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(versionId)
      ? await this.prisma.scriptVersion.findUnique({ where: { id: versionId }, include: { script: { include: { customer: { select: { name: true } } } } } })
      : null;
    const s = v?.script;
    const visible = !!s && (s.scope === 'GLOBAL'
      ? this.platformReviewer(actor) || this.catalogEnabler(actor) || (this.libraryUser(actor) && v!.status === 'APPROVED')
      : actor.isPlatformAdmin || (s.customerId === actor.businessId && this.libraryUser(actor)));
    // 0.197: a deleted script is found nowhere, so nothing runs it.
    if (!v || !visible || v.script.deletedAt) throw new NotFoundException('Script version not found');
    return v;
  }

  /**
   * 0.111: enabling a script (proposing it to the signer's allowlist, or
   * revoking it) is L3 and above only — the owner's rule of 2026-12-01.
   * Reviewing it in the library no longer carries it. The library's access.ts holds the same rule (mayEnable).
   */
  private mayPropose(actor: ActorContext, s: Script) {
    if (s.scope === 'GLOBAL') return this.catalogEnabler(actor);
    return actor.isPlatformAdmin || (!!actor.businessId && s.customerId === actor.businessId && this.hasBusinessCap(actor, CAP.SCRIPTS_ENABLE));
  }
  /** The same rule as the library's access.ts `catalogEnabler` (§108 checks they agree). */
  private catalogEnabler(actor: ActorContext) { return actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.SCRIPTS_ENABLE); }

  /** 0.40: is the signer's default policy (which governs its allowlist) in direct mode? Any failure is no. */
  private async allowlistDirect(): Promise<boolean> {
    try { const r = await this.signer.policy('default'); return r.status === 200 && r.body.approval === 'direct'; } catch { return false; }
  }

  /** The signer's word on an entry, mirrored. Never the other way: the row cannot make the entry active. */
  private async refresh(e: ScriptAllowlistEntry): Promise<ScriptAllowlistEntry> {
    if (!LIVE.includes(e.status) || !this.signer.configured()) return e;
    let r: Awaited<ReturnType<SignerClient['scriptStatus']>>;
    try { r = await this.signer.scriptStatus(e.id); } catch { return e; }
    if (r.status !== 200 || !r.body.status || r.body.status === e.status) return e;
    return this.prisma.scriptAllowlistEntry.update({
      where: { id: e.id },
      data: { status: r.body.status, ...(r.body.status === 'REVOKED' ? { revokedAt: r.body.revokedAt ? new Date(r.body.revokedAt) : new Date(), revokeReason: r.body.revokeReason ?? null } : {}) },
    });
  }

  private async entries(versionId: string) {
    const rows = await this.prisma.scriptAllowlistEntry.findMany({ where: { scriptVersionId: versionId }, orderBy: { createdAt: 'desc' } });
    const out: ScriptAllowlistEntry[] = [];
    for (const e of rows) out.push(await this.refresh(e));
    return out;
  }

  private entryView(e: ScriptAllowlistEntry | undefined) {
    return e ? { id: e.id, status: e.status, approvalUrl: e.approvalUrl, contentSha256: e.contentSha256, createdAt: e.createdAt, revokedAt: e.revokedAt, revokeReason: e.revokeReason } : null;
  }

  // ── Reading ────────────────────────────────────────────────────────────────

  async readiness(actor: ActorContext, versionId: string) {
    const v = await this.load(actor, versionId);
    const s = v.script;
    const cs = await this.prisma.scriptCountersign.findUnique({ where: { scriptVersionId: v.id } });
    const st = await this.prisma.scriptProposalState.findUnique({ where: { scriptVersionId: v.id } });
    // 0.213 (§208): and, for a version that needs an independent review, its reviewer's passkey attestation.
    const reviewSigned = !v.reviewRequired || !!(await this.reviewAttestation(v, cs));
    const mayBeProposed = proposable({ ...v, countersigned: !!cs }) && reviewSigned;
    const all = await this.entries(v.id);
    const current = all.find((e) => LIVE.includes(e.status)) ?? all[0];
    const revoked = all.some((e) => e.status === 'REVOKED');
    // Running and revoking both go through the approval signer. Without one
    // configured neither can happen, whatever the mirrored entry last said,
    // so neither is offered (0.35: the panel said "cannot be run here" and
    // showed Request a run and Revoke beside it).
    const signerConfigured = this.signer.configured();
    return {
      version: { id: v.id, scriptId: s.id, name: s.name, scope: s.scope.toLowerCase(), businessId: s.customerId, version: v.version, status: v.status, risk: v.risk, parameters: v.parameters as unknown as ParameterDecl[], contentSha256: v.contentSha256, targetOs: v.targetOs },
      signerConfigured,
      // 0.40: the signer's default mode, read only. Direct: a proposal is added to its allowlist at once.
      allowlistDirect: signerConfigured ? await this.allowlistDirect() : false,
      allowlist: this.entryView(current),
      revoked,
      // 0.206 (§200): whether this version needs, and has, an independent review; without one it is never proposed.
      review: {
        required: v.reviewRequired, independent: independentlyApproved({ ...v, countersigned: !!cs }), attested: v.reviewRequired ? reviewSigned : null, proposable: mayBeProposed,
        why: mayBeProposed ? null : v.status !== 'APPROVED' ? null : !proposable({ ...v, countersigned: !!cs }) ? INDEPENDENT_REVIEW_REQUIRED : REVIEW_ATTESTATION_REQUIRED,
      },
      // 0.206: the proposal queue's state for it, if any (attempts, next attempt, last error).
      proposal: st && st.status !== 'RECORDED' ? { status: st.status, attempts: st.attempts, nextAttemptAt: st.nextAttemptAt, lastError: st.lastError, lastErrorAt: st.lastErrorAt } : null,
      timeouts: TIMEOUT_MINUTES, maxTargets: (v.targetOs === 'linux' ? LINUX_SCRIPT_RUN : SCRIPT_RUN).maxTargets, maxOutputBytes: MAX_SCRIPT_OUTPUT_BYTES, retentionDays: SCRIPT_OUTPUT_RETENTION_DAYS,
      you: {
        canPropose: v.status === 'APPROVED' && mayBeProposed && this.mayPropose(actor, s) && !revoked && !current?.status.match(/^(AWAITING_APPROVAL|ACTIVE)$/),
        canRevoke: signerConfigured && this.mayPropose(actor, s) && !!current && LIVE.includes(current.status),
        canRun: signerConfigured && v.status === 'APPROVED' && current?.status === 'ACTIVE',
      },
      warnings: (v.targetOs === 'linux' ? LINUX_SCRIPT_RUN : SCRIPT_RUN).warnings, acknowledge: (v.targetOs === 'linux' ? LINUX_SCRIPT_RUN : SCRIPT_RUN).acknowledge,
      // Said plainly wherever a run can be requested.
      proven: 'Tested against PowerShell 7 on Linux through the agent\'s own decision code. Not yet run on a real Windows computer: the Windows job object, SYSTEM context and Windows PowerShell 5.1 behaviour are unproven.',
    };
  }

  // ── The signer's allowlist ─────────────────────────────────────────────────

  async propose(actor: ActorContext, versionId: string, freshMethod?: string | null) {
    const v = await this.load(actor, versionId);
    const s = v.script;
    if (!this.mayPropose(actor, s)) throw new ForbiddenException({ code: 'SCRIPTS_ENABLE_REQUIRED', message: s.scope === 'GLOBAL' ? 'Enabling a master catalog script needs a Platform Admin or the Enable master catalog scripts permission (L3 and above).' : 'Enabling a script needs the Enable scripts permission for this customer (L3 and above).' });
    if (v.status !== 'APPROVED' || !v.decidedById || !v.decidedAt || v.approvedSha256 !== v.contentSha256) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be proposed to the approval signer.' });
    // 0.206 (§200): before the signer is asked anything, direct mode or not.
    const pcs = await this.prisma.scriptCountersign.findUnique({ where: { scriptVersionId: v.id } });
    if (!proposable({ ...v, countersigned: !!pcs })) {
      throw new ConflictException({ code: 'INDEPENDENT_REVIEW_REQUIRED', message: INDEPENDENT_REVIEW_REQUIRED });
    }
    // 0.213 (§208): and the review is signed with the reviewer's passkey, before the signer is asked.
    if (v.reviewRequired && !(await this.reviewAttestation(v, pcs))) {
      throw new ConflictException({ code: 'REVIEW_ATTESTATION_REQUIRED', message: REVIEW_ATTESTATION_REQUIRED });
    }
    const all = await this.entries(v.id);
    if (all.some((e) => e.status === 'REVOKED')) throw new ConflictException({ code: 'SCRIPT_REVOKED', message: 'This version was removed from the approval signer\'s allowlist. Revocation is permanent: edit it into a new version and have that reviewed.' });
    const live = all.find((e) => LIVE.includes(e.status));
    if (live) return this.entryView(live);
    // 0.40: in direct mode (the signer's default policy) the signer adds the
    // entry at once, so proposing it is the decision.
    const direct = await this.allowlistDirect();
    if (direct) assertFresh(freshMethod ?? null, { action: 'scripts.direct', message: 'Direct mode: the approval signer adds this script to its allowlist as soon as you propose it. Confirm it is you.' });
    return this.sendProposal(v, { userId: actor.userId, ip: actor.ip, tenantId: actor.tenantId ?? null });
  }

  /**
   * Send one approved version to the approval signer and record the entry.
   * The caller has decided it may be proposed: a person through propose()
   * (permission, fresh sign-in in direct mode), or the 0.197 sweep
   * (autoPropose) as AUTO_PROPOSER_ID.
   *
   * 0.206: never a version that needs an independent review and lacks one
   * (checked again here, whoever calls). The proposal goes through its
   * ScriptProposalState row: claimed under a lease, sent with the allowlist id
   * and bytes chosen the first time (so the signer, which keeps one entry per
   * id and refuses other bytes under it, answers a resend with the entry it
   * already holds), then recorded with the entry in one transaction. A
   * refusal or an unreachable signer is recorded on the row with its backoff.
   */
  private async sendProposal(v: VersionRow & { countersign?: ScriptCountersign | null }, by: { userId: string; ip?: string; tenantId?: string | null }) {
    const s = v.script;
    if (v.status !== 'APPROVED' || !v.decidedById || !v.decidedAt || v.approvedSha256 !== v.contentSha256) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be proposed to the approval signer.' });
    const cs = v.countersign !== undefined ? v.countersign : await this.prisma.scriptCountersign.findUnique({ where: { scriptVersionId: v.id } });
    if (!proposable({ ...v, countersigned: !!cs })) throw new ConflictException({ code: 'INDEPENDENT_REVIEW_REQUIRED', message: INDEPENDENT_REVIEW_REQUIRED });
    // 0.213 (§208): the reviewer's passkey attestation goes with it; the signer verifies it.
    const attestation = v.reviewRequired ? await this.reviewAttestation(v, cs ?? null) : null;
    if (v.reviewRequired && !attestation) throw new ConflictException({ code: 'REVIEW_ATTESTATION_REQUIRED', message: REVIEW_ATTESTATION_REQUIRED });
    // The review the signer is told of: the countersignature, if there is one, else the approval.
    const reviewer = cs ? { userId: cs.reviewerId, at: cs.createdAt } : { userId: v.decidedById, at: v.decidedAt };
    const st = await this.claim(v, by, reviewer, attestation);
    const proposal = st.proposal as unknown as ScriptProposal;
    let r: Awaited<ReturnType<SignerClient['proposeScript']>>;
    try {
      r = await this.signer.proposeScript(proposal);
    } catch (e) {
      await this.attemptFailed(v, st, null, `the approval signer did not answer: ${(e as Error).message}`);
      throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', signerCode: null, message: 'The approval signer did not answer. The proposal is kept and tried again.' });
    }
    if (r.status !== 201 || r.body.id !== st.allowlistId || r.body.contentSha256 !== v.contentSha256 || !r.body.approvalUrl) {
      const why = r.body.message ?? r.body.error ?? `HTTP ${r.status}`;
      await this.attemptFailed(v, st, r.body.error ?? null, why);
      throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', signerCode: r.body.error ?? null, message: r.body.message ?? r.body.error ?? 'The approval signer refused the proposal.' });
    }
    let e: ScriptAllowlistEntry;
    try {
      e = await this.prisma.$transaction(async (tx) => {
        const row = await tx.scriptAllowlistEntry.create({
          data: { id: r.body.id!, scriptVersionId: v.id, customerId: s.customerId, contentSha256: v.contentSha256, status: r.body.status ?? 'AWAITING_APPROVAL', approvalUrl: r.body.approvalUrl!, proposedById: st.proposedById, reviewedById: proposal.reviewedBy.userId },
        });
        await tx.scriptProposalState.update({ where: { scriptVersionId: v.id }, data: { status: 'RECORDED', leaseOwner: null, leaseUntil: null, nextAttemptAt: null } });
        return row;
      });
    } catch (err) {
      // Another instance recorded the same entry first: the one entry stands.
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
        const had = await this.prisma.scriptAllowlistEntry.findUnique({ where: { id: r.body.id! } });
        if (had) return this.entryView(had);
      }
      throw err;
    }
    const automatic = by.userId === AUTO_PROPOSER_ID;
    await this.audit.log({
      tenantId: s.tenantId ?? by.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: automatic ? undefined : by.userId, actorIp: by.ip,
      action: 'SCRIPT_ALLOWLIST_PROPOSED', resource: 'script_version', resourceId: v.id,
      meta: {
        scriptId: s.id, version: v.version, allowlistId: e.id, contentSha256: v.contentSha256, definitionSha256: v.definitionSha256, direct: r.body.direct === true,
        risk: v.risk, reviewRequired: v.reviewRequired, reviewedBy: proposal.reviewedBy.userId, countersigned: !!cs || undefined,
        // 0.206: sent before and recorded only now (an interrupted proposal, or one retried after a refusal).
        attempt: st.attempts + 1, ...(st.attempts > 0 || st.resumed ? { recovered: true } : {}),
        ...(automatic ? { automatic: true, proposedBy: AUTO_PROPOSER_ID } : {}),
      },
    });
    return this.entryView(e);
  }

  /**
   * 0.206: take this version's proposal row under a lease, creating it the
   * first time with a fresh allowlist id and the exact proposal. A row left
   * PENDING (a send interrupted, or refused and due again) is resent as it
   * was stored; a FAILED one is resumed when a person proposes it. After an
   * entry was rejected on the signer, a person's proposal is a new one. Two
   * instances never hold the same row: the claim is a conditional write.
   */
  private async claim(v: VersionRow, by: { userId: string }, reviewer: { userId: string; at: Date }, attestation: ReviewAttestation | null = null): Promise<ScriptProposalState & { resumed: boolean }> {
    const now = new Date();
    const lease = { leaseOwner: this.instance, leaseUntil: new Date(now.getTime() + PROPOSE_LEASE_MS) };
    const busy = () => new ConflictException({ code: 'PROPOSAL_IN_PROGRESS', message: 'This version is being proposed to the approval signer right now. Reload in a minute.' });
    const fresh = async () => {
      const allowlistId = randomBytes(16).toString('hex');
      return { allowlistId, proposal: (await this.buildProposal(v, by.userId, reviewer, allowlistId, attestation)) as unknown as Prisma.InputJsonValue, proposedById: by.userId };
    };
    const had = await this.prisma.scriptProposalState.findUnique({ where: { scriptVersionId: v.id } });
    if (!had) {
      try {
        return { ...(await this.prisma.scriptProposalState.create({ data: { scriptVersionId: v.id, ...(await fresh()), ...lease } })), resumed: false };
      } catch (e) {
        if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw busy();
        throw e;
      }
    }
    const free = { OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }] };
    const manual = by.userId !== AUTO_PROPOSER_ID;
    if (had.status === 'RECORDED') {
      // Only a person reaches this (the sweep never sees a version with an entry): its entry was rejected, so this is a new proposal.
      if (!manual) throw busy();
      const r = await this.prisma.scriptProposalState.updateMany({ where: { scriptVersionId: v.id, status: 'RECORDED', ...free }, data: { ...(await fresh()), status: 'PENDING', attempts: 0, nextAttemptAt: null, lastError: null, lastErrorAt: null, ...lease } });
      if (r.count !== 1) throw busy();
    } else {
      if (had.status === 'FAILED' && !manual) throw busy();
      const r = await this.prisma.scriptProposalState.updateMany({ where: { scriptVersionId: v.id, status: had.status, ...free }, data: { ...lease, ...(had.status === 'FAILED' ? { status: 'PENDING', attempts: 0 } : {}) } });
      if (r.count !== 1) throw busy();
    }
    let row = await this.prisma.scriptProposalState.findUniqueOrThrow({ where: { scriptVersionId: v.id } });
    // 0.213 (§208): a proposal stored before its review was attested is resent
    // with the attestation, under the same allowlist id. The signer compares
    // a resend without it (core.ts proposalIdentity), so it is still one entry.
    const stored = row.proposal as unknown as ScriptProposal;
    if (attestation && !stored.reviewAttestation && stored.reviewedBy?.userId === reviewer.userId && row.leaseOwner === this.instance) {
      row = await this.prisma.scriptProposalState.update({ where: { scriptVersionId: v.id }, data: { proposal: { ...stored, reviewAttestation: attestation } as unknown as Prisma.InputJsonValue } });
    }
    return { ...row, resumed: had.status !== 'RECORDED' };
  }

  /** 0.206: record a failed attempt on the row this instance holds: its error, its backoff, or giving up (audited). */
  private async attemptFailed(v: VersionRow, st: ScriptProposalState, signerCode: string | null, error: string) {
    const attempts = st.attempts + 1;
    const out = proposalOutcome(attempts, signerCode);
    const now = new Date();
    await this.prisma.scriptProposalState.updateMany({
      where: { scriptVersionId: v.id, leaseOwner: this.instance },
      data: { attempts, status: out.status, lastError: error.slice(0, 500), lastErrorAt: now, nextAttemptAt: out.retryInMs === null ? null : new Date(now.getTime() + out.retryInMs), leaseOwner: null, leaseUntil: null },
    });
    if (out.status === 'FAILED') {
      await this.audit.log({
        tenantId: v.script.tenantId ?? undefined, customerId: v.script.customerId ?? undefined,
        action: 'SCRIPT_ALLOWLIST_PROPOSAL_FAILED', resource: 'script_version', resourceId: v.id,
        meta: { scriptId: v.script.id, version: v.version, allowlistId: st.allowlistId, contentSha256: v.contentSha256, attempts, signerCode, error: error.slice(0, 300) },
      });
    }
  }

  /** The proposal the signer is sent, built once per allowlist id (claim). */
  private async buildProposal(v: VersionRow, proposedBy: string, reviewer: { userId: string; at: Date }, allowlistId: string, attestation: ReviewAttestation | null = null): Promise<ScriptProposal> {
    const s = v.script;
    const ppl = new Map((await this.prisma.user.findMany({ where: { id: { in: [...v.contributorIds, reviewer.userId, proposedBy] } }, select: { id: true, email: true, firstName: true, lastName: true } }))
      .map((u) => [u.id, ([u.firstName, u.lastName].filter(Boolean).join(' ') || u.email).slice(0, 120)]));
    // 0.197: the automatic approver and proposer are named as what they are.
    ppl.set(AUTO_APPROVER_ID, AUTO_APPROVER_NAME);
    ppl.set(AUTO_PROPOSER_ID, AUTO_PROPOSER_NAME);
    const name = (id: string) => ppl.get(id) ?? 'a removed user';
    return {
      allowlistId, scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, description: v.description.slice(0, 2000),
      businessId: s.customerId, businessName: s.customer?.name.slice(0, 120) ?? null, language: v.language as ScriptProposal['language'], targetOs: v.targetOs as ScriptProposal['targetOs'], risk: v.risk as ScriptProposal['risk'],
      parameters: v.parameters as unknown as ParameterDecl[], contentSha256: v.contentSha256, content: v.content,
      contributors: v.contributorIds.map((id) => ({ userId: id, name: name(id) })),
      reviewedBy: { userId: reviewer.userId, name: name(reviewer.userId), at: reviewer.at.toISOString() },
      proposedBy: { userId: proposedBy, name: name(proposedBy) },
      ...(attestation ? { reviewAttestation: attestation } : {}),
    };
  }

  // ── 0.213 (§208, sec.script-review-attestation): the reviewer's passkey ────

  /** Who reviewed this version independently, as the signer is told: the countersigner, else the approver. */
  private reviewerOf(v: ScriptVersion, cs: ScriptCountersign | null): string | null { return cs ? cs.reviewerId : v.decidedById; }

  /** The reviewer's attestation, over this version's own hash, as the proposal carries it; or null. */
  private async reviewAttestation(v: ScriptVersion, cs: ScriptCountersign | null): Promise<ReviewAttestation | null> {
    const reviewerId = this.reviewerOf(v, cs);
    if (!reviewerId) return null;
    const row = await this.prisma.scriptReviewAttestation.findUnique({ where: { scriptVersionId_reviewerId: { scriptVersionId: v.id, reviewerId } } });
    if (!row || row.status !== 'ATTESTED' || row.contentSha256 !== v.contentSha256) return null;
    const e = ReviewAttestation.safeParse(row.evidence);
    return e.success ? e.data : null;
  }

  /** The library's review rule for one script (script-library.service canReview). */
  private mayReview(actor: ActorContext, s: Script) {
    if (s.scope === 'GLOBAL') return this.platformReviewer(actor);
    return actor.isPlatformAdmin || (s.customerId === actor.businessId && this.hasBusinessCap(actor, CAP.SCRIPTS_REVIEW));
  }

  private async hasPasskey(userId: string) {
    return (await this.prisma.userMfaMethod.count({ where: { userId, type: 'WEBAUTHN', isActive: true, credentialId: { not: null } } })) > 0;
  }

  /**
   * Ask the approval signer for this reviewer's attestation of a version
   * that needs an independent review: the signer shows the content on its
   * own page and the reviewer signs with their passkey there. Only someone
   * who may review it and wrote none of it, who has a passkey; while it is
   * in review, or (countersign, or the approver attesting an approval made
   * before 0.213) approved with them as its reviewer.
   */
  async startReviewAttestation(actor: ActorContext, versionId: string) {
    const v = await this.load(actor, versionId);
    const s = v.script;
    if (!this.mayReview(actor, s)) throw new ForbiddenException({ code: 'NOT_A_REVIEWER', message: 'Reviewing this script needs the Review scripts permission (a Platform Admin or independent reviewer for a global script).' });
    if (!v.reviewRequired) throw new ConflictException({ code: 'NO_ATTESTATION_NEEDED', message: 'This version does not need an independent review, so there is nothing to sign.' });
    if (v.authorId === actor.userId || v.contributorIds.includes(actor.userId)) throw new ForbiddenException({ code: 'SAME_PERSON', message: 'You wrote or edited this content. Someone else must review it.' });
    const cs = await this.prisma.scriptCountersign.findUnique({ where: { scriptVersionId: v.id } });
    const independent = independentlyApproved({ ...v, countersigned: !!cs });
    const open = v.status === 'IN_REVIEW' || (v.status === 'APPROVED' && (independent ? this.reviewerOf(v, cs) === actor.userId : true));
    if (!open) throw new ConflictException({ code: 'NOT_IN_REVIEW', message: 'Only a version in review, or one you reviewed, can be signed.' });
    if (!(await this.hasPasskey(actor.userId))) throw new ConflictException({ code: 'PASSKEY_REQUIRED', message: PASSKEY_REQUIRED });
    const had = await this.prisma.scriptReviewAttestation.findUnique({ where: { scriptVersionId_reviewerId: { scriptVersionId: v.id, reviewerId: actor.userId } } });
    if (had?.status === 'ATTESTED') return { status: 'ATTESTED' as const, attestUrl: had.attestUrl };
    const ppl = new Map((await this.prisma.user.findMany({ where: { id: { in: [...v.contributorIds, actor.userId] } }, select: { id: true, email: true, firstName: true, lastName: true } }))
      .map((u) => [u.id, ([u.firstName, u.lastName].filter(Boolean).join(' ') || u.email).slice(0, 120)]));
    ppl.set(AUTO_APPROVER_ID, AUTO_APPROVER_NAME);
    const request: ScriptReviewRequest = {
      scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, description: v.description.slice(0, 2000),
      businessId: s.customerId, businessName: s.customer?.name.slice(0, 120) ?? null, risk: v.risk as ScriptReviewRequest['risk'],
      contentSha256: v.contentSha256, content: v.content,
      contributors: v.contributorIds.map((id) => ({ userId: id, name: ppl.get(id) ?? 'a removed user' })),
      reviewer: { userId: actor.userId, name: ppl.get(actor.userId) ?? actor.userId },
    };
    const r = await this.signer.requestScriptReview(request);
    if (r.status !== 201 || !r.body.id || !/^[a-f0-9]{32}$/.test(r.body.id) || r.body.contentSha256 !== v.contentSha256 || !r.body.attestUrl) {
      throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', signerCode: r.body.error ?? null, message: r.body.message ?? r.body.error ?? 'The approval signer refused the review request.' });
    }
    const data = { requestId: r.body.id, attestUrl: r.body.attestUrl, contentSha256: v.contentSha256 };
    await this.prisma.scriptReviewAttestation.upsert({
      where: { scriptVersionId_reviewerId: { scriptVersionId: v.id, reviewerId: actor.userId } },
      create: { scriptVersionId: v.id, reviewerId: actor.userId, ...data },
      update: data,
    });
    await this.audit.log({
      tenantId: s.tenantId ?? actor.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'SCRIPT_REVIEW_ATTESTATION_REQUESTED', resource: 'script_version', resourceId: v.id,
      meta: { scriptId: s.id, version: v.version, contentSha256: v.contentSha256, requestId: r.body.id },
    });
    return { status: 'PENDING' as const, attestUrl: r.body.attestUrl };
  }

  /**
   * Read the reviewer's attestation back from the signer and keep it with the
   * review. The signer's answer must be for this version, this content and
   * this person; the signer verifies the assertion itself again when the
   * version is proposed, so nothing here is what makes it count.
   */
  async recordReviewAttestation(actor: ActorContext, versionId: string) {
    const v = await this.load(actor, versionId);
    const s = v.script;
    const row = await this.prisma.scriptReviewAttestation.findUnique({ where: { scriptVersionId_reviewerId: { scriptVersionId: v.id, reviewerId: actor.userId } } });
    if (!row) throw new NotFoundException({ code: 'NO_ATTESTATION_REQUESTED', message: 'Start by signing your review with your passkey on the approval signer.' });
    if (row.status === 'ATTESTED') return { status: 'ATTESTED' as const, fingerprint: row.credentialFingerprint, at: row.attestedAt };
    const r = await this.signer.scriptReview(row.requestId);
    const a = r.body.attestation;
    if (r.status !== 200 || r.body.status !== 'ATTESTED' || !a) {
      throw new ConflictException({ code: 'REVIEW_NOT_SIGNED', message: r.body.status === 'EXPIRED' ? 'The request on the approval signer expired before it was signed. Sign your review again.' : 'The approval signer has no passkey signature for this review yet. Sign it on the approval signer\'s page first.' });
    }
    if (r.body.versionId !== v.id || r.body.contentSha256 !== v.contentSha256 || a.userId !== actor.userId || a.requestId !== row.requestId) {
      throw new ConflictException({ code: 'REVIEW_ATTESTATION_MISMATCH', message: 'The approval signer\'s record is not for this version, this content or you.' });
    }
    const evidence = ReviewAttestation.parse({ requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, ...(a.userHandle ? { userHandle: a.userHandle } : {}) });
    const fingerprint = String(a.credential ?? '').slice(0, 16).replace(/(.{4})(?!$)/g, '$1-');
    const at = new Date(a.at);
    const done = await this.prisma.scriptReviewAttestation.updateMany({
      where: { id: row.id, status: 'PENDING', requestId: row.requestId, contentSha256: v.contentSha256 },
      data: { status: 'ATTESTED', evidence: evidence as unknown as Prisma.InputJsonValue, credentialFingerprint: fingerprint, attestedAt: at },
    });
    if (done.count !== 1) throw new ConflictException({ code: 'REVIEW_ATTESTATION_CHANGED', message: 'This review changed meanwhile. Reload it.' });
    await this.audit.log({
      tenantId: s.tenantId ?? actor.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'SCRIPT_REVIEW_ATTESTED', resource: 'script_version', resourceId: v.id,
      meta: { scriptId: s.id, version: v.version, contentSha256: v.contentSha256, requestId: row.requestId, credentialFingerprint: fingerprint },
    });
    return { status: 'ATTESTED' as const, fingerprint, at };
  }

  // ── 0.213 (§208, sec.script-proposal-orphans): signer entries the portal never recorded ──

  /**
   * The approval signer's allowlist entries that this portal has no record
   * of: proposals the signer stored and the portal never recorded, as the
   * bug fixed in 0.206 left behind. Platform Admins only, read only: it
   * lists, and changes nothing. No plan names an orphan (the portal names
   * only entries it recorded), but it stays on the signer until revoked.
   */
  async orphans(actor: ActorContext) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'PLATFORM_ADMIN_REQUIRED', message: 'Only a Platform Admin can reconcile the approval signer\'s allowlist.' });
    if (!this.signer.configured()) return { signerConfigured: false, supported: false, entries: [], checked: 0 };
    const all: SignerScriptListing[] = [];
    let after: string | undefined;
    for (let page = 0; page < 200; page++) {
      const r = await this.signer.listScripts(after);
      if (r.status === 405 || r.status === 404) return { signerConfigured: true, supported: false, entries: [], checked: 0 };
      if (r.status !== 200 || !Array.isArray(r.body.entries)) throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', message: r.body.error ?? `The approval signer did not list its entries (HTTP ${r.status}).` });
      all.push(...r.body.entries);
      if (!r.body.next) break;
      after = r.body.next;
    }
    const known = new Set((await this.prisma.scriptAllowlistEntry.findMany({ where: { id: { in: all.map((e) => e.id) } }, select: { id: true } })).map((e) => e.id));
    const orphans = all.filter((e) => !known.has(e.id));
    const versions = new Map((await this.prisma.scriptVersion.findMany({ where: { id: { in: orphans.map((e) => e.versionId) } }, select: { id: true, scriptId: true, version: true, contentSha256: true } })).map((v) => [v.id, v]));
    return {
      signerConfigured: true, supported: true, checked: all.length,
      entries: orphans.map((e) => {
        const v = versions.get(e.versionId);
        return {
          id: e.id, status: e.status, direct: e.direct, name: e.name, version: e.version, risk: e.risk, businessId: e.businessId, businessName: e.businessName,
          contentSha256: e.contentSha256, createdAt: e.createdAt, revokedAt: e.revokedAt, reviewAttested: e.reviewAttested,
          // Whether the portal still has the version it names, with the same content.
          portalVersion: v ? { scriptId: v.scriptId, version: v.version, sameContent: v.contentSha256 === e.contentSha256 } : null,
          revocable: LIVE.includes(e.status),
        };
      }),
    };
  }

  /**
   * Revoke an orphaned entry through the existing one-way revocation on the
   * signer: a Platform Admin, a reason, audited, and agents told. Only an
   * entry the signer lists and the portal has no record of; a recorded one
   * is revoked from its version's Run panel as before.
   */
  async revokeOrphan(actor: ActorContext, allowlistId: string, raw: unknown) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'PLATFORM_ADMIN_REQUIRED', message: 'Only a Platform Admin can revoke an orphaned allowlist entry.' });
    const d = OrphanRevokeDto.safeParse(raw);
    if (!d.success) throw bad(d.error);
    if (!/^[a-f0-9]{32}$/.test(allowlistId)) throw new NotFoundException('Allowlist entry not found');
    if (await this.prisma.scriptAllowlistEntry.count({ where: { id: allowlistId } })) throw new ConflictException({ code: 'NOT_AN_ORPHAN', message: 'The portal has a record of this entry: revoke it from its version\'s Run panel.' });
    const st = await this.signer.scriptStatus(allowlistId);
    if (st.status === 404) throw new NotFoundException('The approval signer has no such entry');
    if (st.status !== 200 || !st.body.status) throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', message: st.body.error ?? 'The approval signer did not answer.' });
    if (!LIVE.includes(st.body.status)) throw new ConflictException({ code: 'NOT_LIVE', message: `This entry is ${st.body.status.toLowerCase().replace(/_/g, ' ')} on the approval signer already.` });
    const r = await this.signer.revokeScript(allowlistId, d.data.reason);
    if (r.status !== 200 || r.body.status !== 'REVOKED') throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', message: r.body.error ?? 'The approval signer did not revoke it.' });
    // 0.36: the next agent to ask gets a statement naming this hash.
    this.relay.invalidate();
    await this.audit.log({
      tenantId: actor.tenantId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'SCRIPT_ALLOWLIST_ORPHAN_REVOKED', resource: 'script_allowlist_entry', resourceId: allowlistId,
      meta: { allowlistId, contentSha256: st.body.contentSha256 ?? null, reason: d.data.reason, orphan: true },
    });
    return { id: allowlistId, status: 'REVOKED', revokedAt: r.body.revokedAt ?? null };
  }

  async revoke(actor: ActorContext, versionId: string, raw: unknown) {
    const v = await this.load(actor, versionId);
    if (!this.mayPropose(actor, v.script)) throw new ForbiddenException({ code: 'SCRIPTS_ENABLE_REQUIRED', message: 'Revoking needs the same permission as enabling (L3 and above).' });
    const d = RevokeDto.safeParse(raw);
    if (!d.success) throw bad(d.error);
    const live = (await this.entries(v.id)).find((e) => LIVE.includes(e.status));
    if (!live) throw new ConflictException({ code: 'NOT_ALLOWLISTED', message: 'This version has no live entry on the approval signer\'s allowlist.' });
    const r = await this.signer.revokeScript(live.id, d.data.reason);
    if (r.status !== 200 || r.body.status !== 'REVOKED') throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', message: r.body.error ?? 'The approval signer did not revoke it.' });
    // 0.36: the next agent to ask gets a statement naming this hash, and
    // refuses a run of it that was signed before now (revocation.go).
    this.relay.invalidate();
    const e = await this.prisma.scriptAllowlistEntry.update({ where: { id: live.id }, data: { status: 'REVOKED', revokedAt: r.body.revokedAt ? new Date(r.body.revokedAt) : new Date(), revokeReason: d.data.reason } });
    await this.audit.log({
      tenantId: v.script.tenantId ?? actor.tenantId ?? undefined, customerId: v.script.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'SCRIPT_ALLOWLIST_REVOKED', resource: 'script_version', resourceId: v.id, meta: { allowlistId: e.id, contentSha256: e.contentSha256, reason: d.data.reason },
    });
    return this.entryView(e);
  }

  // ── Requesting a run ──────────────────────────────────────────────────────

  async requestRun(actor: ActorContext, raw: unknown, freshMethod?: string | null) {
    const p = RunDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    const d = p.data;
    const v = await this.load(actor, d.scriptVersionId);
    const s = v.script;
    if (v.status !== 'APPROVED' || !v.decidedById) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be run.' });
    const entry = (await this.entries(v.id)).find((e) => e.status === 'ACTIVE');
    if (!entry) throw new ConflictException({ code: 'SCRIPT_NOT_ALLOWLISTED', message: 'This version is not on the approval signer\'s allowlist yet. Propose it: in direct mode the signer adds it at once; otherwise two approvers add it on the approval signer\'s page.' });
    const params = { scriptVersionId: v.id, sha256: v.contentSha256, parameters: d.parameters, timeoutMinutes: d.timeoutMinutes };
    const decls = v.parameters as unknown as ParameterDecl[];
    const why = argumentsProblem(decls, d.parameters);
    if (why || !ScriptRunParams.safeParse(params).success) {
      throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: why ? `Those arguments do not match the script's declared parameters: ${why}.` : `The timeout is one of ${TIMEOUT_MINUTES.join(', ')} minutes.` });
    }
    // A business's script runs on that business's computers only. Scope first,
    // so a computer the requester cannot see is a 404 like any other.
    if (s.customerId) {
      for (const id of d.endpointIds) {
        await this.acl.assertEndpointInScope(actor, id);
        const ep = await this.prisma.endpoint.findUnique({ where: { id }, select: { customerId: true } });
        if (ep?.customerId !== s.customerId) throw new BadRequestException({ code: 'SCRIPT_WRONG_BUSINESS', message: 'This script belongs to another customer; it runs on that customer\'s devices only.' });
      }
    }
    const block: ScriptBlock = {
      allowlistId: entry.id, scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, businessId: s.customerId,
      language: v.language as ScriptBlock['language'], targetOs: v.targetOs as ScriptBlock['targetOs'], risk: v.risk as ScriptBlock['risk'], parameters: decls,
      // 0.206: the reviewer the allowlist entry names (a countersigner, from 0.206), else the approver.
      contentSha256: v.contentSha256, contentBytes: v.contentBytes, definitionSha256: v.definitionSha256, contributors: v.contributorIds, reviewedBy: entry.reviewedById ?? v.decidedById,
    };
    if (d.schedule && d.startsInMinutes) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Give a schedule or startsInMinutes, not both.' });
    // 0.309.1 (§258 exception): a POSIX sh version runs on Linux, through the management worker.
    const job = await this.actions.createPlan(actor, {
      action: v.targetOs === 'linux' ? LINUX_SCRIPT_RUN : SCRIPT_RUN, endpointIds: d.endpointIds, params, reason: d.reason, startsInMinutes: d.startsInMinutes, windowHours: d.windowHours, script: block,
      // 0.58: a scheduled run. The plan's signed window opens at the scheduled time.
      ...(d.schedule ? { window: scheduledPlanWindow(d.schedule, d.windowHours, new Date(), 'A run') } : {}),
      freshMethod,
    });
    return this.actions.view(job, actor);
  }

  /**
   * 0.58: what an automation policy runs, as the author sees it — the same
   * checks a one-off run makes (an APPROVED version, an ACTIVE entry on the
   * signer's allowlist, arguments the declarations accept, the script's own
   * business) — returned as the params and allowlist block its plans carry.
   * Requests nothing: the automation service puts these into a document the
   * signer admits only if its own allowlist agrees.
   */
  async automationTask(actor: ActorContext, versionId: string, parameters: Record<string, unknown>, timeoutMinutes: number, businessId: string, opts: { allowLinux?: boolean } = {}): Promise<{ params: ScriptRunParams; block: ScriptBlock }> {
    const v = await this.load(actor, versionId);
    const s = v.script;
    if (v.status !== 'APPROVED' || !v.decidedById) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be scheduled.' });
    const entry = (await this.entries(v.id)).find((e) => e.status === 'ACTIVE');
    if (!entry) throw new ConflictException({ code: 'SCRIPT_NOT_ALLOWLISTED', message: 'This version is not on the approval signer\'s allowlist yet. Propose it from the library first.' });
    if (s.customerId && s.customerId !== businessId) throw new BadRequestException({ code: 'SCRIPT_WRONG_BUSINESS', message: 'This script belongs to another customer; it runs on that customer\'s devices only.' });
    // 0.309.1: remediation rules run Windows (PowerShell) scripts only. 0.315.2 (sc.linux-automation, §326; the owner's
    // decision of 2026-12-28): an automation schedule may name a POSIX sh version for Linux (no parameters, §313a).
    if (v.targetOs !== 'windows' && !(opts.allowLinux && v.targetOs === 'linux' && v.language === 'sh')) throw new BadRequestException({ code: 'SCRIPT_LINUX_NOT_AUTOMATED', message: opts.allowLinux ? 'A schedule runs a PowerShell script on Windows or a POSIX sh script on Linux.' : 'Remediation runs PowerShell scripts on Windows only. Run a Linux script from the script library or an automation schedule.' });
    const params = { scriptVersionId: v.id, sha256: v.contentSha256, parameters, timeoutMinutes };
    const decls = v.parameters as unknown as ParameterDecl[];
    const why = argumentsProblem(decls, parameters);
    const ok = ScriptRunParams.safeParse(params);
    if (why || !ok.success) throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: why ? `Those arguments do not match the script's declared parameters: ${why}.` : `The timeout is one of ${TIMEOUT_MINUTES.join(', ')} minutes.` });
    const block: ScriptBlock = {
      allowlistId: entry.id, scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, businessId: s.customerId,
      language: v.language as ScriptBlock['language'], targetOs: v.targetOs as ScriptBlock['targetOs'], risk: v.risk as ScriptBlock['risk'], parameters: decls,
      contentSha256: v.contentSha256, contentBytes: v.contentBytes, definitionSha256: v.definitionSha256, contributors: v.contributorIds, reviewedBy: entry.reviewedById ?? v.decidedById,
    };
    return { params: ok.data, block };
  }

  /** 0.58: is this allowlist entry still ACTIVE (mirrored from the signer)? Null if so, else why not. The signer decides regardless. */
  async automationScriptProblem(allowlistId: string): Promise<string | null> {
    const e0 = /^[a-f0-9]{32}$/.test(allowlistId) ? await this.prisma.scriptAllowlistEntry.findUnique({ where: { id: allowlistId } }) : null;
    if (!e0) return 'its script is no longer on the approval signer\'s allowlist';
    const e = await this.refresh(e0);
    if (e.status === 'REVOKED') return `its script was removed from the allowlist${e.revokeReason ? `: ${e.revokeReason}` : ''}`;
    if (e.status !== 'ACTIVE') return `its script's allowlist entry is ${e.status.toLowerCase().replace(/_/g, ' ')}`;
    return null;
  }
}

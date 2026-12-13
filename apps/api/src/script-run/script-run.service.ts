import { AUTO_APPROVER_ID, AUTO_APPROVER_NAME, AUTO_PROPOSER_ID, AUTO_PROPOSER_NAME } from '../script-library/access';
import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import type { Script, ScriptAllowlistEntry, ScriptVersion } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { PLATFORM_PERM } from '../rbac/platform-permissions';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { RevocationRelay } from '../actions/revocations.controller';
import { MAX_RING_TARGETS, MAX_WINDOW_HOURS, SCRIPT_RUN } from '../actions/catalog';
import { assertFresh } from '../security-controls/review';
import { Schedule, scheduledPlanWindow } from '../common/schedule';
import {
  MAX_SCRIPT_OUTPUT_BYTES, SCRIPT_OUTPUT_RETENTION_DAYS, TIMEOUT_MINUTES, ScriptRunParams, argumentsProblem, type ParameterDecl, type ScriptBlock, type ScriptProposal,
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
/** After the signer refuses a proposal, wait this long before asking again. */
const AUTO_PROPOSE_BACKOFF_MS = 30 * 60_000;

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
  private readonly refusedUntil = new Map<string, number>();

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
   * Returns what it did.
   */
  async autoPropose(now = Date.now()): Promise<{ proposed: number; revoked: number }> {
    if (this.autoBusy || !this.signer.configured()) return { proposed: 0, revoked: 0 };
    this.autoBusy = true;
    let proposed = 0, revoked = 0;
    try {
      const candidates = await this.prisma.scriptVersion.findMany({
        where: { status: 'APPROVED', allowlistEntries: { none: {} }, script: { deletedAt: null } },
        include: { script: { include: { customer: { select: { name: true } } } } },
        orderBy: [{ scriptId: 'asc' }, { version: 'desc' }], take: 200,
      });
      const newest = new Map<string, number>();
      for (const v of await this.prisma.scriptVersion.groupBy({ by: ['scriptId'], where: { status: 'APPROVED', scriptId: { in: [...new Set(candidates.map((c) => c.scriptId))] } }, _max: { version: true } })) {
        newest.set(v.scriptId, v._max.version ?? 0);
      }
      for (const v of candidates) {
        if (newest.get(v.scriptId) !== v.version) continue;
        if ((this.refusedUntil.get(v.id) ?? 0) > now) continue;
        try {
          await this.sendProposal(v, { userId: AUTO_PROPOSER_ID });
          this.refusedUntil.delete(v.id);
          proposed++;
        } catch (e) {
          this.refusedUntil.set(v.id, now + AUTO_PROPOSE_BACKOFF_MS);
          this.log.warn(`automatic proposal of ${v.script.name} v${v.version} refused: ${(e as Error).message}`);
        }
      }
      const doomed = await this.prisma.scriptAllowlistEntry.findMany({
        where: { status: { in: LIVE }, scriptVersion: { script: { deletedAt: { not: null } } } },
        include: { scriptVersion: { include: { script: true } } }, take: 200,
      });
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
      if (proposed || revoked) this.log.log(`automatic: proposed ${proposed} script version(s), revoked ${revoked} entr${revoked === 1 ? 'y' : 'ies'} of deleted scripts`);
    } catch (e) {
      this.log.warn(`automatic script proposal sweep failed: ${(e as Error).message}`);
    } finally {
      this.autoBusy = false;
    }
    return { proposed, revoked };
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
    const all = await this.entries(v.id);
    const current = all.find((e) => LIVE.includes(e.status)) ?? all[0];
    const revoked = all.some((e) => e.status === 'REVOKED');
    // Running and revoking both go through the approval signer. Without one
    // configured neither can happen, whatever the mirrored entry last said,
    // so neither is offered (0.35: the panel said "cannot be run here" and
    // showed Request a run and Revoke beside it).
    const signerConfigured = this.signer.configured();
    return {
      version: { id: v.id, scriptId: s.id, name: s.name, scope: s.scope.toLowerCase(), businessId: s.customerId, version: v.version, status: v.status, risk: v.risk, parameters: v.parameters as unknown as ParameterDecl[], contentSha256: v.contentSha256 },
      signerConfigured,
      // 0.40: the signer's default mode, read only. Direct: a proposal is added to its allowlist at once.
      allowlistDirect: signerConfigured ? await this.allowlistDirect() : false,
      allowlist: this.entryView(current),
      revoked,
      timeouts: TIMEOUT_MINUTES, maxTargets: SCRIPT_RUN.maxTargets, maxOutputBytes: MAX_SCRIPT_OUTPUT_BYTES, retentionDays: SCRIPT_OUTPUT_RETENTION_DAYS,
      you: {
        canPropose: v.status === 'APPROVED' && this.mayPropose(actor, s) && !revoked && !current?.status.match(/^(AWAITING_APPROVAL|ACTIVE)$/),
        canRevoke: signerConfigured && this.mayPropose(actor, s) && !!current && LIVE.includes(current.status),
        canRun: signerConfigured && v.status === 'APPROVED' && current?.status === 'ACTIVE',
      },
      warnings: SCRIPT_RUN.warnings, acknowledge: SCRIPT_RUN.acknowledge,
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
   */
  private async sendProposal(v: VersionRow, by: { userId: string; ip?: string; tenantId?: string | null }) {
    const s = v.script;
    if (v.status !== 'APPROVED' || !v.decidedById || !v.decidedAt || v.approvedSha256 !== v.contentSha256) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be proposed to the approval signer.' });
    const ppl = new Map((await this.prisma.user.findMany({ where: { id: { in: [...v.contributorIds, v.decidedById, by.userId] } }, select: { id: true, email: true, firstName: true, lastName: true } }))
      .map((u) => [u.id, ([u.firstName, u.lastName].filter(Boolean).join(' ') || u.email).slice(0, 120)]));
    // 0.197: the automatic approver and proposer are named as what they are.
    ppl.set(AUTO_APPROVER_ID, AUTO_APPROVER_NAME);
    ppl.set(AUTO_PROPOSER_ID, AUTO_PROPOSER_NAME);
    const name = (id: string) => ppl.get(id) ?? 'a removed user';
    const proposal: ScriptProposal = {
      allowlistId: randomBytes(16).toString('hex'), scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, description: v.description.slice(0, 2000),
      businessId: s.customerId, businessName: s.customer?.name.slice(0, 120) ?? null, language: 'powershell', targetOs: 'windows', risk: v.risk as ScriptProposal['risk'],
      parameters: v.parameters as unknown as ParameterDecl[], contentSha256: v.contentSha256, content: v.content,
      contributors: v.contributorIds.map((id) => ({ userId: id, name: name(id) })),
      reviewedBy: { userId: v.decidedById, name: name(v.decidedById), at: v.decidedAt.toISOString() },
      proposedBy: { userId: by.userId, name: name(by.userId) },
    };
    const r = await this.signer.proposeScript(proposal);
    if (r.status !== 201 || !r.body.id || r.body.contentSha256 !== v.contentSha256 || !r.body.approvalUrl) {
      throw new ConflictException({ code: 'APPROVAL_SIGNER_REFUSED', signerCode: r.body.error ?? null, message: r.body.message ?? r.body.error ?? 'The approval signer refused the proposal.' });
    }
    const e = await this.prisma.scriptAllowlistEntry.create({
      data: { id: r.body.id, scriptVersionId: v.id, customerId: s.customerId, contentSha256: v.contentSha256, status: r.body.status ?? 'AWAITING_APPROVAL', approvalUrl: r.body.approvalUrl, proposedById: by.userId },
    });
    const automatic = by.userId === AUTO_PROPOSER_ID;
    await this.audit.log({
      tenantId: s.tenantId ?? by.tenantId ?? undefined, customerId: s.customerId ?? undefined, actorId: automatic ? undefined : by.userId, actorIp: by.ip,
      action: 'SCRIPT_ALLOWLIST_PROPOSED', resource: 'script_version', resourceId: v.id,
      meta: { scriptId: s.id, version: v.version, allowlistId: e.id, contentSha256: v.contentSha256, definitionSha256: v.definitionSha256, direct: r.body.direct === true, ...(automatic ? { automatic: true, proposedBy: AUTO_PROPOSER_ID } : {}) },
    });
    return this.entryView(e);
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
      language: 'powershell', targetOs: 'windows', risk: v.risk as ScriptBlock['risk'], parameters: decls,
      contentSha256: v.contentSha256, contentBytes: v.contentBytes, definitionSha256: v.definitionSha256, contributors: v.contributorIds, reviewedBy: v.decidedById,
    };
    if (d.schedule && d.startsInMinutes) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Give a schedule or startsInMinutes, not both.' });
    const job = await this.actions.createPlan(actor, {
      action: SCRIPT_RUN, endpointIds: d.endpointIds, params, reason: d.reason, startsInMinutes: d.startsInMinutes, windowHours: d.windowHours, script: block,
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
  async automationTask(actor: ActorContext, versionId: string, parameters: Record<string, unknown>, timeoutMinutes: number, businessId: string): Promise<{ params: ScriptRunParams; block: ScriptBlock }> {
    const v = await this.load(actor, versionId);
    const s = v.script;
    if (v.status !== 'APPROVED' || !v.decidedById) throw new ConflictException({ code: 'NOT_APPROVED', message: 'Only a version approved in the library can be scheduled.' });
    const entry = (await this.entries(v.id)).find((e) => e.status === 'ACTIVE');
    if (!entry) throw new ConflictException({ code: 'SCRIPT_NOT_ALLOWLISTED', message: 'This version is not on the approval signer\'s allowlist yet. Propose it from the library first.' });
    if (s.customerId && s.customerId !== businessId) throw new BadRequestException({ code: 'SCRIPT_WRONG_BUSINESS', message: 'This script belongs to another customer; it runs on that customer\'s devices only.' });
    const params = { scriptVersionId: v.id, sha256: v.contentSha256, parameters, timeoutMinutes };
    const decls = v.parameters as unknown as ParameterDecl[];
    const why = argumentsProblem(decls, parameters);
    const ok = ScriptRunParams.safeParse(params);
    if (why || !ok.success) throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: why ? `Those arguments do not match the script's declared parameters: ${why}.` : `The timeout is one of ${TIMEOUT_MINUTES.join(', ')} minutes.` });
    const block: ScriptBlock = {
      allowlistId: entry.id, scriptId: s.id, versionId: v.id, name: s.name.slice(0, 120), version: v.version, businessId: s.customerId,
      language: 'powershell', targetOs: 'windows', risk: v.risk as ScriptBlock['risk'], parameters: decls,
      contentSha256: v.contentSha256, contentBytes: v.contentBytes, definitionSha256: v.definitionSha256, contributors: v.contributorIds, reviewedBy: v.decidedById,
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

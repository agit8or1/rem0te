import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, type OnModuleInit } from '@nestjs/common';
import { Prisma, type ActivityAction, type Script, type ScriptVersion } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { ApprovalModeProbe } from '../actions/approval-mode';
import { VersionFields, contentProblem, contributorsOf, hashVersion, lineDiff, type ParameterDecl } from './definition';
import { staticCheck } from './static-checks';
import { AUTO_APPROVER_ID, AUTO_APPROVER_NAME, anyRight, catalogEnabler, hasBusinessCap, libraryWhere, listScope, mayEnable, platformReviewer, viewOf, type ScriptView } from './access';
import { STARTER_AUTHOR_ID, STARTER_AUTHOR_NAME, STARTER_SCRIPTS } from './starter-catalog';

/**
 * The script library (docs/script-library.md): scripts, immutable versions
 * and review. It stores, hashes, checks and records. It never runs a script,
 * and it has no way to: it creates no action job, talks to no agent and no
 * signer, and the invariants (§23) keep it that way. Runs (0.34) are the
 * script-run module's, which reads approved versions from the database.
 *
 *   DRAFT ─author submits─▶ IN_REVIEW ─reviewer─▶ APPROVED | REJECTED (final)
 *     ▲                        │
 *     └───author withdraws─────┘
 *
 * 0.197 (owner's decision, 2026-12-13): a version is approved automatically
 * when it is saved, recorded as exactly that (`autoApproved`, approver
 * `AUTO_APPROVER_ID`, migration 0166), never as a review. Saving asks for a
 * fresh sign-in (scripts.review), because an approved version is proposed to
 * the approval signer by the script-run module's sweep, whose own rule
 * (passkey approvers, or direct mode) still decides whether it may run. Only
 * Platform Admins edit or delete a script; anyone who can see one may flag
 * it with a reason.
 *
 * An edit is a new version, starting as a DRAFT. Approval names the content
 * hash the reviewer's page showed, and is refused to anyone who contributed
 * to the content (SAME_PERSON), whichever account context they use: the
 * comparison is on the user id. Migration 0035 enforces the same in the
 * database.
 */

const Name = z.string().trim().min(3).max(120).regex(/^[\p{L}\p{N} _.,()'-]+$/u, 'letters, digits, spaces and _ . , ( ) \' - only');
export const CreateScriptDto = VersionFields.extend({
  scope: z.enum(['global', 'business']),
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  name: Name,
}).strict();
export const NewVersionDto = VersionFields.extend({ basedOnVersion: z.number().int().min(1) }).strict();
export const FlagDto = z.object({
  reason: z.string().trim().min(3).max(1000),
  version: z.number().int().min(1).optional(),
}).strict();
export const ResolveFlagDto = z.object({ resolution: z.string().trim().min(3).max(1000) }).strict();
export const DeleteDto = z.object({ reason: z.string().trim().min(3).max(500) }).strict();

const AUTO_NOTE = 'Approved automatically when saved (owner\'s decision, 2026-12-13). Nobody reviewed it.';

export const ReviewDto = z.object({
  decision: z.enum(['approve', 'reject']),
  // The content hash the reviewer's page showed. An approval binds to it.
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/),
  note: z.string().trim().min(3).max(1000),
}).strict();

type View = ScriptView;
type ScriptRow = Script & { customer?: { name: string } | null };

function bad(e: z.ZodError) {
  return new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
}

@Injectable()
export class ScriptLibraryService implements OnModuleInit {
  private readonly log = new Logger('ScriptLibrary');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly approvalMode: ApprovalModeProbe,
  ) {}

  onModuleInit() {
    // Never blocks start-up, and a failure only means no starter scripts yet.
    void this.seedStarterCatalog()
      .then(() => this.approveWaiting())
      .catch((e) => this.log.warn(`starter catalog not seeded or backlog not approved: ${(e as Error).message}`));
  }

  /**
   * 0.111: the master catalog's starter set (starter-catalog.ts). Each script
   * is created only when no global script has its name, as version 1 written
   * as a draft and moved to In review (0035's trigger allows nothing else),
   * by the starter catalog, so any reviewer may decide it. Nothing is ever
   * changed, approved or enabled here. Returns how many were added.
   */
  async seedStarterCatalog(): Promise<number> {
    let added = 0;
    for (const st of STARTER_SCRIPTS) {
      if (await this.prisma.script.findFirst({ where: { scope: 'GLOBAL', name: st.name }, select: { id: true } })) continue;
      const d = VersionFields.parse({ description: st.description, risk: st.risk, parameters: st.parameters, content: st.content });
      if (contentProblem(d.content)) throw new Error(`starter script "${st.name}" is not valid content`);
      const h = hashVersion(d);
      try {
        await this.prisma.$transaction(async (tx) => {
          const s = await tx.script.create({ data: { scope: 'GLOBAL', customerId: null, tenantId: null, name: st.name, createdById: STARTER_AUTHOR_ID } });
          const v = await tx.scriptVersion.create({
            data: {
              scriptId: s.id, version: 1, description: d.description, language: d.language, targetOs: d.targetOs, risk: d.risk,
              parameters: d.parameters as unknown as Prisma.InputJsonValue, content: d.content, ...h, authorId: STARTER_AUTHOR_ID, contributorIds: [STARTER_AUTHOR_ID],
            },
          });
          const meta = { ...this.versionMeta(s, v), starter: true };
          await tx.activityLog.create({ data: this.audit.entry({ action: 'SCRIPT_CREATED', resource: 'script', resourceId: s.id, meta }) });
          // 0.197: approved automatically, like every saved version.
          await this.autoApprove(tx, s, v, null);
        });
        added++;
      } catch (e) {
        // Another instance seeded it first (the global-name index): fine.
        if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') continue;
        throw e;
      }
    }
    if (added) this.log.log(`added ${added} starter script(s) to the master catalog, each approved automatically`);
    return added;
  }

  /**
   * 0.197: DRAFT (as 0035 requires every version to be written) → IN_REVIEW →
   * APPROVED by AUTO_APPROVER_ID with `autoApproved`, inside the caller's
   * transaction. 0166 refuses the flag with any other approver, and the
   * approver id without the flag.
   */
  private async autoApprove(tx: Prisma.TransactionClient, s: Script, v: ScriptVersion, actor: ActorContext | null, from: 'DRAFT' | 'IN_REVIEW' = 'DRAFT') {
    const now = new Date();
    const hash = v.contentSha256; // the approval binds the hash this version was written with
    if (from === 'DRAFT') {
      const r = await tx.scriptVersion.updateMany({ where: { id: v.id, status: 'DRAFT' }, data: { status: 'IN_REVIEW', submittedAt: now } });
      if (r.count !== 1) throw new ConflictException({ code: 'WRONG_STATE', message: 'This version changed state meanwhile. Reload it.' });
    }
    const r = await tx.scriptVersion.updateMany({
      where: { id: v.id, status: 'IN_REVIEW', contentSha256: hash },
      data: { status: 'APPROVED', decidedById: AUTO_APPROVER_ID, decidedAt: now, decisionNote: AUTO_NOTE, approvedSha256: hash, autoApproved: true },
    });
    if (r.count !== 1) throw new ConflictException({ code: 'WRONG_STATE', message: 'This version changed state meanwhile. Reload it.' });
    await tx.activityLog.create({ data: this.audit.entry({
      ...(actor ? this.auditBase(actor, s) : {}), action: 'SCRIPT_VERSION_AUTO_APPROVED', resource: 'script_version', resourceId: v.id,
      meta: { ...this.versionMeta(s, v), approvedSha256: v.contentSha256, automatic: true, ...(actor ? {} : { by: from === 'IN_REVIEW' ? 'backlog' : 'starter-catalog' }) },
    }) });
  }

  /**
   * 0.197: versions left In review when approval became automatic are
   * approved the same way, once, at start-up (production had five). Drafts
   * are left as they are: nobody asked for them to be used.
   */
  async approveWaiting(): Promise<number> {
    const waiting = await this.prisma.scriptVersion.findMany({ where: { status: 'IN_REVIEW', script: { deletedAt: null } }, include: { script: true } });
    let n = 0;
    for (const v of waiting) {
      try {
        await this.prisma.$transaction((tx) => this.autoApprove(tx, v.script, v, null, 'IN_REVIEW'));
        n++;
      } catch (e) {
        if (e instanceof ConflictException) continue; // decided meanwhile
        throw e;
      }
    }
    if (n) this.log.log(`approved ${n} script version(s) that were waiting in review`);
    return n;
  }

  // ── Who may do what ────────────────────────────────────────────────────────

  // 0.87: who may see what is decided in access.ts, shared with search and favourites.
  private hasBusinessCap(actor: ActorContext, cap: Capability): boolean { return hasBusinessCap(actor, cap); }
  private platformReviewer(actor: ActorContext) { return platformReviewer(actor); }
  private anyRight(actor: ActorContext) { return anyRight(actor); }
  private viewOf(actor: ActorContext, s: Script): View | null { return viewOf(actor, s); }

  /** 0.197: editing (a new version) is a Platform Admin's, the owner's rule. Adding a business script still needs Write scripts. */
  private canAuthor(actor: ActorContext, _s: Script) {
    return actor.isPlatformAdmin;
  }

  private canReview(actor: ActorContext, s: Script) {
    if (s.scope === 'GLOBAL') return this.platformReviewer(actor);
    return actor.isPlatformAdmin || (s.customerId === actor.businessId && this.hasBusinessCap(actor, CAP.SCRIPTS_REVIEW));
  }

  private async load(actor: ActorContext, scriptId: string): Promise<{ s: ScriptRow; view: View }> {
    const s = typeof scriptId === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(scriptId)
      ? await this.prisma.script.findUnique({ where: { id: scriptId }, include: { customer: { select: { name: true } } } })
      : null;
    const view = s ? this.viewOf(actor, s) : null;
    // Another business's script and a missing one look the same. So does a
    // global script with nothing approved yet, to a business.
    if (!s || !view || s.deletedAt) throw new NotFoundException('Script not found');
    if (view === 'approved_only' && !(await this.prisma.scriptVersion.count({ where: { scriptId: s.id, status: 'APPROVED' } }))) throw new NotFoundException('Script not found');
    return { s, view };
  }

  private async loadVersion(actor: ActorContext, scriptId: string, n: number) {
    const { s, view } = await this.load(actor, scriptId);
    const v = Number.isInteger(n) && n >= 1 ? await this.prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId: s.id, version: n } } }) : null;
    if (!v || (view === 'approved_only' && v.status !== 'APPROVED')) throw new NotFoundException('Version not found');
    return { s, view, v };
  }

  private auditBase(actor: ActorContext, s: Script) {
    return { actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent, tenantId: s.tenantId ?? actor.tenantId ?? undefined, customerId: s.customerId ?? undefined };
  }

  private versionMeta(s: Script, v: Pick<ScriptVersion, 'version' | 'contentSha256' | 'definitionSha256' | 'risk' | 'content'>) {
    const checks = staticCheck(v.content, v.risk);
    return {
      scriptId: s.id, scriptName: s.name, scope: s.scope.toLowerCase(), version: v.version, contentSha256: v.contentSha256, definitionSha256: v.definitionSha256, risk: v.risk,
      checkerVersion: checks.checkerVersion, findings: [...new Set(checks.findings.map((f) => f.rule))],
    };
  }

  private async people(ids: (string | null | undefined)[]) {
    const want = [...new Set(ids.filter((x): x is string => !!x))];
    if (!want.length) return new Map<string, { id: string; name: string }>();
    const rows = await this.prisma.user.findMany({ where: { id: { in: want } }, select: { id: true, email: true, firstName: true, lastName: true } });
    const out = new Map(rows.map((u) => [u.id, { id: u.id, name: [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email }]));
    // 0.111: the starter catalog is not a person, and never a user id.
    if (want.includes(STARTER_AUTHOR_ID)) out.set(STARTER_AUTHOR_ID, { id: STARTER_AUTHOR_ID, name: STARTER_AUTHOR_NAME });
    // 0.197: nor is the automatic approver.
    if (want.includes(AUTO_APPROVER_ID)) out.set(AUTO_APPROVER_ID, { id: AUTO_APPROVER_ID, name: AUTO_APPROVER_NAME });
    return out;
  }

  // ── Reading ────────────────────────────────────────────────────────────────

  async list(actor: ActorContext, businessId?: string) {
    if (!this.anyRight(actor)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'The script library needs the Write scripts, Review scripts or Enable scripts permission.' });
    const scope = listScope(actor, businessId);
    if (!actor.isPlatformAdmin && businessId && businessId !== actor.businessId) throw new ForbiddenException('You do not have access to that customer');
    const where: Prisma.ScriptWhereInput = libraryWhere(actor, scope);
    const rows = await this.prisma.script.findMany({
      where, orderBy: [{ scope: 'asc' }, { name: 'asc' }], take: 500,
      include: {
        customer: { select: { name: true } },
        versions: { orderBy: { version: 'desc' }, select: { version: true, status: true, risk: true, createdAt: true, contentSha256: true, authorId: true, autoApproved: true } },
        _count: { select: { flags: { where: { resolvedAt: null } } } },
      },
    });
    const out = [];
    for (const s of rows) {
      const view = this.viewOf(actor, s);
      if (!view) continue;
      const versions = view === 'full' ? s.versions : s.versions.filter((v) => v.status === 'APPROVED');
      if (!versions.length) continue;
      const approved = versions.find((v) => v.status === 'APPROVED') ?? null;
      out.push({
        id: s.id, name: s.name, scope: s.scope.toLowerCase(), businessId: s.customerId, businessName: s.customer?.name ?? null,
        latest: { version: versions[0].version, status: versions[0].status, risk: versions[0].risk, createdAt: versions[0].createdAt },
        approved: approved ? { version: approved.version, contentSha256: approved.contentSha256, automatic: approved.autoApproved } : null,
        openFlags: s._count.flags,
        inReview: versions.filter((v) => v.status === 'IN_REVIEW').length,
        versions: versions.length,
        view,
        starter: s.createdById === STARTER_AUTHOR_ID,
      });
    }
    return {
      scripts: out,
      you: {
        canCreateBusiness: !!scope && (actor.isPlatformAdmin || this.hasBusinessCap(actor, CAP.SCRIPTS_AUTHOR)),
        canCreateGlobal: actor.isPlatformAdmin,
        canEdit: actor.isPlatformAdmin,
        canDelete: actor.isPlatformAdmin,
        // 0.111: who may enable (propose to the approval signer): L3 and above.
        canEnableCatalog: catalogEnabler(actor),
        canEnableBusiness: !!scope && (actor.isPlatformAdmin || this.hasBusinessCap(actor, CAP.SCRIPTS_ENABLE)),
        businessId: scope,
      },
      // 0.34: an approved version can be run, but not from here — through the
      // script-run module, as a signed catalog action (docs/script-library.md).
      execution: {
        available: true,
        how: 'An approved version runs only as a signed action: the approval signer adds its exact SHA-256 to its own allowlist, two approvers who did not write it approve each run, and the signed agent checks the hash before it runs.',
        proven: 'Tested against PowerShell 7 on Linux through the agent\'s own decision code. Not yet run on a real Windows computer.',
      },
    };
  }

  async get(actor: ActorContext, scriptId: string) {
    const { s, view } = await this.load(actor, scriptId);
    const versions = await this.prisma.scriptVersion.findMany({
      where: { scriptId: s.id, ...(view === 'approved_only' ? { status: 'APPROVED' } : {}) },
      orderBy: { version: 'desc' },
      select: { id: true, version: true, basedOnId: true, status: true, risk: true, description: true, contentSha256: true, contentBytes: true, authorId: true, createdAt: true, submittedAt: true, decidedById: true, decidedAt: true },
    });
    const ppl = await this.people([s.createdById, ...versions.flatMap((v) => [v.authorId, v.decidedById])]);
    const num = new Map(versions.map((v) => [v.id, v.version]));
    return {
      id: s.id, name: s.name, scope: s.scope.toLowerCase(), businessId: s.customerId, businessName: s.customer?.name ?? null,
      createdAt: s.createdAt, createdBy: ppl.get(s.createdById) ?? null, view,
      versions: versions.map((v) => ({
        version: v.version, basedOn: v.basedOnId ? (num.get(v.basedOnId) ?? null) : null, status: v.status, risk: v.risk, description: v.description,
        contentSha256: v.contentSha256, contentBytes: v.contentBytes, author: ppl.get(v.authorId) ?? null, createdAt: v.createdAt, submittedAt: v.submittedAt,
        decidedBy: v.decidedById ? (ppl.get(v.decidedById) ?? null) : null, decidedAt: v.decidedAt,
      })),
      starter: s.createdById === STARTER_AUTHOR_ID,
      flags: await this.flagsOf(actor, s.id),
      you: {
        canAuthor: view === 'full' && this.canAuthor(actor, s), canReview: view === 'full' && this.canReview(actor, s), canEnable: mayEnable(actor, s),
        // 0.197: edit and delete are a Platform Admin's; anyone who sees it may flag it.
        canEdit: actor.isPlatformAdmin, canDelete: actor.isPlatformAdmin, canFlag: true, canResolveFlags: actor.isPlatformAdmin,
      },
    };
  }

  /**
   * 0.197: open flags, newest first. A Platform Admin reads every reason and
   * who gave it; anyone else sees how many are open and their own.
   */
  private async flagsOf(actor: ActorContext, scriptId: string) {
    const rows = await this.prisma.scriptFlag.findMany({ where: { scriptId, resolvedAt: null }, orderBy: { createdAt: 'desc' }, take: 100 });
    const shown = actor.isPlatformAdmin ? rows : rows.filter((f) => f.flaggedById === actor.userId);
    const ppl = await this.people(shown.map((f) => f.flaggedById));
    return {
      open: rows.length,
      items: shown.map((f) => ({ id: f.id, version: f.version, reason: f.reason, by: ppl.get(f.flaggedById) ?? null, mine: f.flaggedById === actor.userId, createdAt: f.createdAt })),
    };
  }

  async version(actor: ActorContext, scriptId: string, n: number) {
    const { s, view, v } = await this.loadVersion(actor, scriptId, n);
    const base = v.basedOnId ? await this.prisma.scriptVersion.findUnique({ where: { id: v.basedOnId }, select: { version: true, status: true } }) : null;
    const ppl = await this.people([v.authorId, v.decidedById, ...v.contributorIds]);
    const checks = staticCheck(v.content, v.risk);
    const contributor = v.contributorIds.includes(actor.userId);
    const reviewer = view === 'full' && this.canReview(actor, s);
    // 0.40: asked only when it matters (a contributor looking at a version in review).
    const solo = contributor && reviewer && v.status === 'IN_REVIEW' ? await this.approvalMode.allowlistDirect() : false;
    const author = view === 'full' && this.canAuthor(actor, s) && v.authorId === actor.userId;
    return {
      script: { id: s.id, name: s.name, scope: s.scope.toLowerCase(), businessId: s.customerId, businessName: s.customer?.name ?? null },
      // The version's id: what the script-run routes (0.34) take.
      id: v.id, version: v.version, status: v.status,
      basedOn: base ? (view === 'approved_only' && base.status !== 'APPROVED' ? null : base.version) : null,
      description: v.description, language: v.language, targetOs: v.targetOs, risk: v.risk, parameters: v.parameters as unknown as ParameterDecl[],
      content: v.content, contentBytes: v.contentBytes, contentSha256: v.contentSha256, definitionSha256: v.definitionSha256,
      author: ppl.get(v.authorId) ?? null, createdAt: v.createdAt, submittedAt: v.submittedAt,
      contributors: view === 'full' ? v.contributorIds.map((id) => ppl.get(id) ?? { id, name: 'a removed user' }) : undefined,
      decision: v.decidedById ? { by: ppl.get(v.decidedById) ?? null, at: v.decidedAt, note: v.decisionNote, approvedSha256: v.approvedSha256, selfReviewed: v.selfReviewed, autoApproved: v.autoApproved } : null,
      staticChecks: { ...checks, disclaimer: 'Pattern matches only. A script with no findings is not thereby safe; read it.' },
      you: {
        canSubmit: author && v.status === 'DRAFT',
        canWithdraw: author && v.status === 'IN_REVIEW',
        canReview: reviewer && v.status === 'IN_REVIEW' && (!contributor || solo),
        // 0.40: said plainly when the author may review their own version.
        selfReview: solo,
        cannotReviewBecause: !reviewer ? 'You do not have the review permission for this script.'
          : contributor && !solo ? 'You wrote or edited this content, so someone else must review it.'
          : v.status !== 'IN_REVIEW' ? 'Only a version in review can be approved or rejected.' : null,
        canEdit: view === 'full' && this.canAuthor(actor, s),
        // 0.111: enabling is the Run panel's (script-run); this only says whether you may.
        canEnable: mayEnable(actor, s),
      },
      execution: { available: v.status === 'APPROVED' },
    };
  }

  async diff(actor: ActorContext, scriptId: string, from: number, to: number) {
    const a = await this.loadVersion(actor, scriptId, from);
    const b = await this.loadVersion(actor, scriptId, to);
    const d = lineDiff(a.v.content, b.v.content);
    const changed: string[] = [];
    for (const k of ['description', 'risk', 'language', 'targetOs'] as const) if (a.v[k] !== b.v[k]) changed.push(k);
    if (JSON.stringify(a.v.parameters) !== JSON.stringify(b.v.parameters)) changed.push('parameters');
    return {
      from: { version: a.v.version, contentSha256: a.v.contentSha256, risk: a.v.risk, description: a.v.description, parameters: a.v.parameters },
      to: { version: b.v.version, contentSha256: b.v.contentSha256, risk: b.v.risk, description: b.v.description, parameters: b.v.parameters },
      changed, ...d,
    };
  }

  // ── Writing ────────────────────────────────────────────────────────────────

  private checkContent(content: string) {
    const why = contentProblem(content);
    if (why) throw new BadRequestException({ code: 'INVALID_CONTENT', message: why });
  }

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null = null) {
    const p = CreateScriptDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    const d = p.data;
    this.checkContent(d.content);
    let customer: { id: string; tenantId: string } | null = null;
    if (d.scope === 'global') {
      if (d.businessId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A global script names no customer.' });
      if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Global scripts are written by a Platform Admin.' });
    } else {
      if (!actor.isPlatformAdmin && !actor.businessId) throw new ForbiddenException('Your account is not linked to a customer.');
      // The business comes from the actor; a body naming another is refused.
      const businessId = this.acl.requireScope(actor, d.businessId ?? (actor.isPlatformAdmin ? null : actor.businessId));
      if (!this.hasBusinessCap(actor, CAP.SCRIPTS_AUTHOR)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Adding a script needs the Write scripts permission on the whole customer.' });
      customer = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true } });
      if (!customer) throw new NotFoundException('Business not found');
    }
    // 0.197: saving approves it, so saving asks what approving asked.
    assertFresh(freshMethod, { action: 'scripts.review', message: 'Saving a script approves it. Confirm it is you.' });
    const h = hashVersion(d);
    try {
      return await this.prisma.$transaction(async (tx) => {
        const s = await tx.script.create({
          data: { scope: d.scope === 'global' ? 'GLOBAL' : 'BUSINESS', customerId: customer?.id ?? null, tenantId: customer?.tenantId ?? actor.tenantId ?? null, name: d.name, createdById: actor.userId },
        });
        const v = await tx.scriptVersion.create({
          data: {
            scriptId: s.id, version: 1, description: d.description, language: d.language, targetOs: d.targetOs, risk: d.risk,
            parameters: d.parameters as unknown as Prisma.InputJsonValue, content: d.content, ...h, authorId: actor.userId, contributorIds: [actor.userId],
          },
        });
        await tx.activityLog.create({ data: this.audit.entry({ ...this.auditBase(actor, s), action: 'SCRIPT_CREATED', resource: 'script', resourceId: s.id, meta: this.versionMeta(s, v) }) });
        await this.autoApprove(tx, s, v, actor);
        return { id: s.id, version: v.version, status: 'APPROVED' as const, contentSha256: v.contentSha256 };
      });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'NAME_TAKEN', message: 'A script with that name already exists here.' });
      throw e;
    }
  }

  async newVersion(actor: ActorContext, scriptId: string, raw: unknown, freshMethod: string | null = null) {
    const { s, view } = await this.load(actor, scriptId);
    if (view !== 'full' || !this.canAuthor(actor, s)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin can edit a script.' });
    const p = NewVersionDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    const d = p.data;
    this.checkContent(d.content);
    const base = await this.prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId: s.id, version: d.basedOnVersion } } });
    if (!base) throw new NotFoundException('Version not found');
    const h = hashVersion(d);
    if (h.definitionSha256 === base.definitionSha256 && d.description === base.description) {
      throw new ConflictException({ code: 'NO_CHANGE', message: 'Nothing changed from the version this was edited from.' });
    }
    const contributorIds = contributorsOf(actor.userId, base);
    assertFresh(freshMethod, { action: 'scripts.review', message: 'Saving a script approves it. Confirm it is you.' });
    for (let attempt = 0; ; attempt++) {
      const last = await this.prisma.scriptVersion.findFirst({ where: { scriptId: s.id }, orderBy: { version: 'desc' }, select: { version: true } });
      try {
        return await this.prisma.$transaction(async (tx) => {
          const v = await tx.scriptVersion.create({
            data: {
              scriptId: s.id, version: (last?.version ?? 0) + 1, basedOnId: base.id, description: d.description, language: d.language, targetOs: d.targetOs, risk: d.risk,
              parameters: d.parameters as unknown as Prisma.InputJsonValue, content: d.content, ...h, authorId: actor.userId, contributorIds,
            },
          });
          await tx.activityLog.create({ data: this.audit.entry({
            ...this.auditBase(actor, s), action: 'SCRIPT_VERSION_CREATED', resource: 'script_version', resourceId: v.id,
            meta: { ...this.versionMeta(s, v), basedOn: base.version, basedOnSha256: base.contentSha256, contributors: contributorIds.length },
          }) });
          await this.autoApprove(tx, s, v, actor);
          return { id: s.id, version: v.version, status: 'APPROVED' as const, contentSha256: v.contentSha256 };
        });
      } catch (e) {
        // Two editors at once: the second takes the next number.
        if (attempt < 2 && e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') continue;
        throw e;
      }
    }
  }

  /** DRAFT → IN_REVIEW, or back. Only the version's author, while they may still author here. */
  private async move(actor: ActorContext, scriptId: string, n: number, from: 'DRAFT' | 'IN_REVIEW', to: 'DRAFT' | 'IN_REVIEW', action: ActivityAction) {
    const { s, view, v } = await this.loadVersion(actor, scriptId, n);
    if (view !== 'full' || !this.canAuthor(actor, s) || v.authorId !== actor.userId) {
      throw new ForbiddenException({ code: 'NOT_AUTHOR', message: from === 'DRAFT' ? 'Only the author of this version can submit it for review.' : 'Only the author of this version can withdraw it.' });
    }
    if (v.status !== from) throw new ConflictException({ code: 'WRONG_STATE', message: `This version is ${v.status.toLowerCase().replace('_', ' ')}.` });
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.scriptVersion.updateMany({ where: { id: v.id, status: from }, data: { status: to, submittedAt: to === 'IN_REVIEW' ? new Date() : null } });
      if (r.count !== 1) return false;
      await tx.activityLog.create({ data: this.audit.entry({ ...this.auditBase(actor, s), action, resource: 'script_version', resourceId: v.id, meta: this.versionMeta(s, v) }) });
      return true;
    });
    if (!done) throw new ConflictException({ code: 'WRONG_STATE', message: 'This version changed state meanwhile. Reload it.' });
    return { version: v.version, status: to };
  }

  /** 0.197: submitting a draft approves it automatically, so it asks for a fresh sign-in like saving. */
  async submit(actor: ActorContext, scriptId: string, n: number, freshMethod: string | null = null) {
    assertFresh(freshMethod, { action: 'scripts.review', message: 'Saving a script approves it. Confirm it is you.' });
    await this.move(actor, scriptId, n, 'DRAFT', 'IN_REVIEW', 'SCRIPT_VERSION_SUBMITTED');
    const { s, v } = await this.loadVersion(actor, scriptId, n);
    await this.prisma.$transaction((tx) => this.autoApprove(tx, s, v, actor, 'IN_REVIEW'));
    return { version: v.version, status: 'APPROVED' as const };
  }

  // ── 0.197: delete and flag ───────────────────────────────────────────────

  /**
   * Platform Admins only, with a reason and a fresh sign-in. A one-way mark
   * (0166), so run history keeps its rows; the name is freed for a new
   * script. The script-run module's sweep revokes its live entries on the
   * approval signer, and no run of it is accepted from now on.
   */
  async remove(actor: ActorContext, scriptId: string, raw: unknown, freshMethod: string | null) {
    const { s } = await this.load(actor, scriptId);
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin can delete a script.' });
    const p = DeleteDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    assertFresh(freshMethod, { action: 'scripts.review', message: 'Deleting a script stops it running anywhere. Confirm it is you.' });
    const at = new Date();
    const freed = `${s.name.slice(0, 80)} (deleted ${at.toISOString().slice(0, 10)} ${s.id.slice(-6)})`;
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.script.updateMany({ where: { id: s.id, deletedAt: null }, data: { deletedAt: at, deletedById: actor.userId, deleteReason: p.data.reason, name: freed } });
      if (r.count !== 1) return false;
      await tx.activityLog.create({ data: this.audit.entry({
        ...this.auditBase(actor, s), action: 'SCRIPT_DELETED', resource: 'script', resourceId: s.id,
        meta: { scriptId: s.id, scriptName: s.name, scope: s.scope.toLowerCase(), reason: p.data.reason },
      }) });
      return true;
    });
    if (!done) throw new NotFoundException('Script not found');
    return { id: s.id, deleted: true };
  }

  /** Anyone who can see the script may flag it, with their reason. */
  async flag(actor: ActorContext, scriptId: string, raw: unknown) {
    const { s } = await this.load(actor, scriptId);
    const p = FlagDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    if (p.data.version !== undefined && !(await this.prisma.scriptVersion.count({ where: { scriptId: s.id, version: p.data.version } }))) throw new NotFoundException('Version not found');
    const f = await this.prisma.$transaction(async (tx) => {
      const row = await tx.scriptFlag.create({ data: { scriptId: s.id, version: p.data.version ?? null, flaggedById: actor.userId, reason: p.data.reason } });
      await tx.activityLog.create({ data: this.audit.entry({
        ...this.auditBase(actor, s), action: 'SCRIPT_FLAGGED', resource: 'script', resourceId: s.id,
        meta: { scriptId: s.id, scriptName: s.name, flagId: row.id, version: row.version, reason: row.reason },
      }) });
      return row;
    });
    return { id: f.id, createdAt: f.createdAt };
  }

  /** A Platform Admin closes a flag with what was done about it. */
  async resolveFlag(actor: ActorContext, scriptId: string, flagId: string, raw: unknown) {
    const { s } = await this.load(actor, scriptId);
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only a Platform Admin can resolve a flag.' });
    const p = ResolveFlagDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.scriptFlag.updateMany({ where: { id: flagId, scriptId: s.id, resolvedAt: null }, data: { resolvedAt: new Date(), resolvedById: actor.userId, resolution: p.data.resolution } });
      if (r.count !== 1) return false;
      await tx.activityLog.create({ data: this.audit.entry({
        ...this.auditBase(actor, s), action: 'SCRIPT_FLAG_RESOLVED', resource: 'script', resourceId: s.id,
        meta: { scriptId: s.id, flagId, resolution: p.data.resolution },
      }) });
      return true;
    });
    if (!done) throw new NotFoundException('Open flag not found');
    return { id: flagId, resolved: true };
  }
  withdraw(actor: ActorContext, scriptId: string, n: number) { return this.move(actor, scriptId, n, 'IN_REVIEW', 'DRAFT', 'SCRIPT_VERSION_WITHDRAWN'); }

  /**
   * Approve or reject a version in review. The order is deliberate: who you
   * are (SAME_PERSON) and what you saw (the hash) are checked before fresh
   * authentication is asked for, so a refused reviewer is told why rather
   * than prompted to sign in again for nothing. Refusals are audited.
   */
  async review(actor: ActorContext, scriptId: string, n: number, raw: unknown, freshMethod: string | null) {
    const { s, view, v } = await this.loadVersion(actor, scriptId, n);
    if (view !== 'full' || !this.canReview(actor, s)) {
      throw new ForbiddenException({ code: 'NOT_A_REVIEWER', message: s.scope === 'GLOBAL' ? 'Reviewing a global script needs a Platform Admin or an independent reviewer.' : 'Reviewing this script needs the Review scripts permission for this business.' });
    }
    const p = ReviewDto.safeParse(raw);
    if (!p.success) throw bad(p.error);
    const d = p.data;
    const refuse = async (reason: string) => this.audit.log({ ...this.auditBase(actor, s), action: 'SCRIPT_REVIEW_REFUSED', resource: 'script_version', resourceId: v.id, meta: { ...this.versionMeta(s, v), decision: d.decision, reason, expectedSha256: d.expectedSha256 } });
    // SAME_PERSON: by user id, so no context switch, role or assignment makes
    // the author someone else. Contributors include whoever wrote the
    // unapproved versions this one was edited from. 0.40: unless the approval
    // signer's default policy is in direct mode, where nobody else exists to
    // review it; the approval is then recorded as self-reviewed (0065).
    const self = v.authorId === actor.userId || v.contributorIds.includes(actor.userId);
    const selfReviewed = self && await this.approvalMode.allowlistDirect();
    if (self && !selfReviewed) {
      await refuse('same_person');
      throw new ForbiddenException({ code: 'SAME_PERSON', message: 'You wrote or edited this content. Someone else must review it.' });
    }
    if (v.status !== 'IN_REVIEW') throw new ConflictException({ code: 'NOT_IN_REVIEW', message: `This version is ${v.status.toLowerCase().replace('_', ' ')}; only a version in review can be decided.` });
    if (d.expectedSha256 !== v.contentSha256) {
      await refuse('hash_mismatch');
      throw new ConflictException({ code: 'HASH_MISMATCH', message: 'The content you reviewed is not this version\'s. Reload it and review again.' });
    }
    if (d.decision === 'approve') assertFresh(freshMethod, { action: 'scripts.review' });
    const approve = d.decision === 'approve';
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.scriptVersion.updateMany({
        where: { id: v.id, status: 'IN_REVIEW', contentSha256: d.expectedSha256 },
        data: { status: approve ? 'APPROVED' : 'REJECTED', decidedById: actor.userId, decidedAt: new Date(), decisionNote: d.note, approvedSha256: approve ? d.expectedSha256 : null, selfReviewed: approve && selfReviewed },
      });
      if (r.count !== 1) return false;
      await tx.activityLog.create({ data: this.audit.entry({
        ...this.auditBase(actor, s), action: approve ? 'SCRIPT_VERSION_APPROVED' : 'SCRIPT_VERSION_REJECTED', resource: 'script_version', resourceId: v.id,
        meta: { ...this.versionMeta(s, v), note: d.note, approvedSha256: approve ? d.expectedSha256 : undefined, authorId: v.authorId, freshAuth: approve ? freshMethod : undefined, selfReviewed: selfReviewed || undefined },
      }) });
      return true;
    });
    if (!done) throw new ConflictException({ code: 'NOT_IN_REVIEW', message: 'This version changed state meanwhile. Reload it.' });
    return { version: v.version, status: approve ? 'APPROVED' : 'REJECTED', approvedSha256: approve ? d.expectedSha256 : null };
  }
}

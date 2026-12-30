import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP } from '../rbac/capabilities';
import { EmailService } from '../email/email.service';
import { normaliseAddress } from '../email/mail-content';
import { PublicUrlService } from '../platform/public-url.service';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { refuseMachine } from '../common/machine-context';
import {
  MAX_MENTION_CANDIDATES, MAX_REPLIES, MAX_REVISIONS, NoteInput, ROOTS_PER_PAGE, RevisionInput,
  cleanNoteText, isId, isMspSide, mentionMail, personName, replyAllowed,
} from './collab-policy';

/** What a thread hangs off: a device or an alert, with what the side rule and the mail need. */
interface Subject {
  kind: 'device' | 'alert';
  endpointId: string | null;
  alertId: string | null;
  tenantId: string | null;
  customerId: string | null;
  name: string;
}

const bad = (e: z.ZodError) => new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
const PERSON = { id: true, firstName: true, lastName: true, email: true } as const;

/**
 * Handoff notes (0.278, §285): an append-only, threaded note history on a
 * device or an alert, with mentions.
 *
 *   GET  endpoints/:id/handoff-notes               computers:view on the device
 *   POST endpoints/:id/handoff-notes               computers:edit on the device
 *   GET  endpoints/:id/handoff-notes/mentionable   computers:edit on the device
 *   GET  monitoring/alerts/:id/handoff-notes       the alert in alertWhere
 *   POST monitoring/alerts/:id/handoff-notes       the alert in alertWhere
 *   GET  monitoring/alerts/:id/handoff-notes/mentionable
 *   POST endpoints/:id/handoff-notes/:noteId/revisions
 *   POST monitoring/alerts/:id/handoff-notes/:noteId/revisions
 *        an edit, by the note's author only, on a note of that device or
 *        alert, with the same check as a new note there
 *
 * A device thread is the device's: assertEndpointInScope, exactly the device
 * page's check (for a technician, from one grant that reaches it). An alert
 * thread is the alert's: MonitoringAdminService.alertWhere, exactly the alert
 * view's. Both answer 404 for anything the caller cannot see. The side rule
 * (isMspSide) then hides the MSP's notes from a customer's own people,
 * but for a note that mentions them.
 *
 * Writes are one transaction with their audit row (HANDOFF_NOTE_CREATED,
 * HANDOFF_NOTE_EDITED): the note, its first revision and its mentions, or
 * nothing. The audit row records lengths, counts and ids, never the text.
 * A mentioned person must be able to see the same device or alert now
 * (their own actor, rebuilt by ActorResolverService.contextFor, through the
 * same check), and a customer's own people may mention only members of
 * that customer. The mail is sent after the commit and never holds it up.
 */
@Injectable()
export class HandoffNotesService {
  private readonly log = new Logger('HandoffNotes');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly resolver: ActorResolverService,
    private readonly email: EmailService,
    private readonly urls: PublicUrlService,
    private readonly monitoring: MonitoringAdminService,
  ) {}

  // ── Subjects ──────────────────────────────────────────────────────────────

  private async device(actor: ActorContext, endpointId: string, write: boolean): Promise<Subject> {
    if (actor.machine) refuseMachine('handoff notes');
    const ep = write
      ? await this.acl.assertEndpointCapabilities(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT])
      : await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    return { kind: 'device', endpointId: ep.id, alertId: null, tenantId: ep.tenantId, customerId: ep.customerId, name: ep.name };
  }

  private async alert(actor: ActorContext, alertId: string, businessId?: string): Promise<Subject> {
    if (actor.machine) refuseMachine('handoff notes');
    if (!isId(alertId)) throw new NotFoundException('Alert not found');
    let where: Prisma.MonitorAlertWhereInput;
    try { where = this.monitoring.alertWhere(actor, businessId); } catch { throw new NotFoundException('Alert not found'); }
    const a = await this.prisma.monitorAlert.findFirst({ where: { AND: [{ id: alertId }, where] }, select: { id: true, tenantId: true, customerId: true, title: true } });
    if (!a) throw new NotFoundException('Alert not found');
    return { kind: 'alert', endpointId: null, alertId: a.id, tenantId: a.tenantId, customerId: a.customerId, name: a.title };
  }

  /** May `userId` see this subject now? Their own actor, through the same check. */
  private async canSee(userId: string, s: Subject): Promise<boolean> {
    const ctx = await this.resolver.contextFor(userId, s.tenantId ?? '', s.customerId).catch(() => null);
    if (!ctx) return false;
    try {
      if (s.endpointId) { await this.acl.assertEndpointInScope(ctx, s.endpointId, CAP.COMPUTERS_VIEW); return true; }
      const where = this.monitoring.alertWhere(ctx, s.customerId);
      return (await this.prisma.monitorAlert.count({ where: { AND: [{ id: s.alertId! }, where] } })) > 0;
    } catch { return false; }
  }

  /** The side rule as a where on the author. */
  private sideWhere(actor: ActorContext, s: Subject): Prisma.HandoffNoteWhereInput {
    if (isMspSide(actor)) return {};
    // Their own, their customer's members', and a note that mentions them (the author chose to show it).
    return { OR: [{ authorId: actor.userId }, { author: { memberships: { some: { customerId: s.customerId ?? '__none__', isActive: true } } } }, { mentions: { some: { userId: actor.userId } } }] };
  }

  // ── Reading ───────────────────────────────────────────────────────────────

  deviceThread(actor: ActorContext, endpointId: string, before?: string) {
    return this.device(actor, endpointId, false).then((s) => this.thread(actor, s, before));
  }
  alertThread(actor: ActorContext, alertId: string, businessId?: string, before?: string) {
    return this.alert(actor, alertId, businessId).then((s) => this.thread(actor, s, before));
  }

  private async thread(actor: ActorContext, s: Subject, before?: string) {
    const subject: Prisma.HandoffNoteWhereInput = s.endpointId ? { endpointId: s.endpointId } : { alertId: s.alertId };
    const side = this.sideWhere(actor, s);
    const cursor = before && !Number.isNaN(Date.parse(before)) ? new Date(before) : null;
    const include = {
      author: { select: PERSON },
      revisions: { orderBy: { revision: 'asc' as const }, select: { revision: true, body: true, createdAt: true } },
      mentions: { select: { userId: true, emailStatus: true, user: { select: PERSON } } },
    };
    const roots = await this.prisma.handoffNote.findMany({
      where: { AND: [subject, { parentId: null }, side, cursor ? { createdAt: { lt: cursor } } : {}] },
      include, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: ROOTS_PER_PAGE,
    });
    const replies = roots.length ? await this.prisma.handoffNote.findMany({
      where: { AND: [subject, { parentId: { in: roots.map((r) => r.id) } }, side] },
      include, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: MAX_REPLIES,
    }) : [];
    type Row = (typeof roots)[number];
    const view = (n: Row) => {
      const latest = n.revisions[n.revisions.length - 1];
      return {
        id: n.id, kind: n.kind, parentId: n.parentId, createdAt: n.createdAt,
        author: n.author ? { id: n.author.id, name: personName(n.author), you: n.author.id === actor.userId } : null,
        body: latest?.body ?? '', revision: latest?.revision ?? 0, editedAt: n.revisions.length > 1 ? latest.createdAt : null,
        // Every earlier version stays: an edit never replaces what was written.
        history: n.revisions.slice(0, -1).map((r) => ({ revision: r.revision, body: r.body, createdAt: r.createdAt })),
        mentions: n.mentions.map((m) => ({ userId: m.userId, name: personName(m.user), you: m.userId === actor.userId, email: m.emailStatus })),
      };
    };
    const byParent = new Map<string, ReturnType<typeof view>[]>();
    for (const r of replies) { const l = byParent.get(r.parentId!) ?? []; l.push(view(r)); byParent.set(r.parentId!, l); }
    return {
      subject: { kind: s.kind, id: s.endpointId ?? s.alertId },
      notes: roots.map((r) => ({ ...view(r), replies: byParent.get(r.id) ?? [] })),
      next: roots.length === ROOTS_PER_PAGE ? roots[roots.length - 1].createdAt.toISOString() : null,
    };
  }

  // ── Mentions ──────────────────────────────────────────────────────────────

  deviceMentionable(actor: ActorContext, endpointId: string) {
    return this.device(actor, endpointId, true).then((s) => this.mentionable(actor, s));
  }
  alertMentionable(actor: ActorContext, alertId: string, businessId?: string) {
    return this.alert(actor, alertId, businessId).then((s) => this.mentionable(actor, s));
  }

  /**
   * Who may be mentioned here: people with a path into the subject's business
   * (its members; for the MSP side also technicians assigned to it, directly
   * or through a group, and Platform Admins), each kept only when their own
   * actor can see the subject now. Bounded to MAX_MENTION_CANDIDATES.
   */
  private async candidates(actor: ActorContext, s: Subject): Promise<string[]> {
    const ids = new Set<string>();
    if (s.customerId) {
      const m = await this.prisma.membership.findMany({ where: { customerId: s.customerId, isActive: true, user: { status: 'ACTIVE' } }, select: { userId: true }, take: MAX_MENTION_CANDIDATES });
      m.forEach((x) => ids.add(x.userId));
    }
    if (isMspSide(actor)) {
      if (s.customerId) {
        const asg = await this.prisma.technicianAssignment.findMany({ where: { customerId: s.customerId, revokedAt: null }, select: { userId: true, groupId: true }, take: MAX_MENTION_CANDIDATES });
        asg.forEach((a) => a.userId && ids.add(a.userId));
        const groups = asg.map((a) => a.groupId).filter((g): g is string => !!g);
        if (groups.length) (await this.prisma.technicianGroupMember.findMany({ where: { groupId: { in: groups } }, select: { userId: true }, take: MAX_MENTION_CANDIDATES })).forEach((g) => ids.add(g.userId));
      }
      (await this.prisma.user.findMany({ where: { isPlatformAdmin: true, status: 'ACTIVE' }, select: { id: true }, take: MAX_MENTION_CANDIDATES })).forEach((u) => ids.add(u.id));
    }
    ids.delete(actor.userId);
    return [...ids].slice(0, MAX_MENTION_CANDIDATES);
  }

  private async mentionable(actor: ActorContext, s: Subject) {
    const ids = await this.candidates(actor, s);
    const ok: string[] = [];
    for (const id of ids) if (await this.canSee(id, s)) ok.push(id);
    const people = ok.length ? await this.prisma.user.findMany({ where: { id: { in: ok } }, select: PERSON }) : [];
    return { people: people.map((p) => ({ userId: p.id, name: personName(p) })).sort((a, b) => a.name.localeCompare(b.name)) };
  }

  // ── Writing ───────────────────────────────────────────────────────────────

  createOnDevice(actor: ActorContext, endpointId: string, raw: unknown) {
    return this.device(actor, endpointId, true).then((s) => this.create(actor, s, raw));
  }
  createOnAlert(actor: ActorContext, alertId: string, raw: unknown, businessId?: string) {
    return this.alert(actor, alertId, businessId).then((s) => this.create(actor, s, raw));
  }

  private async create(actor: ActorContext, s: Subject, raw: unknown) {
    const d = NoteInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const text = cleanNoteText(d.data.body);
    if (!text) throw new BadRequestException({ code: 'INVALID_TEXT', message: 'A note is 1 to 4,000 characters of plain text.' });
    if (d.data.parentId) {
      const parent = await this.prisma.handoffNote.findFirst({
        where: { AND: [{ id: d.data.parentId }, this.sideWhere(actor, s)] }, select: { endpointId: true, alertId: true, parentId: true },
      });
      if (!replyAllowed(parent, s)) throw new BadRequestException({ code: 'INVALID_PARENT', message: 'A reply names a note at the top of this thread.' });
    }
    const mentions = [...new Set(d.data.mentions ?? [])].filter((u) => u !== actor.userId);
    if (mentions.length) {
      // A customer's own people may mention only members of that customer; anyone must see the subject.
      const allowed = isMspSide(actor) ? null : new Set((await this.prisma.membership.findMany({ where: { userId: { in: mentions }, customerId: s.customerId ?? '__none__', isActive: true }, select: { userId: true } })).map((m) => m.userId));
      for (const u of mentions) {
        if ((allowed && !allowed.has(u)) || !(await this.canSee(u, s))) {
          throw new BadRequestException({ code: 'MENTION_NOT_ALLOWED', message: 'Someone you mentioned cannot see this. Mention only people who can.' });
        }
      }
    }
    const kind = d.data.kind ?? 'note';
    const note = await this.prisma.$transaction(async (tx) => {
      const n = await tx.handoffNote.create({
        data: { tenantId: s.tenantId, customerId: s.customerId, endpointId: s.endpointId, alertId: s.alertId, parentId: d.data.parentId ?? null, authorId: actor.userId, kind },
      });
      await tx.handoffNoteRevision.create({ data: { noteId: n.id, revision: 1, body: text.text, authorId: actor.userId } });
      if (mentions.length) await tx.handoffMention.createMany({ data: mentions.map((userId) => ({ noteId: n.id, userId })) });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'HANDOFF_NOTE_CREATED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined,
        resource: 'handoff_note', resourceId: n.id,
        meta: { subject: s.kind, endpointId: s.endpointId, alertId: s.alertId, kind, parentId: n.parentId, revision: 1, length: text.text.length, redacted: text.redacted, mentions, viaTechnicianAssignment: !!actor.technician },
      }) });
      return n;
    });
    if (mentions.length) void this.notify(actor, s, note.id, mentions);
    return { id: note.id, redacted: text.redacted, mentions: mentions.length };
  }

  reviseOnDevice(actor: ActorContext, endpointId: string, noteId: string, raw: unknown) {
    return this.device(actor, endpointId, true).then((s) => this.revise(actor, s, noteId, raw));
  }
  reviseOnAlert(actor: ActorContext, alertId: string, noteId: string, raw: unknown, businessId?: string) {
    return this.alert(actor, alertId, businessId).then((s) => this.revise(actor, s, noteId, raw));
  }

  /** An edit: a new revision by the author, on a note of this subject the caller can read. */
  private async revise(actor: ActorContext, s: Subject, noteId: string, raw: unknown) {
    if (!isId(noteId)) throw new NotFoundException('Note not found');
    const d = RevisionInput.safeParse(raw ?? {});
    if (!d.success) throw bad(d.error);
    const subject: Prisma.HandoffNoteWhereInput = s.endpointId ? { endpointId: s.endpointId } : { alertId: s.alertId };
    const n = await this.prisma.handoffNote.findFirst({ where: { AND: [{ id: noteId }, subject, this.sideWhere(actor, s)] }, select: { id: true, authorId: true } });
    if (!n) throw new NotFoundException('Note not found');
    if (n.authorId !== actor.userId) throw new ForbiddenException({ code: 'NOT_AUTHOR', message: 'Only the person who wrote a note can edit it. Reply instead.' });
    const text = cleanNoteText(d.data.body);
    if (!text) throw new BadRequestException({ code: 'INVALID_TEXT', message: 'A note is 1 to 4,000 characters of plain text.' });
    const rev = await this.prisma.$transaction(async (tx) => {
      const last = await tx.handoffNoteRevision.findFirst({ where: { noteId }, orderBy: { revision: 'desc' }, select: { revision: true, body: true } });
      const next = (last?.revision ?? 0) + 1;
      if (next > MAX_REVISIONS) throw new ConflictException({ code: 'TOO_MANY_REVISIONS', message: `A note keeps at most ${MAX_REVISIONS} versions. Reply instead.` });
      if (last?.body === text.text) throw new ConflictException({ code: 'UNCHANGED', message: 'The text is the same as the current version.' });
      await tx.handoffNoteRevision.create({ data: { noteId, revision: next, body: text.text, authorId: actor.userId } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'HANDOFF_NOTE_EDITED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined,
        resource: 'handoff_note', resourceId: noteId,
        meta: { subject: s.kind, endpointId: s.endpointId, alertId: s.alertId, revision: next, length: text.text.length, previousLength: last?.body.length ?? 0, redacted: text.redacted },
      }) });
      return next;
    }).catch((e: unknown) => {
      // Two edits at once: the unique (noteId, revision) lets one win.
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'NOTE_CHANGED', message: 'Someone else saved a version at the same moment. Reload and try again.' });
      throw e;
    });
    return { id: noteId, revision: rev, redacted: text.redacted };
  }

  /**
   * Mail each mentioned person through EmailService.send (mail off, a
   * notifications pause and the relay's checks all apply there), and record
   * what happened on their mention row. After the commit; never throws.
   */
  private async notify(actor: ActorContext, s: Subject, noteId: string, userIds: string[]) {
    try {
      const [author, people, business] = await Promise.all([
        this.prisma.user.findUnique({ where: { id: actor.userId }, select: PERSON }),
        this.prisma.user.findMany({ where: { id: { in: userIds } }, select: { id: true, email: true } }),
        s.customerId ? this.prisma.customer.findUnique({ where: { id: s.customerId }, select: { name: true } }) : null,
      ]);
      const link = s.endpointId
        ? `${this.urls.web()}/endpoints/${encodeURIComponent(s.endpointId)}?tab=handoff`
        : `${this.urls.web()}/alerts?alert=${encodeURIComponent(s.alertId!)}`;
      const mail = mentionMail({ author: personName(author), where: s.kind, name: s.name, business: business?.name ?? null, link });
      for (const p of people) {
        const to = normaliseAddress(p.email);
        const status = to ? (await this.email.send([to], mail, { customerId: s.customerId }))[0]?.status ?? 'error' : 'no_address';
        await this.prisma.handoffMention.updateMany({ where: { noteId, userId: p.id }, data: { emailStatus: status.slice(0, 40), notifiedAt: new Date() } });
      }
    } catch (e) {
      this.log.warn(`mention mail for ${noteId} failed: ${(e as Error).message.split('\n')[0]}`);
    }
  }
}

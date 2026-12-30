import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, ServiceUnavailableException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SignerClient, type CuratedFeedView } from '../actions/signer.client';
import { readRelayFile } from './relay-file';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { SoftwareService } from '../software/software.service';
import { PUBLISHER_CHECK_MIN_AGENT } from '../software/curated';
import { compareVersions as agentVersionCompare } from '../common/agent-contract';
import { bindingDigest } from '../enrollment/enrolment-identity';
import { MAX_RING_TARGETS } from '../actions/catalog';
import { describePolicyWindow } from '../actions/patch-policy';
import {
  CURATED_FEED_TARGET, CuratedFeed, MAX_FEED_BYTES, MAX_TP_RINGS, TP_POLICY_SCHEMA, TpPolicyDoc, tpPolicyDigest, validateTpPolicyDoc,
} from '../actions/third-party-policy-doc';
import { readSettings, type ThirdPartySettings } from '../software/third-party';

/**
 * Curated third-party update policies, the portal's side (0.317, §328,
 * pm.third-party-signed-policy; the owner's decisions of 2026-12-28 and
 * 2026-12-29). docs/third-party-patching.md, "Approved once on the signer".
 *
 * The portal builds a customer's rem0te-third-party-policy/1 document from
 * its saved third-party setting (the applications set to automatic, their
 * days, the days between rings, the maintenance window) and its Windows
 * devices grouped by patch policy ring, each bound to its enrolled identity;
 * proposes it to the approval signer, where two people approve it once (or
 * it is active at once in direct mode, exactly as a Windows patch policy);
 * mirrors the signer's status; and revokes it there. Each proposal is a new
 * revision, checked against the one the person saw; proposing revokes the
 * one before. Nothing here approves, signs or decides a plan.
 *
 * It also relays the update repository it serves (metadata and the curated
 * version feed) to the signer, which verifies them from its own pinned root
 * and refuses them otherwise, and gives Platform Admins a proposal of the
 * feed to hand to the release owner. A proposal is only that.
 */

export const ProposeDto = z.object({
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  /** The revision the person saw (0 when there is none); refused if another was proposed since. */
  revision: z.number().int().min(0),
  expiresInDays: z.number().int().min(1).max(90),
  reason: z.string().trim().min(3).max(300),
}).strict();
export const RevokeDto = z.object({
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  reason: z.string().trim().min(3).max(300),
}).strict();
const STATUSES = ['AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'REVOKED', 'EXPIRED'] as const;
type Status = (typeof STATUSES)[number];
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const isWindows = (p: string | null | undefined) => (p ?? '').toLowerCase().startsWith('windows');
function bad(e: z.ZodError): never { throw new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') }); }
const META_FILE = /^(?:[1-9][0-9]{0,6}\.(?:root|snapshot|targets)|timestamp)\.json$/;

export interface LivePolicy { id: string; digest: string; name: string; doc: TpPolicyDoc; direct: boolean }

@Injectable()
export class ThirdPartySignedPolicyService {
  private readonly logger = new Logger('ThirdPartySignedPolicy');
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly signer: SignerClient,
    private readonly updateTrust: UpdateTrustService,
    private readonly software: SoftwareService,
  ) {}

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'businessId is required.' });
    const id = this.acl.requireScope(actor, businessId);
    await this.acl.assertBusinessInScope(actor, id);
    const b = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, tenantId: true, isArchived: true } });
    if (!b || b.isArchived) throw new NotFoundException('Business not found');
    return b;
  }

  /** Who may propose or revoke: who may change the third-party setting (its software catalog and Approve updates). */
  refusal(actor: ActorContext, customerId: string): string | null {
    if (!this.software.mayEditBusinessCatalog(actor, customerId)) return 'A third-party update policy is proposed by this customer\'s Business Owner (in person) or a Platform Admin, who may change its software catalog.';
    if (!actor.isPlatformAdmin && !this.acl.can(actor, CAP.PATCHING_APPROVE)) return 'Proposing a third-party update policy needs Approve updates (patching:approve).';
    return null;
  }

  /**
   * The document a proposal would carry now, or why there is none: the
   * setting's automatic applications, its days and window, and the customer's
   * Windows devices that can take a curated update, in their patch policy
   * rings (empty rings left out, in order).
   */
  async draft(customer: { id: string; name: string }, author: { userId: string; name: string }, revision: number, expiresInDays: number, reason: string, now: Date):
    Promise<{ ok: true; doc: TpPolicyDoc } | { ok: false; code: string; message: string }> {
    const row = await this.prisma.thirdPartyPatchSetting.findUnique({ where: { customerId: customer.id } });
    const s: ThirdPartySettings | null = readSettings(row);
    if (!s?.enabled) return { ok: false, code: 'THIRD_PARTY_OFF', message: 'Third-party patching is off for this customer. Turn it on and set applications to automatic first.' };
    if (!s.window) return { ok: false, code: 'NO_WINDOW', message: 'The setting has no maintenance window; a policy signs plans only inside one.' };
    const ids = new Set(this.software.curatedEntries().map((c) => c.id));
    const apps = Object.entries(s.apps).filter(([id, r]) => r.mode === 'auto' && ids.has(id)).map(([id, r]) => ({ id, afterDays: r.mode === 'auto' ? r.afterDays : 0 })).sort((a, b) => (a.id < b.id ? -1 : 1));
    if (!apps.length) return { ok: false, code: 'NO_AUTO_APPS', message: 'No application is set to automatic; the policy would update nothing.' };
    const eps = await this.prisma.endpoint.findMany({
      where: { customerId: customer.id, status: 'ACTIVE' },
      select: { id: true, name: true, hostname: true, platform: true, agentVersion: true, updateChannel: true, rustdeskNode: { select: { rustdeskId: true, agentSecretHash: true, enrolmentSecretSha256: true } } },
      orderBy: { id: 'asc' }, take: 2001,
    });
    const win = eps.filter((e) => isWindows(e.platform) && e.updateChannel === 'signed' && e.agentVersion && agentVersionCompare(e.agentVersion, PUBLISHER_CHECK_MIN_AGENT) >= 0 && e.rustdeskNode?.rustdeskId && bindingDigest(e.rustdeskNode));
    if (!win.length) return { ok: false, code: 'NO_DEVICES', message: 'No Windows device of this customer runs a signed agent that checks an installer\'s publisher.' };
    const ringRows = await this.prisma.patchPolicyComputer.findMany({ where: { endpointId: { in: win.map((e) => e.id) }, live: true, policy: { status: 'ACTIVE' } }, select: { endpointId: true, ring: true } });
    const ringOf = new Map<string, number>();
    for (const r of ringRows) ringOf.set(r.endpointId, Math.min(ringOf.get(r.endpointId) ?? r.ring, r.ring));
    const byRing = new Map<number, typeof win>();
    for (const e of win) { const k = ringOf.get(e.id) ?? 0; byRing.set(k, [...(byRing.get(k) ?? []), e]); }
    const rings = [...byRing.keys()].sort((a, b) => a - b).map((k) => byRing.get(k)!);
    if (rings.length > MAX_TP_RINGS || rings.some((r) => r.length > MAX_RING_TARGETS)) {
      return { ok: false, code: 'TOO_MANY_DEVICES', message: `A third-party policy names at most ${MAX_TP_RINGS} rings of ${MAX_RING_TARGETS} devices each (by patch policy ring); this customer has ${rings.map((r) => r.length).join(' / ')}.` };
    }
    const doc: TpPolicyDoc = {
      schema: TP_POLICY_SCHEMA, policyId: randomBytes(16).toString('hex'), revision, name: `${customer.name} third-party updates`.slice(0, 120),
      businessId: customer.id, businessName: customer.name.slice(0, 120), apps,
      rings: rings.map((r) => r.map((e) => ({ endpointId: e.id, hostname: (e.hostname ?? e.name).slice(0, 64), rustdeskId: e.rustdeskNode!.rustdeskId!, deviceSecretSha256: bindingDigest(e.rustdeskNode)! }))),
      ringDays: s.ringDays, window: s.window, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + expiresInDays * 86_400_000).toISOString(),
      createdBy: { userId: author.userId, name: author.name.slice(0, 120) }, reason: reason.slice(0, 500),
    };
    const parsed = TpPolicyDoc.safeParse(doc);
    if (!parsed.success) return { ok: false, code: 'INVALID_POLICY', message: parsed.error.issues.slice(0, 2).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') };
    const v = validateTpPolicyDoc(parsed.data, now);
    if (!v.ok) return { ok: false, code: v.reason.toUpperCase(), message: v.message };
    return { ok: true, doc: parsed.data };
  }

  private async authorName(userId: string) {
    const u = await this.prisma.user.findUnique({ where: { id: userId }, select: { firstName: true, lastName: true, email: true } });
    return ([u?.firstName, u?.lastName].filter(Boolean).join(' ') || u?.email || userId).slice(0, 120);
  }

  /** The newest revision, refreshed from the signer (best effort: a signer that does not answer leaves the last answer, labelled with its age). */
  private async latest(customerId: string, now: Date) {
    const row = await this.prisma.thirdPartySignedPolicy.findFirst({ where: { customerId }, orderBy: { revision: 'desc' } });
    if (!row || !this.signer.configured() || row.status === 'REVOKED' || row.status === 'REJECTED') return row;
    const r = await this.signer.thirdPartyPolicyStatus(row.id).catch(() => null);
    const st = r?.status === 200 && (STATUSES as readonly string[]).includes(r.body.status ?? '') ? r.body.status as Status : null;
    if (!st) return row;
    return this.prisma.thirdPartySignedPolicy.update({ where: { id: row.id }, data: { status: st, checkedAt: now, message: r!.body.refusals?.length ? `Last refusal: ${r!.body.refusals.at(-1)!.code} — ${r!.body.refusals.at(-1)!.message}`.slice(0, 400) : null } });
  }

  /** The policy the sweep may ask under: the newest revision, active on the signer now (re-read), with its document. */
  async live(customerId: string, now = new Date()): Promise<LivePolicy | null> {
    const row = await this.latest(customerId, now).catch(() => null);
    if (!row || row.status !== 'ACTIVE' || row.revokedAt) return null;
    const p = TpPolicyDoc.safeParse(row.doc);
    if (!p.success || tpPolicyDigest(p.data) !== row.digest) return null;
    return { id: row.id, digest: row.digest, name: p.data.name, doc: p.data, direct: row.direct };
  }

  /** What the signer holds of the feed, or null when it does not answer. */
  async feed(): Promise<CuratedFeedView | null> {
    if (!this.signer.configured()) return null;
    const r = await this.signer.curatedFeed().catch(() => null);
    return r?.status === 200 ? r.body : null;
  }

  // ── Views and changes ─────────────────────────────────────────────────────

  async view(actor: ActorContext, businessId: unknown, now = new Date()) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const b = await this.customer(actor, businessId);
    const cur = await this.latest(b.id, now);
    const history = await this.prisma.thirdPartySignedPolicy.findMany({ where: { customerId: b.id }, orderBy: { revision: 'desc' }, take: 10 });
    const refusal = this.refusal(actor, b.id);
    const d = await this.draft(b, { userId: actor.userId, name: '-' }, (cur?.revision ?? 0) + 1, 30, 'preview', now);
    const feed = await this.feed();
    const show = (r: NonNullable<typeof cur>) => {
      const p = TpPolicyDoc.safeParse(r.doc);
      return {
        id: r.id, revision: r.revision, status: r.status, direct: r.direct, approvalUrl: r.status === 'AWAITING_APPROVAL' ? r.approvalUrl : null, message: r.message, checkedAt: r.checkedAt,
        createdAt: r.createdAt, revokedAt: r.revokedAt, revokeReason: r.revokeReason,
        apps: p.success ? p.data.apps : [], rings: p.success ? p.data.rings.map((x) => x.map((c) => c.hostname)) : [], ringDays: p.success ? p.data.ringDays : null,
        window: p.success ? describePolicyWindow(p.data.window) : null, expiresAt: p.success ? p.data.expiresAt ?? null : null,
      };
    };
    return {
      business: { id: b.id, name: b.name },
      signer: this.signer.configured(),
      current: cur ? show(cur) : null,
      history: history.map(show),
      mayPropose: !refusal, refusal,
      draft: d.ok ? { apps: d.doc.apps, rings: d.doc.rings.map((x) => x.map((c) => c.hostname)), ringDays: d.doc.ringDays, window: describePolicyWindow(d.doc.window) } : null,
      draftProblem: d.ok ? null : { code: d.code, message: d.message },
      feed: feed ? { pinnedRoot: !!feed.pinnedRoot, usable: !!feed.feed?.usable, sequence: feed.feed?.sequence ?? null, expiresAt: feed.feed?.expiresAt ?? null, apps: feed.feed?.apps ?? [], lastRefusal: feed.lastRefusal ?? null } : null,
    };
  }

  /**
   * Propose a new revision. The caller (ThirdPartyPatchingService.proposeSignedPolicy)
   * has asked for the fresh sign-in the setting itself needs (software.catalog).
   */
  async propose(actor: ActorContext, raw: unknown, now = new Date()) {
    const p = ProposeDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const b = await this.customer(actor, p.data.businessId);
    const why = this.refusal(actor, b.id);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key never proposes a policy.' });
    if (!this.signer.configured()) throw new ConflictException({ code: 'APPROVAL_SIGNER_NOT_CONFIGURED', message: 'No approval signer is configured.' });
    const caps = await this.signer.capabilities().catch(() => null);
    if (caps?.status !== 200 || (caps.body as { thirdPartyPolicies?: number }).thirdPartyPolicies !== 1) throw new ConflictException({ code: 'SIGNER_TOO_OLD', message: 'The approval signer cannot hold a third-party update policy yet: reinstall it from 0.317 or later.' });
    const prev = await this.prisma.thirdPartySignedPolicy.findFirst({ where: { customerId: b.id }, orderBy: { revision: 'desc' } });
    if ((prev?.revision ?? 0) !== p.data.revision) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone proposed a newer revision since you opened this. Reload and check it.' });
    const d = await this.draft(b, { userId: actor.userId, name: await this.authorName(actor.userId) }, p.data.revision + 1, p.data.expiresInDays, p.data.reason, now);
    if (!d.ok) throw new ConflictException({ code: d.code, message: d.message });
    const doc = d.doc;
    const r = await this.signer.submitThirdPartyPolicy(doc);
    if (r.status !== 201 || r.body.digest !== tpPolicyDigest(doc) || !(STATUSES as readonly string[]).includes(r.body.status ?? '') || !r.body.approvalUrl) {
      throw new ConflictException({ code: 'SIGNER_REFUSED', signerCode: r.body.error ?? null, message: r.body.message ?? r.body.error ?? 'The approval signer refused the policy.' });
    }
    let row;
    try {
      row = await this.prisma.$transaction(async (tx) => {
        const created = await tx.thirdPartySignedPolicy.create({ data: {
          id: doc.policyId, customerId: b.id, tenantId: b.tenantId, revision: doc.revision, digest: r.body.digest!, doc: doc as unknown as Prisma.InputJsonValue,
          status: r.body.status!, direct: r.body.direct === true, approvalUrl: r.body.approvalUrl!, checkedAt: now, createdById: actor.userId,
        } });
        await tx.activityLog.create({ data: this.audit.entry({
          action: 'THIRD_PARTY_SIGNED_POLICY_PROPOSED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id, resource: 'third_party_signed_policy', resourceId: doc.policyId,
          meta: { revision: doc.revision, digest: r.body.digest, status: r.body.status, direct: r.body.direct === true, apps: doc.apps, rings: doc.rings.map((x) => x.length), ringDays: doc.ringDays, window: doc.window, expiresAt: doc.expiresAt, replaces: prev?.id ?? null, reason: p.data.reason },
        }) });
        return created;
      });
    } catch (e) {
      await this.signer.revokeThirdPartyPolicy(doc.policyId, 'another revision was proposed at the same moment').catch(() => null);
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone proposed a revision at the same moment. Reload and check it.' });
      throw e;
    }
    // The revision it replaces is revoked on the signer: nothing changed is covered by an older approval.
    if (prev && !prev.revokedAt) await this.revokeRow(actor, prev, `replaced by revision ${doc.revision}`, now);
    return { id: row.id, revision: row.revision, status: row.status, direct: row.direct, approvalUrl: row.approvalUrl };
  }

  async revoke(actor: ActorContext, raw: unknown, now = new Date()) {
    const p = RevokeDto.safeParse(raw);
    if (!p.success) bad(p.error);
    const b = await this.customer(actor, p.data.businessId);
    const why = this.refusal(actor, b.id);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const row = await this.prisma.thirdPartySignedPolicy.findFirst({ where: { customerId: b.id, revokedAt: null }, orderBy: { revision: 'desc' } });
    if (!row) throw new NotFoundException({ code: 'NO_POLICY', message: 'This customer has no third-party update policy to revoke.' });
    await this.revokeRow(actor, row, p.data.reason, now);
    return { id: row.id, revision: row.revision, status: 'REVOKED' };
  }

  private async revokeRow(actor: ActorContext, row: { id: string; revision: number; customerId: string; tenantId: string | null }, reason: string, now: Date) {
    const r = this.signer.configured() ? await this.signer.revokeThirdPartyPolicy(row.id, reason).catch(() => null) : null;
    const onSigner = r?.status === 200;
    await this.prisma.$transaction(async (tx) => {
      await tx.thirdPartySignedPolicy.updateMany({ where: { id: row.id, revokedAt: null }, data: { status: onSigner ? 'REVOKED' : undefined, revokedAt: now, revokedById: actor.userId, revokeReason: reason.slice(0, 300), message: onSigner ? null : 'The approval signer did not confirm the revocation; it is retried at the next sweep.' } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'THIRD_PARTY_SIGNED_POLICY_REVOKED', actorId: actor.userId, actorIp: actor.ip, tenantId: row.tenantId ?? undefined, customerId: row.customerId, resource: 'third_party_signed_policy', resourceId: row.id,
        meta: { revision: row.revision, reason, confirmedBySigner: onSigner },
      }) });
    });
  }

  /** A revocation the signer did not confirm is asked again (the sweep calls this). Never throws. */
  async retryRevocations() {
    if (!this.signer.configured()) return;
    const rows = await this.prisma.thirdPartySignedPolicy.findMany({ where: { revokedAt: { not: null }, status: { not: 'REVOKED' } }, take: 50 }).catch(() => []);
    for (const row of rows) {
      const r = await this.signer.revokeThirdPartyPolicy(row.id, row.revokeReason ?? 'revoked').catch(() => null);
      if (r?.status === 200) await this.prisma.thirdPartySignedPolicy.update({ where: { id: row.id }, data: { status: 'REVOKED', message: null } }).catch(() => null);
    }
  }

  // ── The curated version feed ──────────────────────────────────────────────

  /**
   * Relay the update repository this server serves to the signer: every
   * N.root.json, timestamp.json, the snapshot and targets it names, and the
   * feed's bytes if the signed targets list it. Check shape, size and digest
   * before relay. Only the signer verifies trust from its pinned root.
   */
  async relayFeed(): Promise<{ ok: boolean; code?: string; message?: string }> {
    if (!this.signer.configured()) return { ok: false, code: 'APPROVAL_SIGNER_NOT_CONFIGURED' };
    const dir = this.updateTrust.repoDir();
    if (!dir) return { ok: false, code: 'NO_REPOSITORY', message: 'UPDATE_REPO_DIR is not set.' };
    try {
      const meta = path.join(dir, 'metadata');
      const read = (f: string) => {
        if (!META_FILE.test(f)) throw new Error('Unexpected metadata name');
        const file = this.updateTrust.metadataPath(f);
        if (file !== path.join(fs.realpathSync(meta), f)) throw new Error('Unexpected metadata location');
        const bytes = readRelayFile(file, 512 * 1024);
        const envelope = JSON.parse(bytes.toString('utf8')) as { signed?: { _type?: string }; signatures?: unknown };
        if (envelope?.signed?._type !== f.split('.').at(-2) || !Array.isArray(envelope.signatures) || !envelope.signatures.length) {
          throw new Error('Unexpected update metadata envelope');
        }
        return bytes;
      };
      const roots = fs.readdirSync(meta).filter((f) => /^[1-9][0-9]{0,6}\.root\.json$/.test(f)).sort((a, b) => parseInt(a, 10) - parseInt(b, 10)).slice(-32).map((f) => read(f).toString('base64'));
      const ts = read('timestamp.json');
      const snapV = (JSON.parse(ts.toString('utf8')) as { signed?: { meta?: Record<string, { version?: number }> } }).signed?.meta?.['snapshot.json']?.version;
      if (!Number.isSafeInteger(snapV)) return { ok: false, code: 'REPOSITORY_UNREADABLE', message: 'timestamp.json names no snapshot.' };
      const snap = read(`${snapV}.snapshot.json`);
      const tgV = (JSON.parse(snap.toString('utf8')) as { signed?: { meta?: Record<string, { version?: number }> } }).signed?.meta?.['targets.json']?.version;
      if (!Number.isSafeInteger(tgV)) return { ok: false, code: 'REPOSITORY_UNREADABLE', message: 'the snapshot names no targets.' };
      const targets = read(`${tgV}.targets.json`);
      const t = this.updateTrust.targetFile(CURATED_FEED_TARGET);
      const raw = t ? readRelayFile(t.path, MAX_FEED_BYTES, t) : null;
      if (raw && !CuratedFeed.safeParse(JSON.parse(raw.toString('utf8'))).success) throw new Error('Invalid curated feed');
      const feed = raw ? raw.toString('base64') : null;
      const r = await this.signer.relayCuratedFeed({ roots, timestamp: ts.toString('base64'), snapshot: snap.toString('base64'), targets: targets.toString('base64'), feed });
      if (r.status !== 200) return { ok: false, code: r.body.error ?? `HTTP_${r.status}`, message: r.body.message };
      return { ok: true };
    } catch (e) {
      if (e instanceof ServiceUnavailableException) return { ok: false, code: 'APPROVAL_SIGNER_UNREACHABLE' };
      this.logger.warn('Curated feed relay rejected repository data');
      return { ok: false, code: 'REPOSITORY_UNREADABLE', message: 'Cannot read the curated feed repository.' };
    }
  }

  private platformOnly(actor: ActorContext) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'PLATFORM_ADMIN_ONLY', message: 'The curated version feed is the release owner\'s; only a Platform Admin reads it here.' });
  }

  private published() {
    const t = this.updateTrust.targetFile(CURATED_FEED_TARGET);
    if (!t) return null;
    let d: { sequence?: unknown; expiresAt?: unknown } | null;
    try { d = JSON.parse(fs.readFileSync(t.path, 'utf8')); } catch { d = null; }
    return { sha256: t.sha256, sequence: typeof d?.sequence === 'number' ? d.sequence : null, expiresAt: typeof d?.expiresAt === 'string' ? d.expiresAt : null };
  }

  /** Platform Admin: what the update repository publishes and what the signer verified and holds. Relays first. */
  async feedStatus(actor: ActorContext) {
    this.platformOnly(actor);
    const relay = await this.relayFeed();
    return { published: this.published(), signer: await this.feed(), relay };
  }

  /** Platform Admin: a proposal of the next feed to hand to the release owner (reads the index and winget-pkgs; trusts nothing). */
  async feedProposal(actor: ActorContext, now = new Date()) {
    this.platformOnly(actor);
    const held = await this.feed();
    const pub = this.published();
    const next = Math.max(held?.feed?.sequence ?? 0, pub?.sequence ?? 0) + 1;
    const proposal = await this.software.curatedFeedProposal(next, now, 30);
    return {
      proposal: proposal.feed, skipped: proposal.skipped,
      howToPublish: 'A proposal only. Check every version and hash against the vendor and winget-pkgs, then publish it on the release machine (docs/update-signing.md, the curated version feed). The release tool refuses a malformed, expired or unknown-application list, and the approval signer trusts nothing here until it is signed there.',
    };
  }
}

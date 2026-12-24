import { Injectable, Logger, type OnModuleDestroy } from '@nestjs/common';
import { Prisma, type ConnectConnection } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { BusinessesService } from '../businesses/businesses.service';
import { ConnectError, redactAudit } from './vendor/agit8or-connect/src/index.ts';
import { applyCustomer, customerDirectory, previewCustomers } from './vendor/agit8or-connect/src/directory.ts';
import { ConnectService, type ConnectActor } from './connect.service';
import { RESOURCE } from './connect-store.service';
import { connectEnabled } from './connect-env';
import { cerr } from './connect-errors';
import { OUR_SCOPES } from './connect-catalog';
import { EXT_CUSTOMER_DIRECTORY, reviewRequestedScopes } from './connect-protocol';
import { runSql } from './connect-sync-pg';
import { sweepEnabled, timeScale } from './connect-sync-policy';
import { usableRoutes } from './connect-sync-registry';
import {
  MAX_BATCH, PREVIEW_EVERY_HOURS, PREVIEW_TTL_MS, auditSafe, checkDecisions, nextPreviewAt, planCounts, planDigest, planRows, validLabel,
  type LinkInfo, type LocalBusiness, type PlanRow, type SdkRow,
} from './connect-directory-policy';
import { CONFLICT_PROFILE, conflictValue, reconcileConflicts, resolutionOf, type ConflictResolution } from './connect-local-policy';

/**
 * customer-directory/1 in both directions (0.273, §276, K3), on the vendored
 * SDK's directory helpers: `customerDirectory` (export), `previewCustomers`
 * and `applyCustomer` (import). CUSTOMER_DIRECTORY.md is the contract.
 *
 * The six options of the wizard, and where each lives here:
 *   1. Import from the hub     preview() then apply()
 *   2. Populate the hub        setOffers() (the explicit export selection) and
 *                              exportFor(), which serves GET {api_base}/customer-directory
 *   3. Link existing           apply() with `link` to a business the administrator names
 *   4. Review unmapped         summary(): businesses here not linked, and the preview's new rows
 *   5. Review conflicts        preview() rows in conflict, resolve()
 *   6. Ongoing sync            setSettings() (scheduled previews, never applied by themselves),
 *                              setAuthority() (the approved reverse direction), grants (operational
 *                              access, a separate approval), unlink()
 *
 * Rules kept here, whatever the console sends:
 *   - nothing is ever linked or merged by name; a link names a local business
 *     the administrator chose, and is unique per (operator, connection, peer
 *     installation, remote id) and per (connection, business), in the database;
 *   - an apply re-fetches the selection, locks the connection and the local
 *     records, re-reads the links in its transaction, and writes each
 *     business, its link and its audit row atomically; a stale decision, a
 *     concurrent insert or any conflict rolls the whole batch back (409:
 *     refresh the preview). Retries and concurrent imports never duplicate;
 *   - one name authority per link: the hub by default, rem0te only by an
 *     explicit, stepped-up approval; a business the hub names is never
 *     offered back to it (no loop), and the database refuses it too;
 *   - nothing is ever deleted because it is missing at the source; deletions,
 *     merges and permissions are never propagated;
 *   - an import never creates an operator tenant, a person, a computer
 *     assignment or a tenant grant; a grant (operational access) is its own
 *     stepped-up approval on an existing link, and the database refuses an
 *     active grant without one;
 *   - the audit trail holds decisions, ids and counts, never a company name.
 */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const json = (v: unknown) => v as Prisma.InputJsonValue;
type Tx = Prisma.TransactionClient;
type CustomerLink = { local_id: string; local_label: string; last_label: string };

export interface DirectoryFacts { negotiated: boolean; canImport: boolean; canExport: boolean; canOffer: boolean; reasons: string[] }

@Injectable()
export class ConnectDirectoryService implements OnModuleDestroy {
  private readonly logger = new Logger('ConnectDirectory');
  private timer: NodeJS.Timeout | null = null;
  private running = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly connect: ConnectService,
    private readonly audit: AuditService,
    private readonly businesses: BusinessesService,
  ) {}

  // ── facts ───────────────────────────────────────────────────────────────────

  static negotiated(c: Pick<ConnectConnection, 'negotiatedExtensions'>): boolean {
    const n = (c.negotiatedExtensions ?? {}) as Record<string, number>;
    return n[EXT_CUSTOMER_DIRECTORY] === 1;
  }

  /** What works on this connection now, and why not otherwise (the console draws only what works). */
  static facts(c: ConnectConnection): DirectoryFacts {
    const negotiated = ConnectDirectoryService.negotiated(c);
    const active = c.state === 'active';
    const reasons: string[] = [];
    if (!negotiated) reasons.push('not_negotiated');
    if (!active) reasons.push(`connection_${c.state}`);
    if (!c.outboundScopes.includes('customers:discover')) reasons.push('import_not_granted');
    if (!c.inboundScopes.includes('customers:discover')) reasons.push('export_not_granted');
    return {
      negotiated,
      canImport: negotiated && active && c.outboundScopes.includes('customers:discover'),
      canExport: negotiated && active && c.inboundScopes.includes('customers:discover'),
      canOffer: negotiated && active,
      reasons,
    };
  }

  private binding(c: ConnectConnection, scopes: string[], active = c.state === 'active') {
    return {
      active, owner_id: c.tenantId, connection_id: c.id, peer_installation: c.remoteInstallationId ?? '',
      negotiated: (c.negotiatedExtensions ?? {}) as Record<string, number>, scopes,
    };
  }

  private entry(tx: Tx | null, o: { tenantId: string; connectionId: string; actorId?: string | null; customerId?: string; op: string; meta?: Record<string, unknown> }) {
    let metadata: Record<string, unknown>;
    try { metadata = redactAudit(auditSafe({ op: o.op, ...(o.meta ?? {}) })); } catch { metadata = { op: o.op }; }
    const data = this.audit.entry({ action: 'CONNECT_DIRECTORY', tenantId: o.tenantId, customerId: o.customerId, actorId: o.actorId ?? undefined, resource: RESOURCE, resourceId: o.connectionId, metadata });
    return (tx ?? this.prisma).activityLog.create({ data });
  }

  private async run(tx: Tx | null, c: ConnectConnection, kind: string, actorId: string | null, counts: object, status = 'ok', extra: { planDigest?: string; expiresAt?: Date } = {}) {
    return (tx ?? this.prisma).connectDirectoryRun.create({ data: { id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, kind, actorId, status, counts: json(counts), ...extra } });
  }

  // ── lookups ─────────────────────────────────────────────────────────────────

  /** Every link of this connection (and peer installation), with its business's live name. `lock` takes row locks in a transaction. */
  private async links(db: Tx | PrismaService, c: ConnectConnection, lock = false) {
    const { rows } = await runSql(db, `SELECT l."id", l."customerId", l."remoteId", l."linkKey", l."lastLabel", l."authority", l."lastSyncedAt", cu."name" AS "localName", cu."isArchived"
      FROM "ConnectCustomerLink" l JOIN "Customer" cu ON cu."id" = l."customerId" AND cu."tenantId" = l."tenantId"
      WHERE l."connectionId" = $1 AND l."tenantId" = $2 AND l."peerInstallation" = $3 ORDER BY l."createdAt" ${lock ? 'FOR UPDATE OF l, cu' : ''}`,
    [c.id, c.tenantId, c.remoteInstallationId ?? '']);
    return rows as { id: string; customerId: string; remoteId: string; linkKey: string; lastLabel: string; authority: 'peer' | 'local'; lastSyncedAt: Date; localName: string; isArchived: boolean }[];
  }

  private static lookupOf(rows: Awaited<ReturnType<ConnectDirectoryService['links']>>) {
    const byKey = new Map(rows.map((r) => [r.linkKey, r]));
    const fn = async (key: string): Promise<CustomerLink | null> => {
      const r = byKey.get(key);
      return r ? { local_id: r.customerId, local_label: r.localName, last_label: r.lastLabel } : null;
    };
    return { byKey, fn };
  }

  private async locals(db: Tx | PrismaService, c: ConnectConnection): Promise<LocalBusiness[]> {
    const { rows } = await runSql(db, `SELECT cu."id", cu."name", l."remoteId" AS "linkedRemoteId" FROM "Customer" cu
      LEFT JOIN "ConnectCustomerLink" l ON l."customerId" = cu."id" AND l."connectionId" = $2
      WHERE cu."tenantId" = $1 AND cu."isArchived" = false ORDER BY cu."name", cu."id" LIMIT 20000`, [c.tenantId, c.id]);
    return rows as LocalBusiness[];
  }

  private async owned(actor: ConnectActor, id: string) {
    if (!UUID.test(id ?? '')) throw cerr('not_found', 'No such connection', 404);
    return this.connect.ownedConnection(actor, id);
  }

  // ── the console: what is there ──────────────────────────────────────────────

  /**
   * The directory section of one connection, or null when customer-directory/1
   * was never negotiated and nothing was ever linked or offered (nothing drawn).
   * Reading it never contacts the other installation.
   */
  async summary(c: ConnectConnection) {
    const f = ConnectDirectoryService.facts(c);
    const [links, offers, settings, runs, grants] = await Promise.all([
      this.links(this.prisma, c),
      this.prisma.connectDirectoryOffer.findMany({ where: { connectionId: c.id, tenantId: c.tenantId }, select: { customerId: true, createdAt: true } }),
      this.prisma.connectDirectorySettings.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId } }),
      this.prisma.connectDirectoryRun.findMany({ where: { connectionId: c.id, tenantId: c.tenantId, kind: { not: 'preview' } }, orderBy: { createdAt: 'desc' }, take: 30, select: { id: true, kind: true, status: true, counts: true, createdAt: true, actorId: true } }),
      this.prisma.connectTenantGrant.findMany({ where: { connectionId: c.id, tenantId: c.tenantId }, select: { customerId: true, remoteTenant: true, status: true, inboundEvents: true, outboundEvents: true, createdAt: true, revokedAt: true } }),
    ]);
    if (!f.negotiated && !links.length && !offers.length) return null;
    const locals = await this.locals(this.prisma, c);
    const offered = new Set(offers.map((o) => o.customerId));
    const grantBy = new Map(grants.map((g) => [g.customerId, g]));
    const routes = usableRoutes(c.remoteAppType, c.negotiatedExtensions).map((r) => ({ direction: r.direction, type: r.type, profile: r.profile }));
    const review = reviewRequestedScopes(OUR_SCOPES, c.peerRequestedScopes);
    const killed = await this.connect.kill.engaged(c.tenantId);
    const conflicts = await this.prisma.connectSyncConflict.findMany({
      where: { connectionId: c.id, tenantId: c.tenantId, status: 'open' }, orderBy: { detectedAt: 'asc' }, take: 500,
      select: { id: true, linkId: true, customerId: true, remoteId: true, field: true, baseValue: true, localValue: true, remoteValue: true, review: true, detectedAt: true, lastSeenAt: true },
    });
    const allowed: string[] = [];
    // 0.287 (§294): with the kill switch engaged nothing that reads the other installation is offered.
    if (f.canImport && !killed) allowed.push('preview', 'apply', 'resolve');
    if (f.canOffer) allowed.push('offer');
    if (['active', 'suspended'].includes(c.state) && links.length) allowed.push('unlink', 'authority');
    if (c.state === 'active' && links.length && routes.length) allowed.push('grant');
    if (grants.some((g) => g.status === 'active')) allowed.push('grant_revoke');
    if (['active', 'suspended'].includes(c.state) && review.grantable.length) allowed.push('permissions');
    if (f.canImport) allowed.push('settings');
    return {
      ...f,
      killSwitch: killed,
      conflicts,
      state: c.state,
      remoteApp: c.remoteAppType,
      inboundScopes: c.inboundScopes, outboundScopes: c.outboundScopes, grantableInbound: review.grantable,
      links: links.map((l) => {
        const g = grantBy.get(l.customerId);
        return {
          id: l.id, customerId: l.customerId, localName: l.localName, archived: l.isArchived, remoteId: l.remoteId, lastLabel: l.lastLabel,
          authority: l.authority, lastSyncedAt: l.lastSyncedAt, offered: offered.has(l.customerId),
          grant: g ? { status: g.status, inboundEvents: g.inboundEvents, outboundEvents: g.outboundEvents } : null,
        };
      }),
      businesses: locals.map((b) => ({ id: b.id, name: b.name, linkedRemoteId: b.linkedRemoteId, offered: offered.has(b.id), labelOk: validLabel(b.name) })),
      offers: offers.length,
      maxBatch: MAX_BATCH,
      routes,
      settings: {
        previewEveryHours: settings?.previewEveryHours ?? 0, choices: [...PREVIEW_EVERY_HOURS], nextPreviewAt: settings?.nextPreviewAt ?? null,
        lastPreviewAt: settings?.lastPreviewAt ?? null, lastPreview: settings?.lastPreview ?? null, lastErrorCode: settings?.lastErrorCode ?? null,
      },
      history: runs,
      allowedActions: allowed,
    };
  }

  /** For the connection page: whether to draw the Customers entry at all (null: never negotiated, nothing linked or offered). */
  async brief(c: ConnectConnection) {
    const f = ConnectDirectoryService.facts(c);
    const [links, offers] = await Promise.all([
      this.prisma.connectCustomerLink.count({ where: { connectionId: c.id, tenantId: c.tenantId } }),
      this.prisma.connectDirectoryOffer.count({ where: { connectionId: c.id, tenantId: c.tenantId } }),
    ]);
    if (!f.negotiated && !links && !offers) return null;
    return { negotiated: f.negotiated, canImport: f.canImport, canExport: f.canExport, links, offers };
  }

  // ── option 1: import (preview, then apply) ──────────────────────────────────

  private assertImport(c: ConnectConnection) {
    const f = ConnectDirectoryService.facts(c);
    if (!f.negotiated) throw cerr('directory_unavailable', 'customer-directory/1 was not negotiated with this installation.', 409);
    if (c.state !== 'active') throw cerr('directory_unavailable', 'The connection is not active.', 409);
    if (!f.canImport) throw cerr('directory_unavailable', 'The other installation has not granted customers:discover to this server.', 409);
  }

  /**
   * Fetch the hub's offered customers and compare them with this tenant's
   * links and businesses (the SDK's previewCustomers). Every row starts at
   * Skip. The preview is recorded (counts and a digest only) and bound to
   * this administrator for 30 minutes: only they can apply it.
   */
  async preview(actor: ConnectActor, id: string) {
    const c = await this.owned(actor, id);
    this.assertImport(c);
    const fresh = await this.connect.peerDirectory(c);
    const links = await this.links(this.prisma, c);
    const look = ConnectDirectoryService.lookupOf(links);
    let sdkRows: SdkRow[];
    try {
      sdkRows = (await previewCustomers(this.binding(c, fresh.scopes), { customers: fresh.customers }, look.fn)) as SdkRow[];
    } catch (e) {
      const ce = e as ConnectError;
      // The peer's answer broke the contract (more than 500, duplicates, bad fields) or the token lacked the scope.
      throw cerr(ce.code === 'insufficient_scope' ? 'directory_unavailable' : 'invalid_directory', ce.code === 'insufficient_scope' ? 'The other installation did not grant customers:discover.' : 'The other installation sent a directory that breaks the contract (at most 500 rows, unique ids, plain names). Nothing was changed.', 409);
    }
    const byRemote = new Map<string, LinkInfo>(links.map((l) => [l.remoteId, { id: l.id, customerId: l.customerId, lastLabel: l.lastLabel, authority: l.authority, lastSyncedAt: l.lastSyncedAt, localName: l.localName }]));
    // 0.287 (§294): conflicts are recorded for a person to resolve (never resolved by themselves).
    await this.recordConflicts(c, sdkRows, links);
    const rows = planRows(sdkRows, byRemote, await this.locals(this.prisma, c));
    const counts = planCounts(rows, links.map((l) => l.remoteId));
    const digest = planDigest(c.id, rows);
    const expiresAt = new Date(Date.now() + PREVIEW_TTL_MS);
    const run = await this.run(null, c, 'preview', actor.userId, counts, 'open', { planDigest: digest, expiresAt });
    return { previewId: run.id, expiresAt, counts, rows, missing: links.filter((l) => !rows.some((r) => r.remoteId === l.remoteId)).map((l) => ({ linkId: l.id, remoteId: l.remoteId, customerId: l.customerId, localName: l.localName })) };
  }

  /**
   * Commit reviewed decisions (at most 500): create, link existing, approve a
   * rename, skip. Re-fetches the selection first, then in ONE transaction:
   * locks the connection row and every link of it and the local businesses
   * involved, re-checks the connection (active, negotiated, the scope), claims
   * the administrator's own unexpired preview, and runs the SDK's applyCustomer
   * per decision with the business, the link and the audit row written there.
   * Anything stale rolls the whole batch back.
   */
  async apply(actor: ConnectActor, id: string, previewId: string, decisionsIn: unknown) {
    const c0 = await this.owned(actor, id);
    this.assertImport(c0);
    const checked = checkDecisions(decisionsIn);
    if ('error' in checked) throw cerr('invalid_request', checked.error);
    if (!UUID.test(previewId ?? '')) throw cerr('preview_stale', 'Preview again before applying.', 409);
    const decisions = checked.ok;
    const fresh = await this.connect.peerDirectory(c0);
    try {
      return await this.prisma.$transaction(async (tx) => {
        const c = await this.lockConnection(tx, c0);
        this.assertImport(c);
        const claimed = await tx.connectDirectoryRun.updateMany({
          where: { id: previewId, tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, kind: 'preview', status: 'open', expiresAt: { gt: new Date() } },
          data: { status: 'used' },
        });
        if (claimed.count !== 1) throw cerr('preview_stale', 'That preview is not yours, was used already or expired. Preview again.', 409);
        const binding = this.binding(c, fresh.scopes);
        // The whole fresh answer is validated once (≤500, unique ids, the field rules, the scope) before any decision.
        const { customers } = customerDirectory(binding.negotiated, binding.scopes, fresh.customers);
        const byId = new Map(customers.map((r) => [r.id, r]));
        const links = await this.links(tx, c, true);
        const look = ConnectDirectoryService.lookupOf(links);
        const counts = { created: 0, linked: 0, renamed: 0, skipped: 0, offersWithdrawn: 0 };
        for (const d of decisions) {
          if (d.action === 'skip') { counts.skipped++; continue; }
          const row = byId.get(d.remoteId);
          if (!row) throw cerr('preview_stale', 'A customer is no longer offered by the other installation. Preview again.', 409);
          if (d.action === 'link') await this.lockTarget(tx, c, d.localId!);
          await applyCustomer(binding, { customers: [row] }, look.fn, { action: d.action, review: d.review, local_id: d.localId ?? undefined }, async (action, r, target) => {
            if (action === 'create') {
              const b = await this.businesses.createImported(tx, { tenantId: c.tenantId, name: r.label, actorId: actor.userId, connectionId: c.id });
              await this.insertLink(tx, c, actor, b.id, r.id, r.key, r.label);
              look.byKey.set(r.key, { id: '', customerId: b.id, remoteId: r.id, linkKey: r.key, lastLabel: r.label, authority: 'peer', lastSyncedAt: new Date(), localName: r.label, isArchived: false });
              await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: b.id, op: 'customer_created', meta: { remote_id: r.id, customer_id: b.id } });
              counts.created++;
            } else if (action === 'link') {
              const t = await this.lockTarget(tx, c, target!);
              if (links.some((l) => l.customerId === t.id) || [...look.byKey.values()].some((l) => l.customerId === t.id)) throw cerr('preview_stale', 'That business is already linked on this connection.', 409);
              // The handover: a business offered to the hub stops being offered once the hub names it.
              const w = await tx.connectDirectoryOffer.deleteMany({ where: { connectionId: c.id, customerId: t.id, tenantId: c.tenantId } });
              counts.offersWithdrawn += w.count;
              // Link preserves the existing name (CUSTOMER_DIRECTORY.md): the last synchronized name is the local one.
              await this.insertLink(tx, c, actor, t.id, r.id, r.key, t.name);
              look.byKey.set(r.key, { id: '', customerId: t.id, remoteId: r.id, linkKey: r.key, lastLabel: t.name, authority: 'peer', lastSyncedAt: new Date(), localName: t.name, isArchived: false });
              await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: t.id, op: 'customer_linked', meta: { remote_id: r.id, customer_id: t.id, offer_withdrawn: w.count > 0 } });
              counts.linked++;
            } else if (action === 'rename') {
              const l = look.byKey.get(r.key);
              if (!l || l.customerId !== target) throw cerr('preview_stale', 'The link changed. Preview again.', 409);
              if (l.authority !== 'peer') throw cerr('local_authority', 'This business is named here (approved reverse direction); the other installation\'s rename is not applied.', 409);
              await runSql(tx, `SELECT 1 FROM "Customer" WHERE "id" = $1 AND "tenantId" = $2 FOR UPDATE`, [l.customerId, c.tenantId]);
              const n = await tx.customer.updateMany({ where: { id: l.customerId, tenantId: c.tenantId, name: l.lastLabel }, data: { name: r.label } });
              if (n.count !== 1) throw cerr('preview_stale', 'The business was renamed here meanwhile. Preview again.', 409);
              await tx.connectCustomerLink.updateMany({ where: { linkKey: r.key, tenantId: c.tenantId, connectionId: c.id }, data: { lastLabel: r.label, lastSyncedAt: new Date() } });
              await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'customer_renamed', meta: { remote_id: r.id, customer_id: l.customerId } });
              counts.renamed++;
            } else {
              throw cerr('invalid_request', 'unknown decision');
            }
          });
        }
        // Rows present and linked: their last synchronization is now (nothing else about them changes).
        const present = customers.map((r) => r.id);
        await tx.connectCustomerLink.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, peerInstallation: c.remoteInstallationId ?? '', remoteId: { in: present } }, data: { lastSyncedAt: new Date() } });
        await this.run(tx, c, 'apply', actor.userId, { ...counts, decisions: decisions.length });
        await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'import_applied', meta: { created: counts.created, linked: counts.linked, renamed: counts.renamed, skipped: counts.skipped, offers_withdrawn: counts.offersWithdrawn, decisions: decisions.length } });
        return counts;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted, timeout: 120_000, maxWait: 15_000 });
    } catch (e) {
      throw ConnectDirectoryService.stale(e);
    }
  }

  /** A concurrent insert (unique violation), the SDK's stale review, or a database refusal: 409, nothing written. */
  private static stale(e: unknown): unknown {
    if (e instanceof ConnectError) {
      if (e.code === 'conflict') return cerr('preview_stale', 'Something changed since the preview (another import, an edit, the source). Nothing was written. Preview again.', 409);
      return e;
    }
    const code = (e as { code?: string }).code;
    if (code === 'P2002' || code === 'P2034' || /23505|23514|40001/.test(String((e as Error).message ?? ''))) {
      return cerr('preview_stale', 'Something changed since the preview (another import, an edit, the source). Nothing was written. Preview again.', 409);
    }
    return e;
  }

  /** The connection row, locked FOR UPDATE in this transaction and re-read: revocation and other imports wait or have happened. */
  private async lockConnection(tx: Tx, c: ConnectConnection): Promise<ConnectConnection> {
    await runSql(tx, `SELECT "id" FROM "ConnectConnection" WHERE "id" = $1 AND "tenantId" = $2 FOR UPDATE`, [c.id, c.tenantId]);
    const fresh = await tx.connectConnection.findFirst({ where: { id: c.id, tenantId: c.tenantId } });
    if (!fresh) throw cerr('not_found', 'No such connection', 404);
    if (fresh.remoteInstallationId !== c.remoteInstallationId) throw cerr('preview_stale', 'The connection changed. Preview again.', 409);
    return fresh;
  }

  /** A local business the administrator named: this operator tenant's, not archived, locked. */
  private async lockTarget(tx: Tx, c: ConnectConnection, customerId: string): Promise<{ id: string; name: string }> {
    const { rows } = await runSql(tx, `SELECT "id", "name" FROM "Customer" WHERE "id" = $1 AND "tenantId" = $2 AND "isArchived" = false FOR UPDATE`, [customerId, c.tenantId]);
    if (!rows[0]) throw cerr('invalid_target', 'That business is not one of this tenant\'s.', 400);
    return rows[0] as { id: string; name: string };
  }

  private async insertLink(tx: Tx, c: ConnectConnection, actor: ConnectActor, customerId: string, remoteId: string, key: string, lastLabel: string) {
    await tx.connectCustomerLink.create({ data: {
      id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, customerId, peerInstallation: c.remoteInstallationId ?? '', remoteId, linkKey: key,
      lastLabel: [...lastLabel].slice(0, 200).join(''), createdById: actor.userId,
    } });
  }

  /**
   * Option 5: resolve one conflict (both names changed since the last
   * synchronization), per field: customer-directory/1 carries one, the name.
   * `take_remote` (K3's `source`): take the other installation's name (the hub
   * is the authority). `keep_local`: keep this name and mark it the last
   * synchronized one, so the next preview proposes the source's name as a
   * rename to approve or skip. Making this side the authority is setAuthority.
   *
   * 0.287 (§294): the recorded conflict row is resolved in the same
   * transaction, with the person and the side chosen; a conflict is never
   * resolved by anything else. Re-fetches the source, and refuses (409) if
   * the conflict changed since it was shown (its review digest), so nothing
   * is overwritten on a stale view. Asks no step-up: it changes a local
   * record, like the import's own rename (the owner's map of 2026-12-23).
   */
  async resolve(actor: ConnectActor, id: string, o: { remoteId: string; review: string; resolution: string; field?: string }) {
    const c0 = await this.owned(actor, id);
    this.assertImport(c0);
    const resolution: ConflictResolution | null = resolutionOf(o.resolution);
    if (!resolution || typeof o.remoteId !== 'string' || !/^[0-9a-f]{64}$/.test(o.review ?? '') || (o.field !== undefined && o.field !== 'name')) throw cerr('invalid_request', 'resolution, field, source id and review are required');
    const fresh = await this.connect.peerDirectory(c0);
    try {
      return await this.prisma.$transaction(async (tx) => {
        const c = await this.lockConnection(tx, c0);
        this.assertImport(c);
        const binding = this.binding(c, fresh.scopes);
        const { customers } = customerDirectory(binding.negotiated, binding.scopes, fresh.customers);
        const row = customers.find((r) => r.id === o.remoteId);
        if (!row) throw cerr('preview_stale', 'That customer is no longer offered. Preview again.', 409);
        const look = ConnectDirectoryService.lookupOf(await this.links(tx, c, true));
        const [p] = (await previewCustomers(binding, { customers: [row] }, look.fn)) as SdkRow[];
        if (!p || p.action !== 'conflict' || p.review !== o.review) throw cerr('preview_stale', 'That conflict changed. Preview again.', 409);
        const l = look.byKey.get(p.key)!;
        if (resolution === 'take_remote') {
          if (l.authority !== 'peer') throw cerr('local_authority', 'This business is named here (approved reverse direction).', 409);
          await tx.customer.updateMany({ where: { id: l.customerId, tenantId: c.tenantId }, data: { name: row.label } });
          await tx.connectCustomerLink.updateMany({ where: { linkKey: p.key, tenantId: c.tenantId }, data: { lastLabel: row.label, lastSyncedAt: new Date() } });
        } else {
          await tx.connectCustomerLink.updateMany({ where: { linkKey: p.key, tenantId: c.tenantId }, data: { lastLabel: [...l.localName].slice(0, 200).join('') } });
        }
        const now = new Date();
        const rec = await tx.connectSyncConflict.updateMany({
          where: { connectionId: c.id, tenantId: c.tenantId, remoteId: row.id, field: 'name', status: 'open' },
          data: { status: 'resolved', resolution, resolvedAt: now, resolvedById: actor.userId, review: p.review, lastSeenAt: now },
        });
        if (rec.count === 0) {
          // Resolved from a view that was never recorded (a preview older than 0.287): the decision is recorded all the same.
          await tx.connectSyncConflict.create({ data: {
            id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, customerId: l.customerId, linkId: l.id || null, profile: CONFLICT_PROFILE, field: 'name', remoteId: row.id,
            baseValue: conflictValue(l.lastLabel), localValue: conflictValue(l.localName), remoteValue: conflictValue(row.label), review: p.review,
            status: 'resolved', resolution, resolvedAt: now, resolvedById: actor.userId,
          } });
        }
        await this.run(tx, c, 'resolve', actor.userId, { resolution, field: 'name' });
        await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'conflict_resolved', meta: { remote_id: row.id, customer_id: l.customerId, resolution, field: 'name' } });
        return { resolved: true, resolution, field: 'name' };
      });
    } catch (e) {
      throw ConnectDirectoryService.stale(e);
    }
  }

  /**
   * 0.287 (§294): record what a preview (the administrator's or a scheduled
   * one) saw in conflict, field by field: a new conflict is inserted, one that
   * changed again supersedes its open row, one seen again is touched, and an
   * open one whose row is no longer in conflict is cleared. Names are kept on
   * the row (the console shows both sides) and never in the audit log. Nothing
   * here changes a business, a link or a grant: the default is never to
   * overwrite. A failure to record never fails the preview.
   */
  private async recordConflicts(c: ConnectConnection, rows: SdkRow[], links: Awaited<ReturnType<ConnectDirectoryService['links']>>): Promise<void> {
    try {
      const byRemote = new Map(links.map((l) => [l.remoteId, l]));
      await this.prisma.$transaction(async (tx) => {
        const open = await tx.connectSyncConflict.findMany({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'open' }, select: { id: true, remoteId: true, field: true, review: true } });
        const plan = reconcileConflicts(open, rows.map((r) => ({ remoteId: r.id, state: r.action, review: r.review })));
        const now = new Date();
        if (plan.supersede.length) await tx.connectSyncConflict.updateMany({ where: { id: { in: plan.supersede }, tenantId: c.tenantId, status: 'open' }, data: { status: 'superseded', lastSeenAt: now } });
        if (plan.clear.length) await tx.connectSyncConflict.updateMany({ where: { id: { in: plan.clear }, tenantId: c.tenantId, status: 'open' }, data: { status: 'cleared', lastSeenAt: now } });
        if (plan.touch.length) await tx.connectSyncConflict.updateMany({ where: { id: { in: plan.touch }, tenantId: c.tenantId, status: 'open' }, data: { lastSeenAt: now } });
        for (const r of plan.insert) {
          const l = byRemote.get(r.remoteId);
          const label = rows.find((x) => x.id === r.remoteId)?.label ?? null;
          if (!l) continue;
          await tx.connectSyncConflict.create({ data: {
            id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, customerId: l.customerId, linkId: l.id, profile: CONFLICT_PROFILE, field: 'name', remoteId: r.remoteId,
            baseValue: conflictValue(l.lastLabel), localValue: conflictValue(l.localName), remoteValue: conflictValue(label), review: r.review,
          } });
        }
      });
    } catch (e) {
      this.logger.warn(`directory conflicts not recorded: ${(e as { code?: string }).code ?? (e as Error).name}`);
    }
  }

  // ── option 2: populate the hub (the export selection) ───────────────────────

  /**
   * Replace this connection's export selection (empty by default; at most
   * 500). Each business must be this tenant's, not archived, with a name the
   * contract can carry, and not one the hub itself names on this connection.
   * Making the selection is the exporting administrator's explicit approval
   * (stepped up at the route).
   */
  async setOffers(actor: ConnectActor, id: string, customerIds: unknown) {
    const c0 = await this.owned(actor, id);
    if (!ConnectDirectoryService.facts(c0).canOffer) throw cerr('directory_unavailable', 'customer-directory/1 is not available on this connection now.', 409);
    if (!Array.isArray(customerIds) || customerIds.length > MAX_BATCH || customerIds.some((x) => typeof x !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(x))) {
      throw cerr('invalid_request', `Offer at most ${MAX_BATCH} businesses.`);
    }
    const want = [...new Set(customerIds as string[])];
    return this.prisma.$transaction(async (tx) => {
      const c = await this.lockConnection(tx, c0);
      if (!ConnectDirectoryService.facts(c).canOffer) throw cerr('directory_unavailable', 'customer-directory/1 is not available on this connection now.', 409);
      const rows = want.length ? (await runSql(tx, `SELECT cu."id", cu."name", l."authority" FROM "Customer" cu
        LEFT JOIN "ConnectCustomerLink" l ON l."customerId" = cu."id" AND l."connectionId" = $2
        WHERE cu."tenantId" = $1 AND cu."isArchived" = false AND cu."id" = ANY($3::text[]) FOR UPDATE OF cu`, [c.tenantId, c.id, want])).rows as { id: string; name: string; authority: string | null }[] : [];
      if (rows.length !== want.length) throw cerr('invalid_target', 'A business in the selection is not one of this tenant\'s.', 400);
      const bad = rows.filter((r) => !validLabel(r.name));
      if (bad.length) throw cerr('invalid_label', `${bad.length} selected ${bad.length === 1 ? 'business has a name' : 'businesses have names'} the directory cannot carry (empty, longer than 200 characters, or with control characters). Rename ${bad.length === 1 ? 'it' : 'them'} first.`, 400);
      if (rows.some((r) => r.authority === 'peer')) throw cerr('named_by_peer', 'A selected business takes its name from this installation; it is not offered back to it.', 400);
      const before = await tx.connectDirectoryOffer.findMany({ where: { connectionId: c.id, tenantId: c.tenantId }, select: { customerId: true } });
      const had = new Set(before.map((b) => b.customerId));
      const removed = [...had].filter((x) => !want.includes(x));
      const added = want.filter((x) => !had.has(x));
      if (removed.length) await tx.connectDirectoryOffer.deleteMany({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: { in: removed } } });
      for (const cid of added) await tx.connectDirectoryOffer.create({ data: { connectionId: c.id, customerId: cid, tenantId: c.tenantId, createdById: actor.userId } });
      const counts = { offered: want.length, added: added.length, removed: removed.length };
      await this.run(tx, c, 'offer', actor.userId, counts);
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'offer_changed', meta: { offered: counts.offered, added: counts.added, removed: counts.removed } });
      return counts;
    });
  }

  /**
   * GET {api_base}/customer-directory for one authenticated peer (the inbound
   * service has already run the source gate, the DPoP-bound token and the
   * live connection checks). The intersection, read now, of this connection's
   * explicit selection and the operator's current businesses (not archived,
   * not disabled), never a business the peer itself names here; the SDK's
   * customerDirectory refuses without the negotiated version and the live
   * scope (403), and refuses an invalid or oversized selection (400): never
   * truncated, never unfiltered.
   */
  async exportFor(c: ConnectConnection, scopes: string[]) {
    if (c.state !== 'active') throw cerr('invalid_token', 'connection is not active', 401);
    const neg = (c.negotiatedExtensions ?? {}) as Record<string, number>;
    if (neg[EXT_CUSTOMER_DIRECTORY] !== 1 || !scopes.includes('customers:discover')) throw cerr('insufficient_scope', 'customer directory unavailable', 403);
    const { rows } = await runSql(this.prisma, `SELECT cu."id", cu."name" AS "label" FROM "ConnectDirectoryOffer" o
      JOIN "Customer" cu ON cu."id" = o."customerId" AND cu."tenantId" = o."tenantId" AND cu."isArchived" = false AND cu."isActive" = true
      WHERE o."connectionId" = $1 AND o."tenantId" = $2
        AND NOT EXISTS (SELECT 1 FROM "ConnectCustomerLink" l WHERE l."connectionId" = o."connectionId" AND l."customerId" = o."customerId" AND l."authority" = 'peer')
      ORDER BY cu."id" LIMIT $3`, [c.id, c.tenantId, MAX_BATCH + 1]);
    const out = customerDirectory(neg, scopes, rows.map((r) => ({ id: r.id, label: r.label })));
    await this.entry(null, { tenantId: c.tenantId, connectionId: c.id, op: 'directory_served', meta: { count: out.customers.length } }).catch(() => undefined);
    return out;
  }

  // ── option 6: ongoing synchronization ───────────────────────────────────────

  /**
   * One link's name authority: `peer` (the hub; the default) or `local` (this
   * server names it: the approved reverse direction). Local authority offers
   * the business on this connection so the hub can read the name; peer
   * authority withdraws that offer. Stepped up at the route; audited.
   */
  async setAuthority(actor: ConnectActor, id: string, linkId: string, authority: unknown) {
    const c0 = await this.owned(actor, id);
    if (!['active', 'suspended'].includes(c0.state)) throw cerr('directory_unavailable', 'The connection is not active or paused.', 409);
    if (authority !== 'peer' && authority !== 'local') throw cerr('invalid_request', 'authority is peer or local');
    if (!UUID.test(linkId ?? '')) throw cerr('not_found', 'No such link', 404);
    return this.prisma.$transaction(async (tx) => {
      const c = await this.lockConnection(tx, c0);
      const [l] = (await runSql(tx, `SELECT l."id", l."customerId", l."authority", cu."name" FROM "ConnectCustomerLink" l JOIN "Customer" cu ON cu."id" = l."customerId"
        WHERE l."id" = $1 AND l."connectionId" = $2 AND l."tenantId" = $3 FOR UPDATE OF l`, [linkId, c.id, c.tenantId])).rows as { id: string; customerId: string; authority: string; name: string }[];
      if (!l) throw cerr('not_found', 'No such link', 404);
      if (l.authority === authority) return { authority, changed: false };
      if (authority === 'local') {
        if (!validLabel(l.name)) throw cerr('invalid_label', 'This business\'s name cannot be carried by the directory; rename it first.', 400);
        const n = await tx.connectDirectoryOffer.count({ where: { connectionId: c.id, tenantId: c.tenantId } });
        if (n >= MAX_BATCH) throw cerr('invalid_request', `This connection already offers ${MAX_BATCH} businesses.`);
        await tx.connectCustomerLink.update({ where: { id: l.id }, data: { authority, authorityById: actor.userId, authorityAt: new Date() } });
        await tx.connectDirectoryOffer.upsert({ where: { connectionId_customerId: { connectionId: c.id, customerId: l.customerId } }, create: { connectionId: c.id, customerId: l.customerId, tenantId: c.tenantId, createdById: actor.userId }, update: {} });
      } else {
        await tx.connectDirectoryOffer.deleteMany({ where: { connectionId: c.id, customerId: l.customerId, tenantId: c.tenantId } });
        await tx.connectCustomerLink.update({ where: { id: l.id }, data: { authority, authorityById: actor.userId, authorityAt: new Date() } });
      }
      await this.run(tx, c, 'authority', actor.userId, { authority });
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'authority_changed', meta: { link_id: l.id, customer_id: l.customerId, authority } });
      return { authority, changed: true };
    });
  }

  /**
   * Unlink: the link goes, the business and its history stay, and the
   * business's tenant grant on this connection (if any) is revoked in the same
   * transaction (it only removes access). The offer, if this side named it,
   * goes too. Nothing is sent to the other installation.
   */
  async unlink(actor: ConnectActor, id: string, linkId: string) {
    const c0 = await this.owned(actor, id);
    if (!UUID.test(linkId ?? '')) throw cerr('not_found', 'No such link', 404);
    return this.prisma.$transaction(async (tx) => {
      const c = await this.lockConnection(tx, c0);
      const l = await tx.connectCustomerLink.findFirst({ where: { id: linkId, connectionId: c.id, tenantId: c.tenantId } });
      if (!l) throw cerr('not_found', 'No such link', 404);
      const g = await tx.connectTenantGrant.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: l.customerId, status: 'active' }, data: { status: 'revoked', revokedAt: new Date() } });
      const o = l.authority === 'local' ? await tx.connectDirectoryOffer.deleteMany({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: l.customerId } }) : { count: 0 };
      await tx.connectCustomerLink.delete({ where: { id: l.id } });
      const counts = { grantsRevoked: g.count, offersWithdrawn: o.count };
      await this.run(tx, c, 'unlink', actor.userId, counts);
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'unlinked', meta: { link_id: l.id, remote_id: l.remoteId, customer_id: l.customerId, grants_revoked: counts.grantsRevoked, offers_withdrawn: counts.offersWithdrawn } });
      return counts;
    });
  }

  /**
   * Operational access for one linked business (a separate approval from the
   * import, stepped up at the route): the tenant grant the sync engine reads,
   * with the event types the administrator chose among the routes this
   * connection can use now. Inbound needs `events:publish` granted to the peer
   * here; outbound needs it granted to this server there. The grant's remote
   * tenant is the link's remote id and its local reference the business id;
   * the database refuses an active grant without the link.
   */
  async setGrant(actor: ConnectActor, id: string, linkId: string, o: { inboundEvents?: unknown; outboundEvents?: unknown }) {
    const c0 = await this.owned(actor, id);
    if (c0.state !== 'active') throw cerr('directory_unavailable', 'The connection is not active.', 409);
    if (!UUID.test(linkId ?? '')) throw cerr('not_found', 'No such link', 404);
    const list = (v: unknown) => (Array.isArray(v) && v.length <= 32 && v.every((x) => typeof x === 'string') ? [...new Set(v as string[])].sort() : null);
    const inbound = list(o.inboundEvents ?? []);
    const outbound = list(o.outboundEvents ?? []);
    if (!inbound || !outbound || inbound.length + outbound.length === 0) throw cerr('invalid_request', 'Choose at least one event type.');
    return this.prisma.$transaction(async (tx) => {
      const c = await this.lockConnection(tx, c0);
      if (c.state !== 'active') throw cerr('directory_unavailable', 'The connection is not active.', 409);
      const routes = usableRoutes(c.remoteAppType, c.negotiatedExtensions);
      const badIn = inbound.filter((t) => !routes.some((r) => r.direction === 'in' && r.type === t));
      const badOut = outbound.filter((t) => !routes.some((r) => r.direction === 'out' && r.type === t));
      if (badIn.length || badOut.length) throw cerr('route_not_negotiated', `Not usable on this connection: ${[...badIn, ...badOut].join(', ')}`, 400);
      if (inbound.length && !c.inboundScopes.includes('events:publish')) throw cerr('scope_not_granted', 'Grant events:publish to the other installation (Permissions) before it may send events here.', 400);
      if (outbound.length && !c.outboundScopes.includes('events:publish')) throw cerr('scope_not_granted', 'The other installation has not granted events:publish to this server.', 400);
      const l = await tx.connectCustomerLink.findFirst({ where: { id: linkId, connectionId: c.id, tenantId: c.tenantId } });
      if (!l) throw cerr('not_found', 'No such link', 404);
      await runSql(tx, `SELECT 1 FROM "ConnectCustomerLink" WHERE "id" = $1 FOR UPDATE`, [l.id]);
      const existing = await tx.connectTenantGrant.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: l.customerId } });
      if (existing) {
        await tx.connectTenantGrant.update({ where: { id: existing.id }, data: { remoteTenant: l.remoteId, localRef: l.customerId, inboundEvents: inbound, outboundEvents: outbound, status: 'active', revokedAt: null } });
      } else {
        await tx.connectTenantGrant.create({ data: { id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, customerId: l.customerId, localRef: l.customerId, remoteTenant: l.remoteId, inboundEvents: inbound, outboundEvents: outbound, createdById: actor.userId } });
      }
      await this.run(tx, c, 'grant', actor.userId, { inbound: inbound.length, outbound: outbound.length });
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'grant_approved', meta: { link_id: l.id, customer_id: l.customerId, inbound_events: inbound, outbound_events: outbound } });
      return { inboundEvents: inbound, outboundEvents: outbound };
    });
  }

  /** Revoke one business's operational access on this connection (only removes; no step-up). */
  async revokeGrant(actor: ConnectActor, id: string, linkId: string) {
    const c = await this.owned(actor, id);
    if (!UUID.test(linkId ?? '')) throw cerr('not_found', 'No such link', 404);
    return this.prisma.$transaction(async (tx) => {
      const l = await tx.connectCustomerLink.findFirst({ where: { id: linkId, connectionId: c.id, tenantId: c.tenantId } });
      if (!l) throw cerr('not_found', 'No such link', 404);
      const n = await tx.connectTenantGrant.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: l.customerId, status: 'active' }, data: { status: 'revoked', revokedAt: new Date() } });
      if (n.count !== 1) throw cerr('not_found', 'This business has no operational access on this connection.', 404);
      await this.run(tx, c, 'grant_revoked', actor.userId, {});
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, customerId: l.customerId, op: 'grant_revoked', meta: { link_id: l.id, customer_id: l.customerId } });
      return { revoked: true };
    });
  }

  /**
   * Permissions: what the other installation may do here, changed after
   * pairing, within what it asked for and this host offers (the same review
   * as approval). Withdrawing is effective on its next call (every call
   * re-reads the granted scopes). Stepped up at the route; audited.
   */
  async setPermissions(actor: ConnectActor, id: string, scopes: unknown) {
    const c0 = await this.owned(actor, id);
    if (!['active', 'suspended'].includes(c0.state)) throw cerr('action_not_allowed', 'Permissions change on an active or paused connection only.', 409);
    if (!Array.isArray(scopes) || scopes.length > 32 || scopes.some((s) => typeof s !== 'string')) throw cerr('invalid_request', 'scopes');
    const want = [...new Set(scopes as string[])].sort();
    return this.prisma.$transaction(async (tx) => {
      const c = await this.lockConnection(tx, c0);
      const review = reviewRequestedScopes(OUR_SCOPES, c.peerRequestedScopes);
      const bad = want.filter((s) => !review.grantable.some((g) => g.scope === s));
      if (bad.length) throw cerr('invalid_scope', `Not grantable: ${bad.join(', ')}`);
      const before = [...c.inboundScopes].sort();
      await tx.connectConnection.update({ where: { id: c.id }, data: { inboundScopes: want, version: { increment: 1 } } });
      await this.run(tx, c, 'permissions', actor.userId, { granted: want.length });
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'permissions_changed', meta: { before, after: want } });
      return { inboundScopes: want };
    });
  }

  /** Scheduled previews: off, or every 6, 12, 24 or 168 hours. They only count; nothing is applied. */
  async setSettings(actor: ConnectActor, id: string, everyHours: unknown) {
    const c = await this.owned(actor, id);
    this.assertImport(c);
    if (!PREVIEW_EVERY_HOURS.includes(everyHours as (typeof PREVIEW_EVERY_HOURS)[number])) throw cerr('invalid_request', `previewEveryHours is one of ${PREVIEW_EVERY_HOURS.join(', ')}`);
    const h = everyHours as number;
    const next = nextPreviewAt(h, new Date(), timeScale());
    return this.prisma.$transaction(async (tx) => {
      await tx.connectDirectorySettings.upsert({
        where: { connectionId: c.id },
        create: { connectionId: c.id, tenantId: c.tenantId, previewEveryHours: h, nextPreviewAt: next, updatedById: actor.userId },
        update: { previewEveryHours: h, nextPreviewAt: next, updatedById: actor.userId, updatedAt: new Date() },
      });
      await this.run(tx, c, 'settings', actor.userId, { previewEveryHours: h });
      await this.entry(tx, { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'preview_settings_changed', meta: { every_hours: h } });
      return { previewEveryHours: h, nextPreviewAt: next };
    });
  }

  // ── the scheduled preview job ───────────────────────────────────────────────

  /** Runs with the sync worker's switch (CONNECT_SYNC_SWEEP=off stops it; tests only). Every API process may run it; a due preview is claimed by compare-and-set. */
  start(): void {
    if (!sweepEnabled() || !connectEnabled()) return;
    this.timer = setInterval(() => { void this.tick(); }, Math.max(1000, 60_000 * timeScale()));
    this.timer.unref();
  }

  onModuleDestroy(): void { if (this.timer) clearInterval(this.timer); }

  async tick(): Promise<number> {
    if (this.running || !connectEnabled()) return 0;
    this.running = true;
    let n = 0;
    try {
      const due = await this.prisma.connectDirectorySettings.findMany({ where: { previewEveryHours: { gt: 0 }, nextPreviewAt: { lte: new Date() } }, take: 50 });
      for (const s of due) {
        const next = nextPreviewAt(s.previewEveryHours, new Date(), timeScale());
        const claimed = await this.prisma.connectDirectorySettings.updateMany({ where: { connectionId: s.connectionId, nextPreviewAt: s.nextPreviewAt }, data: { nextPreviewAt: next } });
        if (claimed.count !== 1) continue;
        const c = await this.prisma.connectConnection.findFirst({ where: { id: s.connectionId, tenantId: s.tenantId } });
        if (!c) continue;
        // 0.287 (§294): nothing is read from the other installation while the kill switch is engaged; the next due time stands.
        if (await this.connect.kill.engaged(c.tenantId)) continue;
        try {
          this.assertImport(c);
          const fresh = await this.connect.peerDirectory(c);
          const links = await this.links(this.prisma, c);
          const rows = (await previewCustomers(this.binding(c, fresh.scopes), { customers: fresh.customers }, ConnectDirectoryService.lookupOf(links).fn)) as SdkRow[];
          await this.recordConflicts(c, rows, links);
          const counts = planCounts(rows.map((r) => ({ remoteId: r.id, state: r.action })), links.map((l) => l.remoteId));
          await this.prisma.$transaction(async (tx) => {
            await tx.connectDirectorySettings.update({ where: { connectionId: c.id }, data: { lastPreviewAt: new Date(), lastPreview: json(counts), lastErrorCode: null } });
            await this.run(tx, c, 'scheduled', null, counts);
          });
          n++;
        } catch (e) {
          const code = ((e as ConnectError).code ?? 'error').slice(0, 64);
          await this.prisma.connectDirectorySettings.update({ where: { connectionId: c.id }, data: { lastPreviewAt: new Date(), lastErrorCode: code } }).catch(() => undefined);
          await this.run(null, c, 'scheduled', null, { error_code: code }, 'failed').catch(() => undefined);
        }
      }
    } catch (e) {
      this.logger.warn(`directory previews: ${(e as Error).name}`);
    } finally { this.running = false; }
    return n;
  }

  /** For the unit suite and the console: the plan rows' shape is the policy's. */
  static readonly rowsOf = planRows as (rows: SdkRow[], links: Map<string, LinkInfo>, locals: LocalBusiness[]) => PlanRow[];
}

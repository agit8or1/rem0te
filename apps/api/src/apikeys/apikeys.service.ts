import { Injectable, NotFoundException, BadRequestException } from '@nestjs/common';
import { randomBytes } from 'crypto';
import { PrismaService } from '../prisma/prisma.service';
import { isOwnerRole } from '../rbac/capabilities';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { assertFresh } from '../security-controls/review';
import { apiKeyHash } from './bearer';
import { credentialScopesOf, keyScopeWarning } from './integration-key-scopes';
import { clientSt0rChannels } from './clientst0r-channels';

// Known scopes exposed via the public API. Keys can be minted with any
// subset; the guard enforces the required scope per route.
// `computers:write`, `sessions:read` and `audit:read` are reserved (0.121): no
// route requires them, so they grant nothing. They stay: keys already hold
// them and a key's scopes can never be edited, so the list keeps naming what
// existing keys carry; the OpenAPI document and PUBLIC-API.md say reserved.
export const API_SCOPES = [
  'companies:read',   'companies:write',
  'users:read',       'users:write',
  'computers:read',   'computers:write',
  'sessions:read',
  'enrollment:write',
  'audit:read',
  // 0.130 (in.security-api, §122): the security read routes under pub/v1/security.
  // Read only. No existing key holds it: keys are immutable, so a key gets it
  // only when it is created with it.
  'security:read',
  // 0.149 (§141): the only two security routes that are not reads, each its own
  // scope. security:reassess asks one device to re-run its read-only security
  // checks; security:remediation:request records that a PSA asks for a fix,
  // which a person may act on. Neither creates a plan or runs anything else.
  // Like security:read, a key gets them only when it is created with them.
  'security:reassess',
  'security:remediation:request',
] as const;
export type ApiScope = typeof API_SCOPES[number];

// Key format: rk_<48-hex>. `rk_` prefix makes it easy to grep for leaked
// keys in logs / git history. First 12 chars are stored as `keyPrefix` for
// display; the full key is only ever returned to the operator ONCE (at
// creation) — server-side we keep a SHA-256 hash.
function generateKey(): { raw: string; prefix: string; hash: string } {
  const rand = randomBytes(24).toString('hex'); // 48 hex chars, ~192 bits
  const raw = `rk_${rand}`;
  const prefix = raw.slice(0, 12); // rk_xxxxxxxx
  const hash = apiKeyHash(raw);
  return { raw, prefix, hash };
}

@Injectable()
export class ApiKeysService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  async list(actor: ActorContext, businessId?: string) {
    const scope = this.acl.resolveScope(actor, businessId);
    const keys = await this.prisma.apiKey.findMany({
      where: { ...(scope ? { customerId: scope } : {}) },
      select: {
        id: true, name: true, keyPrefix: true, scopes: true,
        lastUsedAt: true, expiresAt: true, revokedAt: true, createdAt: true, customerId: true,
      },
      orderBy: { createdAt: 'desc' },
    });
    // 0.288 (sec.integration-key-scopes, §295): a live key that can answer a
    // credential, in a business mapped to ClientSt0r, carries a warning. The
    // mapping is read from this server's own rows (decided here, never in
    // the browser); a business with no mapping gets no warning at all.
    const risky = [...new Set(keys.filter((k) => credentialScopesOf(k.scopes).length && k.customerId).map((k) => k.customerId as string))];
    const channels = await clientSt0rChannels(this.prisma, risky);
    const now = Date.now();
    return keys.map(({ customerId, ...k }) => ({
      ...k,
      integrationScopeWarning: customerId ? keyScopeWarning(k, channels.get(customerId) ?? [], now) : null,
    }));
  }

  /**
   * `freshMethod` is the caller's step-up method, or null.
   *
   * Creating ANY key needs a fresh re-authentication (0.34). A key is
   * long-lived Business Owner access to its business with nobody present: it
   * survives the session that made it, a password change and a sign-out, so
   * a stolen or unattended session that could mint one would keep its access
   * long after the session was revoked. 0.33 asked only for keys carrying
   * `enrollment:write`; every scope is worth stealing.
   *
   * Scope is decided first (another business is a 403, a missing one a 404)
   * and the request is validated, so nobody is asked to re-authenticate for
   * something that would be refused anyway; nothing is written before the
   * check. Keys are immutable after this: there is no route that widens a
   * key's scopes or restores a revoked key (§ 34 checks both), so creation
   * is the only way to get a key's access. Revoking never needs a step-up.
   */
  async create(actor: ActorContext, dto: { name: string; scopes: string[]; expiresInDays?: number; businessId?: string }, freshMethod: string | null) {
    // A key always belongs to exactly one business — no key is ever minted
    // with platform-wide reach.
    const businessId = this.acl.requireScope(actor, dto.businessId);
    const business = await this.prisma.customer.findUnique({
      where: { id: businessId }, select: { id: true, tenantId: true },
    });
    if (!business) throw new NotFoundException('Business not found');

    if (!dto.name || dto.name.length < 1) throw new BadRequestException('name required');
    const validScopes = dto.scopes.filter((s) => (API_SCOPES as readonly string[]).includes(s));
    if (validScopes.length === 0) throw new BadRequestException('at least one valid scope required');
    assertFresh(freshMethod, {
      action: 'apikey.create',
      message: 'Confirm it is you to create an API key: a key keeps working after you sign out.',
    });

    const { raw, prefix, hash } = generateKey();
    const expiresAt = dto.expiresInDays && dto.expiresInDays > 0
      ? new Date(Date.now() + dto.expiresInDays * 86400_000)
      : null;

    const record = await this.prisma.apiKey.create({
      data: {
        tenantId: business.tenantId,
        customerId: businessId,
        createdById: actor.userId,
        name: dto.name.trim(),
        keyHash: hash, keyPrefix: prefix,
        scopes: validScopes,
        expiresAt,
      },
      select: { id: true, name: true, keyPrefix: true, scopes: true, expiresAt: true, createdAt: true },
    });

    // 0.176 (sec.audit-release-apikey, §155): written before the key leaves.
    // A failed record withholds the key and removes its row (logOrFail), as
    // for every other credential release since 0.164.
    await this.audit.logOrFail({
      tenantId: business.tenantId, customerId: businessId,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'API_KEY_CREATED',
      resource: 'api_key', resourceId: record.id,
      meta: { name: record.name, scopes: validScopes, expiresAt: record.expiresAt, stepUpMethod: freshMethod },
    }).catch(async (e) => {
      await this.prisma.apiKey.deleteMany({ where: { id: record.id } }).catch(() => undefined);
      throw e;
    });

    // raw key returned ONCE — operator must save it
    return { ...record, key: raw };
  }

  async revoke(actor: ActorContext, id: string) {
    const scope = this.acl.resolveScope(actor);
    const row = await this.prisma.apiKey.findFirst({
      where: { id, ...(scope ? { customerId: scope } : {}) },
    });
    if (!row) throw new NotFoundException('API key not found');
    if (row.revokedAt) return { success: true, alreadyRevoked: true };
    await this.prisma.apiKey.update({ where: { id }, data: { revokedAt: new Date() } });
    await this.audit.log({
      tenantId: row.tenantId, customerId: row.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'API_KEY_REVOKED',
      resource: 'api_key', resourceId: id,
      meta: { name: row.name },
    });
    return { success: true };
  }

  /**
   * Auth-guard entrypoint: resolve a raw `rk_...` header to its business and
   * scopes.
   *
   * A key with no business is refused outright — that combination only exists
   * on keys predating business scoping, and resolving it to "everything"
   * would be exactly the cross-business hole this model exists to close.
   */
  async resolveBearer(rawKey: string) {
    if (!rawKey?.startsWith('rk_')) return null;
    const hash = apiKeyHash(rawKey);
    const row = await this.prisma.apiKey.findUnique({
      where: { keyHash: hash },
      include: {
        customer: { select: { id: true, isActive: true, isArchived: true } },
        tenant: { select: { isActive: true } },
      },
    });
    if (!row) return null;
    if (row.revokedAt) return null;
    if (row.expiresAt && row.expiresAt < new Date()) return null;
    if (!row.customerId || !row.customer) return null;
    if (!row.customer.isActive || row.customer.isArchived) return null;
    // 0.325.2 (§152): a disabled platform container refuses its keys at once,
    // as it refuses its people's sessions (jwt.strategy). A key used to keep
    // working there while its business row stayed active.
    if (!row.tenant?.isActive) return null;

    // A key acts as a Business Owner, so it is only as good as the person
    // who made it still being one. It used to outlive its creator being
    // suspended, removed from the business or demoted, which left a former
    // owner holding owner rights through a key nobody remembered.
    const creator = await this.prisma.user.findUnique({
      where: { id: row.createdById },
      select: {
        status: true, isPlatformAdmin: true,
        memberships: {
          where: { customerId: row.customerId, isActive: true },
          select: { role: { select: { type: true } } },
        },
      },
    });
    if (!creator || creator.status !== 'ACTIVE') return null;
    if (!creator.isPlatformAdmin && !creator.memberships.some((m) => isOwnerRole(m.role.type))) return null;

    // Best-effort touch — a background job could batch these to avoid a
    // write on every request, but volume is expected to be low.
    this.prisma.apiKey.update({ where: { id: row.id }, data: { lastUsedAt: new Date() } })
      .catch(() => {});

    return {
      id: row.id,
      tenantId: row.tenantId,
      businessId: row.customerId,
      scopes: row.scopes,
      createdById: row.createdById,
    };
  }
}

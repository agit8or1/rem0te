import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { SecurityComplianceService } from './security-compliance.service';
import { SecurityExceptionsService } from './security-exceptions.service';
import {
  CAP_MIN, DEFAULT_SCORE_WEIGHTS, DEFAULT_WEIGHTS_DIGEST, WEIGHT_CATEGORIES, WEIGHT_MAX, WEIGHT_MIN, WEIGHT_SUM,
  isDefaultWeights, parseWeights, storedWeights, weightsDigest, type ScoreWeights,
} from './score-weights';
import { CRITICAL_CAP } from './scores';

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** Revisions listed with the weights in force. */
export const WEIGHTS_HISTORY = 20;

/** The weights a customer's scores are computed with now. `revision` null: Rem0te's defaults, never set. */
export interface WeightsInForce {
  weights: ScoreWeights;
  digest: string;
  revision: number | null;
  setAt: Date | null;
}

const DEFAULTS: WeightsInForce = { weights: DEFAULT_SCORE_WEIGHTS, digest: DEFAULT_WEIGHTS_DIGEST, revision: null, setAt: null };

/**
 * A customer's Security Posture Score weights (0.141, sec.score-weights,
 * §133; docs/security-scores.md). The only writer of SecurityScoreWeights.
 *
 *   view   GET  security/score-weights — security:view, through the Center's
 *               own scope() (the business; another business is a 404).
 *   set    PUT  security/score-weights — in order: security:configure; the
 *               business (another business's is a 404); whole-customer reach
 *               (SCOPE_TOO_WIDE: the weights change every device's score);
 *               score-weights.ts parseWeights (or `default: true`); the
 *               revision the person read (WEIGHTS_CHANGED otherwise); the
 *               same weights again is WEIGHTS_UNCHANGED; assertFresh naming
 *               `security.weights`; logOrFail
 *               (SECURITY_SCORE_WEIGHTS_CHANGED: ids, the revision, the
 *               digests before and after and the numbers — closed values,
 *               never text); then the one insert of the next revision.
 *
 * A revision is never edited (0130's trigger): the newest one is in force,
 * and putting the defaults back is a revision too. Every daily score row
 * names the digest it was computed with, so history is never recomputed.
 */
@Injectable()
export class SecurityScoreWeightsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly center: SecurityComplianceService,
    private readonly exceptions: SecurityExceptionsService,
  ) {}

  // ── In force ──────────────────────────────────────────────────────────────

  /** The weights in force for each customer: its newest revision, or the defaults. A stored row that does not parse is refused, never defaulted. */
  async inForceMany(customerIds: readonly string[]): Promise<Map<string, WeightsInForce>> {
    const ids = [...new Set(customerIds.filter(Boolean))];
    const out = new Map<string, WeightsInForce>();
    if (!ids.length) return out;
    const rows = await this.prisma.securityScoreWeights.findMany({
      where: { customerId: { in: ids } },
      orderBy: [{ customerId: 'asc' }, { revision: 'desc' }], distinct: ['customerId'],
      select: { customerId: true, revision: true, categories: true, criticalCap: true, digest: true, createdAt: true },
    });
    for (const r of rows) {
      const w = storedWeights(r);
      if (!w || weightsDigest(w) !== r.digest) throw new ConflictException({ code: 'WEIGHTS_UNREADABLE', message: 'This customer\'s stored score weights could not be read.' });
      out.set(r.customerId, { weights: w, digest: r.digest, revision: r.revision, setAt: r.createdAt });
    }
    for (const id of ids) if (!out.has(id)) out.set(id, DEFAULTS);
    return out;
  }

  async inForce(customerId: string | null): Promise<WeightsInForce> {
    if (!customerId) return DEFAULTS;
    return (await this.inForceMany([customerId])).get(customerId) ?? DEFAULTS;
  }

  /** What a digest stands for, for a history row: Rem0te's defaults, a revision of this customer's, or not known here. */
  async describeDigests(customerId: string, digests: readonly (string | null)[]): Promise<Map<string, { revision: number | null; isDefault: boolean }>> {
    const want = [...new Set(digests.filter((d): d is string => !!d && d !== DEFAULT_WEIGHTS_DIGEST))];
    const out = new Map<string, { revision: number | null; isDefault: boolean }>([[DEFAULT_WEIGHTS_DIGEST, { revision: null, isDefault: true }]]);
    if (!want.length) return out;
    const rows = await this.prisma.securityScoreWeights.findMany({ where: { customerId, digest: { in: want } }, orderBy: { revision: 'desc' }, select: { digest: true, revision: true } });
    for (const r of rows) if (!out.has(r.digest)) out.set(r.digest, { revision: r.revision, isDefault: false });
    return out;
  }

  static viewOf(w: WeightsInForce) {
    return {
      source: w.revision === null ? 'default' as const : 'customer' as const,
      revision: w.revision,
      digest: w.digest,
      isDefault: isDefaultWeights(w.weights),
      categories: { ...w.weights.categories },
      criticalCap: w.weights.criticalCap,
      setAt: w.setAt ? w.setAt.toISOString() : null,
    };
  }

  // ── Read ──────────────────────────────────────────────────────────────────

  /** One customer's weights, its last revisions and the rules a form needs. security:view, through the Center's scope(). */
  async view(actor: ActorContext, q: Record<string, unknown>) {
    const customerId = typeof q.customerId === 'string' && q.customerId.trim() ? q.customerId.trim() : null;
    if (customerId !== null && !ID_RE.test(customerId)) throw new BadRequestException({ code: 'BAD_ID', message: 'customerId is not an id.' });
    const s = await this.center.scope(actor, { customerId, siteId: null });
    if (!s.customer) throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'Pick a customer: score weights are set per customer.' });
    const current = await this.inForce(s.customer.id);
    const history = await this.prisma.securityScoreWeights.findMany({
      where: { customerId: s.customer.id }, orderBy: { revision: 'desc' }, take: WEIGHTS_HISTORY,
      select: { revision: true, digest: true, criticalCap: true, categories: true, createdAt: true },
    });
    return {
      customer: s.customer,
      current: SecurityScoreWeightsService.viewOf(current),
      defaults: SecurityScoreWeightsService.viewOf(DEFAULTS),
      rules: { categories: WEIGHT_CATEGORIES, min: WEIGHT_MIN, max: WEIGHT_MAX, sum: WEIGHT_SUM, capMin: CAP_MIN, capMax: CRITICAL_CAP },
      history: history.map((h) => ({ revision: h.revision, digest: h.digest, isDefault: h.digest === DEFAULT_WEIGHTS_DIGEST, criticalCap: h.criticalCap, categories: h.categories, setAt: h.createdAt.toISOString() })),
      canConfigure: this.mayConfigure(actor, s.customer.id),
    };
  }

  /** Whether this person may change `customerId`'s weights: security:configure over every device of the customer. */
  mayConfigure(actor: ActorContext, customerId: string): boolean {
    return (actor.isPlatformAdmin || (actor.capabilities as string[]).includes(CAP.SECURITY_CONFIGURE)) && this.exceptions.mayWiden(actor, customerId);
  }

  // ── Write ─────────────────────────────────────────────────────────────────

  async set(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = (raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}) as Record<string, unknown>;
    const named = typeof body.customerId === 'string' && body.customerId.trim() ? body.customerId.trim() : null;
    if (named !== null && !ID_RE.test(named)) throw new NotFoundException('Customer not found');
    // Another business, named by anyone but a Platform Admin, is a 404: the id tells the caller nothing.
    if (!actor.isPlatformAdmin && named && named !== (actor.technician?.businessId ?? actor.businessId)) throw new NotFoundException('Customer not found');
    const customerId = actor.isPlatformAdmin ? named : this.acl.requireScope(actor, null);
    if (!customerId) throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'Pick a customer: score weights are set per customer.' });
    const customer = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } });
    if (!customer) throw new NotFoundException('Customer not found');
    if (!this.exceptions.mayWiden(actor, customer.id)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Score weights change every device of the customer, so changing them needs access to every device of the customer.' });
    }

    // Validation: exactly the closed list, or the defaults back.
    let weights: ScoreWeights;
    if (body.default === true) {
      if ('categories' in body || 'criticalCap' in body) throw new BadRequestException({ code: 'BAD_WEIGHTS', message: 'Either the defaults or your own weights, not both.' });
      weights = { categories: { ...DEFAULT_SCORE_WEIGHTS.categories }, criticalCap: DEFAULT_SCORE_WEIGHTS.criticalCap };
    } else {
      const p = parseWeights({ categories: body.categories, criticalCap: body.criticalCap });
      if (!p.ok) throw new BadRequestException({ code: p.code, message: p.message });
      weights = p.weights;
    }
    const expected = body.expectedRevision;
    if (typeof expected !== 'number' || !Number.isInteger(expected) || expected < 0) {
      throw new BadRequestException({ code: 'BAD_REVISION', message: 'expectedRevision is the revision you read (0 when the defaults were in force).' });
    }
    const current = await this.inForce(customer.id);
    if ((current.revision ?? 0) !== expected) {
      throw new ConflictException({ code: 'WEIGHTS_CHANGED', message: 'Someone changed these weights since you read them. Reload and try again.' });
    }
    const digest = weightsDigest(weights);
    if (digest === current.digest) throw new ConflictException({ code: 'WEIGHTS_UNCHANGED', message: 'These are the weights already in force.' });

    assertFresh(freshMethod, { action: 'security.weights', message: 'Score weights change how every device of this customer is scored. Confirm it is you.' });

    const revision = (current.revision ?? 0) + 1;
    const id = randomBytes(16).toString('hex');
    await this.audit.logOrFail({
      action: 'SECURITY_SCORE_WEIGHTS_CHANGED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: customer.tenantId, customerId: customer.id,
      resource: 'security_score_weights', resourceId: id,
      meta: {
        weightsId: id, revision, beforeDigest: current.digest, afterDigest: digest, isDefault: digest === DEFAULT_WEIGHTS_DIGEST,
        categories: { ...weights.categories }, criticalCap: weights.criticalCap,
        viaTechnicianAssignment: !!actor.technician,
      },
    });
    try {
      const row = await this.prisma.securityScoreWeights.create({
        data: { id, tenantId: customer.tenantId, customerId: customer.id, revision, categories: weights.categories, criticalCap: weights.criticalCap, digest, createdById: actor.userId },
      });
      return SecurityScoreWeightsService.viewOf({ weights, digest, revision: row.revision, setAt: row.createdAt });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'WEIGHTS_CHANGED', message: 'Someone changed these weights at the same moment. Reload and try again.' });
      }
      throw e;
    }
  }
}

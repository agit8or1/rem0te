import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { ActorContext } from '../rbac/access-control.service';
import { assertAssigned } from '../common/unassigned';
import { ContainmentService } from '../containment/containment.service';
import { DiagnosticsCatalogService } from '../diagnostics-catalog/diagnostics-catalog.service';
import { PICKUP_TTL_MINUTES } from '../diagnostics-catalog/catalog';
import { SecurityComplianceService } from '../security-center/security-compliance.service';
import { SecurityRemediationRequestsService } from '../security-center/security-remediation-requests.service';
import { ID_RE } from './security-query';

/** The organisation-wide question: an API key is pinned to its own business by scope() itself (as SecurityReadService). */
const KEY_SCOPE = { customerId: null, siteId: null } as const;

const REFUSAL: Record<'not_windows' | 'agent_not_bound' | 'agent_too_old', { code: string; message: string }> = {
  not_windows: { code: 'REASSESS_NOT_SUPPORTED', message: 'Re-checking on request is for Windows devices. macOS and Linux agents report their security facts with the inventory every six hours.' },
  agent_not_bound: { code: 'AGENT_NOT_BOUND', message: 'This device has never authenticated with a device secret, so it cannot be asked to run anything.' },
  agent_too_old: { code: 'DIAGNOSTIC_NEEDS_NEWER_AGENT', message: 'This device\'s agent predates the security checks. Update the agent first.' },
};

/**
 * The security request API for PSA tools (0.149, §141; docs/PUBLIC-API.md):
 * the only two public routes under `pub/v1/security` that are not reads.
 *
 *   reassess     security:reassess. Asks one device to re-run its security
 *                checks now: the Center's scope() for the key's business,
 *                the pool (§70), the `integration` pause, then the
 *                diagnostics service's own plan (Windows, a device secret,
 *                an agent that has the keys, nothing already open), then
 *                the audit row (logOrFail, SECURITY_REASSESS_REQUESTED: ids
 *                and keys), then the ordinary requester-less runs of the
 *                read-only security catalog keys. Nothing already open is
 *                asked again. No new exec path: the agent runs what the
 *                daily schedule already hands it.
 *   remediation  security:remediation:request. Records that the PSA asks
 *                for one failing finding to be fixed: the same scope, the
 *                pool and the pause, then the one writer
 *                (SecurityRemediationRequestsService.create). It creates no
 *                plan, asks no signer and runs nothing.
 *
 *   read         0.153 (§145): security:remediation:request reads one
 *                request back with its state (open, dismissed, resolved),
 *                in the same scope; nothing is written.
 *
 * Neither reads or returns a fingerprint, a basis or anyone's name.
 */
@Injectable()
export class SecurityRequestsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly center: SecurityComplianceService,
    private readonly containment: ContainmentService,
    private readonly diagnostics: DiagnosticsCatalogService,
    private readonly remediation: SecurityRemediationRequestsService,
  ) {}

  async reassess(actor: ActorContext, id: string, apiKeyId: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Device not found');
    const s = await this.center.scope(actor, KEY_SCOPE);
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [s.where, { id }] }, select: { id: true, tenantId: true, customerId: true } });
    if (!ep) throw new NotFoundException('Device not found');
    assertAssigned(ep);
    await this.containment.assertOpen('integration', ep.customerId);
    const plan = await this.diagnostics.reassessPlan(ep.id);
    if (plan.refusal) throw new ConflictException(REFUSAL[plan.refusal]);
    if (!plan.due.length) {
      return { deviceId: ep.id, queued: [], alreadyPending: plan.pending, notAvailable: plan.tooOld, deduplicated: true, expiresAt: null };
    }
    await this.audit.logOrFail({
      action: 'SECURITY_REASSESS_REQUESTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: ep.tenantId!, customerId: ep.customerId!,
      resource: 'endpoint', resourceId: ep.id,
      meta: { endpointId: ep.id, via: 'api-key', apiKeyId, keys: plan.due },
    });
    const queued = await this.diagnostics.queueReassess(ep.id, plan.due);
    const pending = [...plan.pending, ...plan.due.filter((k) => !queued.includes(k))];
    return {
      deviceId: ep.id, queued, alreadyPending: pending, notAvailable: plan.tooOld, deduplicated: queued.length === 0,
      expiresAt: queued.length ? new Date(Date.now() + PICKUP_TTL_MINUTES * 60_000).toISOString() : null,
    };
  }

  async requestRemediation(actor: ActorContext, findingId: string, raw: { externalRef?: unknown; note?: unknown }, apiKeyId: string) {
    if (!ID_RE.test(findingId)) throw new NotFoundException('Finding not found');
    const s = await this.center.scope(actor, KEY_SCOPE);
    const finding = await this.prisma.endpointSecurityFinding.findFirst({
      where: { id: findingId, endpoint: s.where },
      select: { id: true, endpointId: true, tenantId: true, customerId: true, controlId: true, status: true, checkedAt: true, endpoint: { select: { tenantId: true, customerId: true } } },
    });
    if (!finding) throw new NotFoundException('Finding not found');
    assertAssigned(finding.endpoint);
    await this.containment.assertOpen('integration', finding.customerId);
    const { endpoint: _e, ...row } = finding;
    return this.remediation.create(actor, row, apiKeyId, raw);
  }

  /**
   * 0.153 (§145): one request read back, inside the Center's scope() for the
   * key's business, through the one writer's own public view (no note, no
   * person). A read: no pause, no write, no audit row.
   */
  async readRemediation(actor: ActorContext, id: string) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw new NotFoundException('Request not found');
    const s = await this.center.scope(actor, KEY_SCOPE);
    return this.remediation.readForApi(id, s.where);
  }
}

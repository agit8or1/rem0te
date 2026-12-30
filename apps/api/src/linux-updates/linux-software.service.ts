import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { ActionsService } from '../actions/actions.service';
import { LINUX_SOFTWARE_INSTALL, LINUX_SOFTWARE_UNINSTALL } from '../actions/catalog';
import { SoftwareInput } from './linux-packages';
import { pveInstallHold } from '../proxmox/pve-gate';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Install one package that is not installed, or remove one, on a Linux
 * device (0.315, pm.linux-new-package-install; changed in 0.315.0 at the
 * owner's decision of 2026-12-28): linux.software.install@1 and
 * linux.software.uninstall@1. Kept apart from LinuxPackagesService, whose
 * plans are the previewed update transactions (§261).
 *
 * A signed plan through ActionsService.createPlan (two approvers, never
 * direct, one computer, the worker's readiness); nothing here writes a job or
 * talks to the signer. The name and edition are closed shapes here, on the
 * signer (the catalog's params, LinuxSoftwareParams) and on the worker, which
 * also refuses anything its simulation shows beyond the plan. Recorded on the
 * action job (its result is linuxPackages, kind software_*), and audited
 * LINUX_SOFTWARE_REQUESTED.
 */
@Injectable()
export class LinuxSoftwareService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actions: ActionsService,
  ) {}

  async request(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not request Linux package actions.' });
    const p = SoftwareInput.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 3).map((i) => `${i.path.map(String).join('.')}: ${i.message}`).join('; ').slice(0, 400) });
    const b = p.data;
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    const ep = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { id: true, platform: true, customerId: true, tenantId: true } });
    if (!full?.customerId) throw new NotFoundException('Computer not found');
    if (!(full.platform ?? '').toLowerCase().startsWith('linux')) throw new ConflictException({ code: 'NOT_LINUX', message: 'Installing or removing a Linux package runs on Linux devices only.' });
    const action = b.operation === 'install' ? LINUX_SOFTWARE_INSTALL : LINUX_SOFTWARE_UNINSTALL;
    // The same hold as an install of updates: a Proxmox VE node's maintenance, a container's node, a Method B change.
    const pve = await pveInstallHold(this.prisma, full.id);
    if (pve) throw new ConflictException(pve);
    const job = await this.actions.createPlan(actor, {
      action, endpointIds: [full.id], params: { name: b.name, edition: b.edition }, reason: b.reason, startsInMinutes: 0, windowHours: 4,
      origin: { kind: 'technician', ticketRef: null, via: 'portal' }, freshMethod,
    });
    await this.audit.log({
      tenantId: full.tenantId ?? undefined, customerId: full.customerId, actorId: actor.userId, actorIp: actor.ip,
      action: 'LINUX_SOFTWARE_REQUESTED', resource: 'action_job', resourceId: job.id,
      meta: { endpointId: full.id, action: `${action.id}@${action.version}`, operation: b.operation, name: b.name, edition: b.edition, reason: b.reason },
    });
    return { jobId: job.id, status: job.status, action: action.id };
  }
}

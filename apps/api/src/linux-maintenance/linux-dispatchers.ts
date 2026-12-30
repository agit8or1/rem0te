import { HttpException, Injectable, Logger, type OnModuleInit } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { LinuxPackagesService } from '../linux-updates/linux-packages.service';
import { LinuxRebootService } from '../linux-updates/linux-reboot.service';
import { LinuxMaintenanceService, type LinuxDispatchRequest, type LinuxDispatchResult, type LinuxScheduleBinding } from './linux-maintenance.service';

/**
 * Integration of batch 11 (pm.linux-schedule-dispatch, pm.linux-reboot-automation): the four phases of a Linux
 * maintenance window (0.260) ask for the actions of 0.259 (scan, download, install) and 0.261 (reboot).
 *
 * The sweep only decides *when*. Each request is made as the policy's last editor (the person whose save the
 * schedule is, as a Windows patch policy's sweep acts as its creator), through the same request path a person's
 * request uses: createPlan, so people approve every plan, and blackouts, containment, the ring gate and the reboot
 * policy all apply. 0.304 (pm.linux-schedule-signer-window): when the schedule is signed on the approval signer and
 * unchanged since, the plan is asked for under it and the signer refuses it outside the signed window; otherwise
 * the window is the portal's hold only, and the plan's reason says so.
 * A plan never outlives the window (`notAfter`). A reboot is asked for only by the reboot phase, which the sweep
 * runs only when the computer's signed scan says one is required (schedule.ts step), and rebootDecision refuses
 * anything else for the 'schedule' trigger. Nothing here retries outside the sweep's own bounded retries.
 */
@Injectable()
export class LinuxMaintenanceDispatchers implements OnModuleInit {
  private readonly log = new Logger('LinuxMaintenanceDispatchers');
  constructor(
    private readonly prisma: PrismaService,
    private readonly actors: ActorResolverService,
    private readonly maintenance: LinuxMaintenanceService,
    private readonly packages: LinuxPackagesService,
    private readonly reboots: LinuxRebootService,
  ) {}

  onModuleInit() {
    this.maintenance.registerDispatcher('scan', (r) => this.run(r, (a, reason, b) => this.packages.scheduled(a, 'scan', r.endpointId, r.notAfter, null, reason, new Date(), {}, b)));
    this.maintenance.registerDispatcher('download', (r) => this.run(r, (a, reason, b) => this.packages.scheduled(a, 'download', r.endpointId, r.notAfter, r.bandwidthKBps, reason, new Date(), {}, b)));
    this.maintenance.registerDispatcher('install', (r) => this.run(r, (a, reason, b) => this.packages.scheduled(a, 'install', r.endpointId, r.notAfter, r.bandwidthKBps, reason, new Date(), {}, b)));
    this.maintenance.registerDispatcher('reboot', (r) => this.run(r, async (a, reason, b) => {
      const res = await this.reboots.requestReboot(a, r.endpointId, { basis: 'required', reason, overrideLimits: false, ignoreSessions: false }, null, new Date(), { notAfter: r.notAfter, linuxSchedule: b });
      const jobId = (res.job as { id?: string } | null)?.id ?? null;
      return { ok: true, code: 'reboot_requested', message: 'A reboot (required by the computer\'s signed scan) was requested for approval.', jobId };
    }));
  }

  private async run(r: LinuxDispatchRequest, go: (actor: NonNullable<Awaited<ReturnType<ActorResolverService['contextFor']>>>, reason: string, binding: LinuxScheduleBinding | null) => Promise<LinuxDispatchResult>): Promise<LinuxDispatchResult> {
    const pol = await this.prisma.linuxMaintenancePolicy.findUnique({ where: { id: r.policyId }, select: { name: true, updatedById: true, customerId: true } });
    if (!pol || pol.customerId !== r.customerId) return { ok: false, code: 'policy_gone', message: 'The maintenance policy no longer exists: nothing was sent.', retryable: false };
    const actor = await this.actors.contextFor(pol.updatedById, r.tenantId ?? '', r.customerId);
    if (!actor) return { ok: false, code: 'requester_gone', message: 'The person who last saved this policy can no longer act for this customer, so nothing was sent. Someone with access saves it again.', retryable: false };
    // 0.304: bound to the signed schedule when there is one, unchanged; the reason says which.
    const binding = await this.maintenance.binding(r.policyId, r.phase, r.zone, r.catchUp);
    const hold = binding ? 'inside its signed window' : r.catchUp ? 'scan on return, outside the window' : 'window held by the portal only, not signed';
    const reason = `Linux maintenance policy "${pol.name}", ${r.phase} window ${r.windowKey}${r.attempt > 1 ? ` (attempt ${r.attempt})` : ''}; ${hold}`.slice(0, 400);
    try {
      const out = await go(actor, reason, binding);
      return { ...out, message: `${out.message} (${hold})`.slice(0, 300) };
    } catch (e) {
      if (!(e instanceof HttpException)) throw e;
      const b = e.getResponse() as { code?: string; message?: string } | string;
      const code = typeof b === 'string' ? 'refused' : (b.code ?? 'refused');
      const message = typeof b === 'string' ? b : String(b.message ?? 'Refused.');
      // Worth asking again inside the window: a ring or a site limit that may open, a technician still connected.
      const retryable = ['RING_HOLDS_INSTALL', 'RING_HOLDS_REBOOT', 'TECHNICIAN_CONNECTED', 'ENDPOINT_NOT_READY'].includes(code);
      this.log.log(`${r.phase} for ${r.endpointId} in ${r.windowKey}: ${code}`);
      return { ok: false, code: code.toLowerCase().slice(0, 64), message, retryable };
    }
  }
}

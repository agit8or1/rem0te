import { Injectable, ForbiddenException } from '@nestjs/common';
import { spawn } from 'child_process';
import * as os from 'os';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { HostMetricsService } from './host-metrics.service';
import { stripEndpointCredentials } from '../endpoints/credential-columns';

@Injectable()
export class AdminService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly hostMetrics: HostMetricsService,
  ) {}

  async getStatus(actor: ActorContext) {
    if (!actor.isPlatformAdmin) {
      throw new ForbiddenException('Platform Admin access required');
    }

    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const memPercent = Math.round((usedMem / totalMem) * 100);

    const [disk, services] = await Promise.all([
      this.getDiskUsage(),
      this.getServiceStatuses(),
    ]);

    // Live rates and relay usage, from the sampler. `cpu.percent` is real
    // utilisation; `loadAvg` is kept beside it because they answer different
    // questions and neither substitutes for the other.
    const live = this.hostMetrics.snapshot();

    return {
      uptime: Math.floor(os.uptime()),
      platform: `${os.type()} ${os.release()}`,
      nodeVersion: process.version,
      memory: {
        total: totalMem,
        used: usedMem,
        free: freeMem,
        percent: memPercent,
      },
      cpu: {
        loadAvg: live.cpu.loadAvg,
        count: live.cpu.cores,
        percent: live.cpu.percent,
      },
      network: live.network,
      relay: live.relay,
      disk,
      services,
    };
  }

  /**
   * Computers that have checked in but do not belong to a business yet —
   * either they enrolled without a business-bound claim token, or their
   * business was deleted out from under them.
   */
  async getUnassignedDevices() {
    // 0.233.6 (§228): without the tray key's id and digest, as every computer answer.
    const rows = await this.prisma.endpoint.findMany({
      where: { OR: [{ tenantId: null }, { customerId: null }] },
      include: {
        rustdeskNode: { select: { rustdeskId: true, lastSeenAt: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
    return rows.map((r) => stripEndpointCredentials(r));
  }

  private runAsync(cmd: string, args: string[], timeoutMs: number): Promise<string> {
    return new Promise((resolve) => {
      let out = '';
      // nosemgrep: javascript.lang.security.detect-child-process.detect-child-process -- fixed commands (df, systemctl) with argument arrays and no shell (0.187)
      const proc = spawn(cmd, args, { timeout: timeoutMs });
      proc.stdout.on('data', (d: Buffer) => { out += d.toString(); });
      proc.on('close', () => resolve(out.trim()));
      proc.on('error', () => resolve(''));
    });
  }

  private async getDiskUsage() {
    try {
      const out = await this.runAsync('df', ['-B1', '/'], 5000);
      const parts = out.split('\n').slice(-1)[0].trim().split(/\s+/);
      const total = parseInt(parts[1], 10);
      const used = parseInt(parts[2], 10);
      const free = parseInt(parts[3], 10);
      const percent = Math.round((used / total) * 100);
      return { total, used, free, percent };
    } catch {
      return { total: 0, used: 0, free: 0, percent: 0 };
    }
  }

  private async getServiceStatuses() {
    const services = [
      { name: 'Reboot Remote API', unit: 'reboot-remote-api' },
      { name: 'Reboot Remote Web', unit: 'reboot-remote-web' },
      { name: 'Caddy (Proxy)', unit: 'caddy' },
      { name: 'PostgreSQL', unit: 'postgresql' },
      { name: 'RustDesk (hbbs)', unit: 'rustdesk-hbbs' },
      { name: 'RustDesk (hbbr)', unit: 'rustdesk-hbbr' },
    ];

    return Promise.all(
      services.map(async ({ name, unit }) => {
        const [statusOut, pidOut] = await Promise.all([
          this.runAsync('systemctl', ['is-active', unit], 3000),
          this.runAsync('systemctl', ['show', unit, '--property=MainPID', '--value'], 2000),
        ]);

        const status = (['active', 'failed', 'inactive'].includes(statusOut) ? statusOut : 'unknown') as
          'active' | 'inactive' | 'failed' | 'unknown';

        const p = parseInt(pidOut, 10);
        const pid = p > 0 ? p : undefined;

        return { name, unit, status, pid };
      }),
    );
  }
}

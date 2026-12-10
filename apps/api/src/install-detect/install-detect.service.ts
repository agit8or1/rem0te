import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { refuseMachine } from '../common/machine-context';
import { CHANGE_WINDOW_DAYS, SIGNATURES, SIGNATURES_VERSION, detectInstallActivity } from './signatures';

const SetBody = z.object({ enabled: z.boolean() }).strict();

/**
 * Install detection (0.172, §162, roadmap ai.install-detection). Opt-in and
 * OFF by default: migration 0153 makes the one setting row off, and only
 * setEnabled changes it.
 *
 * When it is on, a device's observations are computed on read by the pure
 * signatures.ts from three things Rem0te already stores: the newest completed
 * process snapshot (names only), the software inventory and the inventory
 * change history's "added" programs. No agent change, no new collection, no
 * sweep, no stored observation, no AI provider call. Nothing here starts,
 * stops, removes or changes anything on a device, or any policy: the answer
 * is suggestions for a person to read.
 *
 * When it is off, a device's read answers `enabled: false` and reads nothing
 * about the device beyond the scope check.
 */
@Injectable()
export class InstallDetectService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  private async row() {
    const r = await this.prisma.installDetectSetting.findUnique({ where: { id: 'global' } });
    // The migration made the row; a missing one is read as off, never on.
    return r ?? { id: 'global', enabled: false, updatedAt: null as Date | null, updatedById: null as string | null };
  }

  private view(r: { enabled: boolean; updatedAt: Date | null; updatedById: string | null }) {
    return {
      enabled: r.enabled, updatedAt: r.updatedAt, updatedById: r.updatedById,
      method: 'signatures' as const, ai: false, signaturesVersion: SIGNATURES_VERSION,
      signatures: SIGNATURES.map((s) => ({ id: s.id, label: s.label, category: s.category })),
    };
  }

  /** The setting and the signature list (Platform Admin). */
  async settings(actor: ActorContext) {
    if (actor.machine) refuseMachine('the install detection setting');
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    return this.view(await this.row());
  }

  /**
   * Switch it on or off. A Platform Admin's; switching it ON asks to confirm
   * it is them (ai.installdetect, §62), switching it off never does. The
   * audit row and the conditional write are one transaction.
   */
  async setEnabled(actor: ActorContext, body: unknown, freshMethod: string | null) {
    if (actor.machine) refuseMachine('the install detection setting');
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    const d = SetBody.safeParse(body ?? {});
    if (!d.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Send { "enabled": true } or { "enabled": false }.' });
    const cur = await this.prisma.installDetectSetting.findUnique({ where: { id: 'global' } });
    if (!cur) throw new NotFoundException('Install detection is not set up on this server (migration 0153).');
    const enabled = d.data.enabled;
    if (cur.enabled === enabled) return this.view(cur);
    if (enabled) assertFresh(freshMethod, { action: 'ai.installdetect', message: 'Switching on install detection shows suggestions from known installer and software signatures in the process lists and inventory Rem0te already collects. Confirm it is you.' });
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.installDetectSetting.updateMany({ where: { id: 'global', enabled: cur.enabled }, data: { enabled, updatedById: actor.userId, updatedAt: now } });
      if (!u.count) throw new ConflictException({ code: 'INSTALL_DETECT_CHANGED', message: 'The setting changed while you were editing it. Reload and try again.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'INSTALL_DETECT_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
          resource: 'install_detect', resourceId: 'global',
          meta: { before: cur.enabled, after: enabled, signaturesVersion: SIGNATURES_VERSION },
        }),
      });
    });
    return this.view(await this.row());
  }

  /** One device's observations: computers:view and the per-id scope check first; nothing more is read while it is off. */
  async forDevice(actor: ActorContext, endpointId: string, now = new Date()) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const s = await this.row();
    if (!s.enabled) return { enabled: false as const, signaturesVersion: SIGNATURES_VERSION, observations: [] };
    const run = await this.prisma.diagnosticRun.findFirst({
      where: { endpointId, key: 'process_list', status: 'COMPLETED' }, orderBy: { completedAt: 'desc' }, select: { completedAt: true, result: true },
    });
    const procs = (run?.result as { processes?: { name?: unknown }[] } | null)?.processes;
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { software: true, collectedAt: true } }).catch(() => null);
    const progs = Array.isArray(inv?.software) ? (inv!.software as { name?: unknown }[]) : null;
    const changes = await this.prisma.endpointChange.findMany({
      where: { endpointId, category: 'software', change: 'added', detectedAt: { gte: new Date(now.getTime() - CHANGE_WINDOW_DAYS * 86_400_000) } },
      orderBy: { detectedAt: 'desc' }, take: 500, select: { subject: true, detectedAt: true },
    });
    const names = (l: { name?: unknown }[]) => l.map((x) => (typeof x.name === 'string' ? x.name : '')).filter(Boolean);
    const observations = detectInstallActivity({
      processes: Array.isArray(procs) ? { names: names(procs), at: run?.completedAt?.getTime() ?? null } : null,
      software: progs ? { names: names(progs), at: inv?.collectedAt?.getTime() ?? null } : null,
      changes: changes.map((c) => ({ subject: c.subject, at: c.detectedAt.getTime() })),
    }, now.getTime());
    return {
      enabled: true as const, signaturesVersion: SIGNATURES_VERSION,
      evidence: { processSnapshotAt: run?.completedAt ?? null, inventoryAt: inv?.collectedAt ?? null, changeWindowDays: CHANGE_WINDOW_DAYS },
      observations,
    };
  }
}

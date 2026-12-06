import { BadRequestException, Injectable } from '@nestjs/common';
import { createHash } from 'node:crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../../audit/audit.service';
import type { ActorContext } from '../../rbac/access-control.service';
import { decodeLogo, type DecodedLogo } from '../pdf/logo';

/** The MSP name: 1–80 characters, no control characters, trimmed (0120's CHECK holds the same rule). */
export const BRANDING_NAME_MAX = 80;
const ROW = 'global';

/**
 * Report branding (0.131, sec.reports, §123): the MSP's name and logo,
 * printed in a PDF report's header and nowhere else.
 *
 * Who: a Platform Admin (the controller's PlatformAdminGuard, before the
 * upload is read). Every change is audited as REPORT_BRANDING_CHANGED, with
 * logOrFail before the write (a change that cannot be recorded is not made): the
 * field, and for a logo its type, size, dimensions and SHA-256, never the
 * bytes. The logo is judged by its magic bytes and decoded in full here
 * (reports/pdf/logo.ts), so what is stored is something the PDF writer can
 * draw. Nothing is fetched from a URL, now or when a report is made.
 *
 * The only writer of ReportBranding. The row exists from 0120 and is never
 * deleted; a removed name or logo is a null.
 */
@Injectable()
export class ReportBrandingService {
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  async view() {
    const r = await this.prisma.reportBranding.findUnique({
      where: { id: ROW }, select: { name: true, logoType: true, logoSha256: true, logoWidth: true, logoHeight: true, updatedAt: true, logo: true },
    });
    return {
      name: r?.name ?? null,
      logo: r?.logoType ? { type: r.logoType, bytes: r.logo?.length ?? 0, sha256: r.logoSha256, width: r.logoWidth, height: r.logoHeight } : null,
      updatedAt: r?.updatedAt ?? null,
    };
  }

  async setName(actor: ActorContext, raw: unknown) {
    let name: string | null = null;
    if (raw !== null && raw !== undefined && raw !== '') {
      if (typeof raw !== 'string') throw new BadRequestException({ code: 'BAD_BRANDING_NAME', message: 'The name must be text.' });
      const t = raw.trim();
      // eslint-disable-next-line no-control-regex
      if (t.length < 1 || t.length > BRANDING_NAME_MAX || /[\u0000-\u001f\u007f-\u009f]/.test(t)) {
        throw new BadRequestException({ code: 'BAD_BRANDING_NAME', message: `The name is 1 to ${BRANDING_NAME_MAX} characters, with no line breaks or control characters.` });
      }
      name = t;
    }
    const before = await this.prisma.reportBranding.findUnique({ where: { id: ROW }, select: { name: true } });
    await this.audit.logOrFail({ action: 'REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, resource: 'report_branding', resourceId: ROW, meta: { op: 'name', before: before?.name ?? null, after: name } });
    await this.prisma.reportBranding.update({ where: { id: ROW }, data: { name, updatedAt: new Date(), updatedById: actor.userId } });
    return this.view();
  }

  async setLogo(actor: ActorContext, file: Buffer | undefined) {
    if (!file?.length) throw new BadRequestException({ code: 'LOGO_EMPTY', message: 'Choose a PNG or JPEG file.' });
    const d = decodeLogo(file);
    if (!d.ok) throw new BadRequestException({ code: d.code, message: d.message });
    const sha256 = createHash('sha256').update(file).digest('hex');
    await this.audit.logOrFail({ action: 'REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, resource: 'report_branding', resourceId: ROW, meta: { op: 'logo', type: d.type, bytes: file.length, width: d.width, height: d.height, sha256 } });
    await this.prisma.reportBranding.update({
      where: { id: ROW },
      data: { logo: file, logoType: d.type, logoSha256: sha256, logoWidth: d.width, logoHeight: d.height, updatedAt: new Date(), updatedById: actor.userId },
    });
    return this.view();
  }

  async removeLogo(actor: ActorContext) {
    await this.audit.logOrFail({ action: 'REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, resource: 'report_branding', resourceId: ROW, meta: { op: 'logo_removed' } });
    await this.prisma.reportBranding.update({
      where: { id: ROW }, data: { logo: null, logoType: null, logoSha256: null, logoWidth: null, logoHeight: null, updatedAt: new Date(), updatedById: actor.userId },
    });
    return this.view();
  }

  /** The branding a report prints: the name, and the stored logo decoded again (a logo that no longer decodes is left off). */
  async forReport(): Promise<{ name: string | null; logo: DecodedLogo | null }> {
    const r = await this.prisma.reportBranding.findUnique({ where: { id: ROW }, select: { name: true, logo: true } });
    if (!r) return { name: null, logo: null };
    const d = r.logo ? decodeLogo(Buffer.from(r.logo)) : null;
    return { name: r.name, logo: d && d.ok ? d : null };
  }
}

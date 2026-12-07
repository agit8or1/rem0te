import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { createHash } from 'node:crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../../audit/audit.service';
import type { ActorContext } from '../../rbac/access-control.service';
import { decodeLogo, type DecodedLogo } from '../pdf/logo';
import { BRANDING_NAME_MAX, ReportBrandingService } from './report-branding.service';
import { CUSTOMER_ID_RE, mayBrandCustomer } from './customer-report-branding.guard';
import { chooseBranding, type ChosenBranding } from './precedence';

/**
 * A customer's own report branding (0.135, sec.reports-customer-branding,
 * §127; docs/security-reports.md): its name and logo, printed on its own
 * security report in place of the MSP's (precedence.ts decides which).
 *
 * Who: a Business Owner of that customer, or a Platform Admin
 * (mayBrandCustomer), checked by the controller's guard before an upload is
 * read and again here. Never a technician.
 *
 * The same rules as the MSP's branding (0.131): the logo is judged by its
 * magic bytes and decoded in full (reports/pdf/logo.ts: PNG or JPEG, CRCs
 * checked, a bounded inflate, at most 256 KB and 2000 pixels a side), stored
 * here and never fetched from a URL (TenantBranding.logoUrl is deliberately
 * not used) or served. Every change is CUSTOMER_REPORT_BRANDING_CHANGED,
 * with logOrFail before the write: the field, and for a logo its type, size,
 * dimensions and SHA-256, never the bytes.
 *
 * The only writer of CustomerReportBranding. A removed name or logo is a
 * null; the row is deleted only with its customer (0124's trigger).
 */
@Injectable()
export class CustomerReportBrandingService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly msp: ReportBrandingService,
  ) {}

  /** The customer, once the caller may brand it; another business's or an unknown id is a 404. */
  private async customerFor(actor: ActorContext, customerId: string) {
    if (!CUSTOMER_ID_RE.test(customerId)) throw new NotFoundException('Customer not found');
    if (!mayBrandCustomer(actor, customerId)) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'A customer\'s report branding is set by a Business Owner of that customer, or by a Platform Admin.' });
    }
    const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } });
    if (!c) throw new NotFoundException('Customer not found');
    return c;
  }

  async view(actor: ActorContext, customerId: string) {
    await this.customerFor(actor, customerId);
    const r = await this.prisma.customerReportBranding.findUnique({
      where: { customerId }, select: { name: true, logoType: true, logoSha256: true, logoWidth: true, logoHeight: true, updatedAt: true, logo: true },
    });
    return {
      customerId,
      name: r?.name ?? null,
      logo: r?.logoType ? { type: r.logoType, bytes: r.logo?.length ?? 0, sha256: r.logoSha256, width: r.logoWidth, height: r.logoHeight } : null,
      updatedAt: r?.updatedAt ?? null,
      // Whether the MSP's name will stand in the footer as "Prepared by" (its name only, never its logo).
      mspName: (await this.msp.forReport()).name,
    };
  }

  async setName(actor: ActorContext, customerId: string, raw: unknown) {
    const c = await this.customerFor(actor, customerId);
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
    const before = await this.prisma.customerReportBranding.findUnique({ where: { customerId }, select: { name: true } });
    await this.audit.logOrFail({ action: 'CUSTOMER_REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId, customerId, resource: 'customer_report_branding', resourceId: customerId, meta: { op: 'name', before: before?.name ?? null, after: name } });
    await this.prisma.customerReportBranding.upsert({ where: { customerId }, create: { customerId, name, updatedById: actor.userId }, update: { name, updatedAt: new Date(), updatedById: actor.userId } });
    return this.view(actor, customerId);
  }

  async setLogo(actor: ActorContext, customerId: string, file: Buffer | undefined) {
    const c = await this.customerFor(actor, customerId);
    if (!file?.length) throw new BadRequestException({ code: 'LOGO_EMPTY', message: 'Choose a PNG or JPEG file.' });
    const d = decodeLogo(file);
    if (!d.ok) throw new BadRequestException({ code: d.code, message: d.message });
    const sha256 = createHash('sha256').update(file).digest('hex');
    const logo = { logo: file, logoType: d.type, logoSha256: sha256, logoWidth: d.width, logoHeight: d.height };
    await this.audit.logOrFail({ action: 'CUSTOMER_REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId, customerId, resource: 'customer_report_branding', resourceId: customerId, meta: { op: 'logo', type: d.type, bytes: file.length, width: d.width, height: d.height, sha256 } });
    await this.prisma.customerReportBranding.upsert({ where: { customerId }, create: { customerId, ...logo, updatedById: actor.userId }, update: { ...logo, updatedAt: new Date(), updatedById: actor.userId } });
    return this.view(actor, customerId);
  }

  async removeLogo(actor: ActorContext, customerId: string) {
    const c = await this.customerFor(actor, customerId);
    await this.audit.logOrFail({ action: 'CUSTOMER_REPORT_BRANDING_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId, customerId, resource: 'customer_report_branding', resourceId: customerId, meta: { op: 'logo_removed' } });
    await this.prisma.customerReportBranding.updateMany({
      where: { customerId }, data: { logo: null, logoType: null, logoSha256: null, logoWidth: null, logoHeight: null, updatedAt: new Date(), updatedById: actor.userId },
    });
    return this.view(actor, customerId);
  }

  /**
   * The branding a security report about `customerId` prints (null: a report
   * about every customer, which is the MSP's). The stored logos are decoded
   * again; one that no longer decodes is left off.
   */
  async forReport(customerId: string | null): Promise<ChosenBranding<DecodedLogo>> {
    const msp = await this.msp.forReport();
    if (!customerId) return chooseBranding<DecodedLogo>(null, msp);
    const r = await this.prisma.customerReportBranding.findUnique({ where: { customerId }, select: { name: true, logo: true } });
    const d = r?.logo ? decodeLogo(Buffer.from(r.logo)) : null;
    return chooseBranding<DecodedLogo>(r ? { name: r.name, logo: d && d.ok ? d : null } : null, msp);
  }
}

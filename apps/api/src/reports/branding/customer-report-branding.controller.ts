import { Body, Controller, Delete, Get, Param, Put, UploadedFile, UseGuards, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { memoryStorage } from 'multer';
import { Actor } from '../../common/decorators/actor.decorator';
import { RateLimit } from '../../common/throttling';
import type { ActorContext } from '../../rbac/access-control.service';
import { LOGO_MAX_BYTES } from '../pdf/logo';
import { CustomerReportBrandingGuard } from './customer-report-branding.guard';
import { CustomerReportBrandingService } from './customer-report-branding.service';
import { AuthorizedInHandler } from '../../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../../common/decorators/route-controls.decorator';

/**
 * A customer's report branding (0.135, sec.reports-customer-branding, §127):
 * its own name and logo on its own security report. A Business Owner of that
 * customer or a Platform Admin, checked by a class guard so a refused upload
 * is refused before multer reads a byte; never a technician. The logo is held
 * in memory (at most LOGO_MAX_BYTES, one file) and judged by its magic bytes
 * in the service. The GET returns the logo's type, size, dimensions and
 * SHA-256, never its bytes: no route serves the logo, which appears only
 * inside a report.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@AuthorizedInHandler('service')
@Controller('report-branding/customers/:customerId')
@UseGuards(CustomerReportBrandingGuard)
export class CustomerReportBrandingController {
  constructor(private readonly svc: CustomerReportBrandingService) {}

  @Get()
  async get(@Actor() a: ActorContext, @Param('customerId') customerId: string) {
    return { success: true, data: await this.svc.view(a, customerId) };
  }

  @Put('name')
  @RateLimit(20)
  async name(@Actor() a: ActorContext, @Param('customerId') customerId: string, @Body() body: { name?: unknown }) {
    return { success: true, data: await this.svc.setName(a, customerId, body?.name ?? null) };
  }

  @Put('logo')
  @RateLimit(10)
  @UseInterceptors(FileInterceptor('logo', { storage: memoryStorage(), limits: { fileSize: LOGO_MAX_BYTES, files: 1, fields: 2, fieldSize: 256, parts: 3 } }))
  async logo(@Actor() a: ActorContext, @Param('customerId') customerId: string, @UploadedFile() file: Express.Multer.File | undefined) {
    return { success: true, data: await this.svc.setLogo(a, customerId, file?.buffer) };
  }

  @Delete('logo')
  async removeLogo(@Actor() a: ActorContext, @Param('customerId') customerId: string) {
    return { success: true, data: await this.svc.removeLogo(a, customerId) };
  }
}

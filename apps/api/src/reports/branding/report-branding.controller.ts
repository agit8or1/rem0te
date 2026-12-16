import { Body, Controller, Delete, Get, Put, UploadedFile, UseGuards, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { memoryStorage } from 'multer';
import { PlatformAdminGuard } from '../../common/guards/platform-admin.guard';
import { Actor } from '../../common/decorators/actor.decorator';
import { RateLimit } from '../../common/throttling';
import type { ActorContext } from '../../rbac/access-control.service';
import { LOGO_MAX_BYTES } from '../pdf/logo';
import { ReportBrandingService } from './report-branding.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../../common/decorators/route-controls.decorator';

/**
 * Report branding (0.131, sec.reports, §123): the MSP's name and logo on PDF
 * reports. Platform Admin only, as a guard, so a non-admin's upload is
 * refused before multer reads a byte. The logo is held in memory (at most
 * LOGO_MAX_BYTES, one file) and judged by its magic bytes in the service.
 * There is no route that serves the logo: it appears only inside a report.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('report-branding')
@UseGuards(PlatformAdminGuard)
export class ReportBrandingController {
  constructor(private readonly svc: ReportBrandingService) {}

  @Get()
  async get() {
    return { success: true, data: await this.svc.view() };
  }

  @Put('name')
  @RateLimit(20)
  async name(@Actor() a: ActorContext, @Body() body: { name?: unknown }) {
    return { success: true, data: await this.svc.setName(a, body?.name ?? null) };
  }

  @Put('logo')
  @RateLimit(10)
  @UseInterceptors(FileInterceptor('logo', { storage: memoryStorage(), limits: { fileSize: LOGO_MAX_BYTES, files: 1, fields: 2, fieldSize: 256, parts: 3 } }))
  async logo(@Actor() a: ActorContext, @UploadedFile() file: Express.Multer.File | undefined) {
    return { success: true, data: await this.svc.setLogo(a, file?.buffer) };
  }

  @Delete('logo')
  async removeLogo(@Actor() a: ActorContext) {
    return { success: true, data: await this.svc.removeLogo(a) };
  }
}

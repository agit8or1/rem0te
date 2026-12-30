import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Param,
  Patch,
  UploadedFile,
  UseGuards,
  UseInterceptors,
} from '@nestjs/common';
import { publicBranding } from './logo-url';
import { FileInterceptor } from '@nestjs/platform-express';
import { memoryStorage } from 'multer';
import * as path from 'path';
import { sniff } from '../chat/chat-attachment';
import * as fs from 'fs';
import { randomBytes } from 'crypto';
import { TenantsService } from './tenants.service';
import { UpdateBrandingDto, UpdateSettingsDto, UpdateTenantDto } from './dto/create-tenant.dto';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

const UPLOAD_DIR = '/opt/reboot-remote/uploads/logos';
// Raster formats only. SVG is a document that can carry script, and these are
// served from /uploads on the console's own origin. The extension comes from
// this map, never from the uploaded file's name: the MIME type is what the
// client claimed, so trusting the name too let `logo.html` declared as
// image/png be stored and served as HTML.
/** 0.325.5 (§351). */
const LOGO_UPLOAD_MAX_BYTES = 2 * 1024 * 1024;
const MIME_EXT: Record<string, string> = {
  'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif', 'image/webp': '.webp',
};

/**
 * Platform configuration — branding, RustDesk server settings, MFA policy.
 *
 * This used to be the multi-tenant surface. There is now exactly one Rem0te
 * operator, so everything here is platform-level and Platform Admin only.
 * Businesses are managed through /businesses.
 *
 * `tenants` stays as a route alias so the deployed web build keeps working
 * across the upgrade.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller(['platform', 'tenants'])
@AuthorizedInHandler('platform-admin')
@UseGuards(JwtAuthGuard)
export class TenantsController {
  constructor(
    private readonly tenantsService: TenantsService,
    private readonly acl: AccessControlService,
  ) {}

  @Get()
  async findAll(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.tenantsService.findAll() };
  }

  @Get(':id')
  async findOne(@Actor() actor: ActorContext, @Param('id') id: string) {
    this.acl.assertPlatformAdmin(actor);
    // 0.199 (§193): a pre-0.199 logo link is never handed to the page; logoNeedsUpload says one is stored.
    const t = await this.tenantsService.findOne(id);
    return { success: true, data: { ...t, branding: publicBranding(t.branding) } };
  }

  @Patch(':id')
  async update(
    @Actor() actor: ActorContext,
    @Param('id') id: string,
    @Body() dto: UpdateTenantDto,
  ) {
    this.acl.assertPlatformAdmin(actor);
    const t = await this.tenantsService.update(id, actor.userId, dto);
    return { success: true, data: { ...t, branding: publicBranding(t.branding) } };
  }

  @Patch(':id/branding')
  async updateBranding(
    @Actor() actor: ActorContext,
    @Param('id') id: string,
    @Body() dto: UpdateBrandingDto,
  ) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: publicBranding(await this.tenantsService.updateBranding(id, actor.userId, dto)) };
  }

  @Patch(':id/settings')
  async updateSettings(
    @Actor() actor: ActorContext,
    @Param('id') id: string,
    @Body() dto: UpdateSettingsDto,
  ) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.tenantsService.updateSettings(id, actor.userId, dto) };
  }

  @Patch(':id/branding/logo')
  // Before the interceptor, not after: see PlatformAdminGuard.
  @UseGuards(PlatformAdminGuard)
  @UseInterceptors(
    // 0.325.5 (§351): held in memory and judged by its bytes, then written by
    // the API itself. It used to be streamed to the served directory under the
    // extension of the type the browser claimed, so any bytes declared as an
    // image were stored and served as one.
    FileInterceptor('file', {
      storage: memoryStorage(),
      fileFilter: (_req, file, cb) => {
        cb(null, Object.prototype.hasOwnProperty.call(MIME_EXT, file.mimetype));
      },
      limits: { fileSize: LOGO_UPLOAD_MAX_BYTES, files: 1, fields: 0, parts: 1 },
    }),
  )
  async uploadLogo(@Actor() actor: ActorContext, @UploadedFile() file: Express.Multer.File) {
    this.acl.assertPlatformAdmin(actor);
    if (!file?.buffer?.length) throw new BadRequestException('No valid image file provided (JPEG/PNG/GIF/WebP, max 2 MB)');
    if (file.buffer.length > LOGO_UPLOAD_MAX_BYTES) throw new BadRequestException('The image is larger than 2 MB.');
    const kind = sniff(file.buffer);
    if (kind.kind !== 'image') throw new BadRequestException('The file is not a JPEG, PNG, GIF or WebP image.');
    const filename = `${Date.now()}-${randomBytes(16).toString('hex')}.${kind.ext}`;
    fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o755 });
    // A temporary name of its own, created exclusively, then renamed into place.
    const tmp = path.join(UPLOAD_DIR, `.${randomBytes(8).toString('hex')}.part`);
    try {
      fs.writeFileSync(tmp, file.buffer, { flag: 'wx', mode: 0o644 });
      fs.renameSync(tmp, path.join(UPLOAD_DIR, filename));
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch { /* nothing to clean up */ }
      throw e;
    }
    return { success: true, data: { url: `/uploads/logos/${filename}` } };
  }
}

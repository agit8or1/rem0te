import {
  Body,
  Controller,
  Get,
  Patch,
  UseGuards,
} from '@nestjs/common';
import { IsOptional } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { AdminService } from './admin.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { PlatformSettingsService } from '../platform/platform-settings.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

class PlatformSettingsDto {
  @IsOptional() @StrictBoolean() quickConnectEnabled?: boolean;
  @IsOptional() @StrictBoolean() quickConnectWindows?: boolean;
  @IsOptional() @StrictBoolean() quickConnectMacos?: boolean;
  @IsOptional() @StrictBoolean() quickConnectLinux?: boolean;
}

/**
 * Platform-operator surface. Every route here asserts Platform Admin
 * explicitly — none of it is business-scoped, so there is no scope to fall
 * back on if the check were forgotten.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('admin')
@AuthorizedInHandler('platform-admin')
@UseGuards(JwtAuthGuard)
export class AdminController {
  constructor(
    private readonly adminService: AdminService,
    private readonly acl: AccessControlService,
    private readonly platformSettings: PlatformSettingsService,
  ) {}

  @Get('status')
  async getStatus(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.adminService.getStatus(actor) };
  }

  // ── Platform settings ─────────────────────────────────────────────────────

  @Get('platform-settings')
  async getPlatformSettings(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.platformSettings.get() };
  }

  @Patch('platform-settings')
  async updatePlatformSettings(@Actor() actor: ActorContext, @Body() dto: PlatformSettingsDto) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.platformSettings.update(actor, dto) };
  }

  // ── Unassigned devices ────────────────────────────────────────────────────

  @Get('unassigned-devices')
  async listUnassigned(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: await this.adminService.getUnassignedDevices() };
  }

  // POST unassigned-devices/:id/assign was removed in 0.57: it set the
  // business with no fresh sign-in, no site and an ENDPOINT_UPDATED audit row.
  // Adoption (POST /adoption/devices/assign, AdoptionService) replaces it.

  // GET /admin/search was removed in 0.31.2. It scoped computers by business
  // alone, so a Business User found computers granted only to others (name,
  // hostname, IP, RustDesk ID) and a technician restricted to named computers
  // found every one in the business. Nothing in the web app called it.
  // GET /search (SearchService, 0.33) replaces it, built from each list's own rule.
}

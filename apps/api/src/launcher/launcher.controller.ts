import {
  Controller, Post, Get, Patch, Param, Body, Req,
  UseGuards, HttpCode, HttpStatus,
} from '@nestjs/common';
import { Request } from 'express';
import { LauncherService } from './launcher.service';
import { IssueLauncherTokenDto, LauncherReportDto } from './dto/launcher.dto';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Public } from '../common/decorators/public.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('launcher')
@AuthorizedInHandler('service')
export class LauncherController {
  constructor(private readonly launcher: LauncherService) {}

  // Decided in the service: a preset-backed technician holds no
  // computers:connect, and members are still required to.
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('token')
  @UseGuards(JwtAuthGuard)
  async issueToken(@Actor() actor: ActorContext, @Body() dto: IssueLauncherTokenDto) {
    const result = await this.launcher.issueToken(actor, dto);
    return { success: true, data: result };
  }

  @ObjectScope('credential', 'endpoint', 'owner')
  @Get('validate')
  @Public()
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async validateToken(@Req() req: Request) {
    // Header only. A `?token=` fallback was accepted too, and a query string
    // is written to the reverse proxy's access log — a bearer credential in
    // a log file. The launcher has always sent the header.
    const authHeader = req.headers['authorization'];
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : undefined;

    if (!token) {
      return { success: false, message: 'No token provided' };
    }

    const ip = req.ip ?? req.socket?.remoteAddress;
    const result = await this.launcher.validateToken(token, ip);
    return { success: true, data: result };
  }

  /**
   * 0.200.0 (§195): the launcher's stage reports for the one session its report
   * credential (handed out by validate) names. Public, as validate is: the
   * launcher has no session. The credential is the bearer header only, never
   * a query string, and it is accepted nowhere else.
   */
  // §196: the report credential is the scope: its row names the one session.
  @ObjectScope('credential')
  @Post('report')
  @Public()
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async report(@Req() req: Request, @Body() dto: LauncherReportDto) {
    const authHeader = req.headers['authorization'];
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : undefined;
    return { success: true, data: await this.launcher.recordReport(token, dto) };
  }

  @Patch('token/:id/revoke')
  @UseGuards(JwtAuthGuard, CapabilitiesGuard)
  @RequireCapability(CAP.COMPUTERS_CONNECT)
  @HttpCode(HttpStatus.OK)
  async revokeToken(@Actor() actor: ActorContext, @Param('id') id: string) {
    const result = await this.launcher.revokeToken(actor, id);
    return { success: true, data: result };
  }
}

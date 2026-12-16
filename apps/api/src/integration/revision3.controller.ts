import { Controller, Get, HttpCode, Param, Post, Query, Req, Res, UseFilters, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { Throttle } from '@nestjs/throttler';
import { Public } from '../common/decorators/public.decorator';
import { THROTTLER_BURST, THROTTLER_MAIN } from '../common/throttling';
import { IntegrationExceptionFilter } from './errors';
import { IntegrationAuthGuard, type IntegrationRequest } from './integration-auth.guard';
import { IntegrationRevision3Service } from './revision3.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval } from '../common/decorators/route-controls.decorator';

const DELEGATION_HEADER = 'rem0te-delegation';
const IDEMPOTENCY_HEADER = 'idempotency-key';

/**
 * Contract ticket-rmm-v1 revision 3 (0.158, cs.revision3): diagnostics (P2,
 * P3), fixes (P4, P5), remote launch links (P6), handoffs (P7) and the
 * computer summary (P10). Every route is behind the signature guard and needs
 * a delegation token for a mapped technician; nothing here runs, approves or
 * opens anything by itself (IntegrationRevision3Service says how).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'owner', 'peer')
@Controller('api/integration/v1')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
@Throttle({ [THROTTLER_BURST]: { limit: 100, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 3000, ttl: 60_000 } })
export class IntegrationRevision3Controller {
  constructor(private readonly r3: IntegrationRevision3Service) {}

  @ObjectScope('endpoint', 'filtered', 'owner', 'peer')
  @Post('diagnostics/requests')
  @HttpCode(202)
  async diagnostic(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    const out = await this.r3.requestDiagnostic(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER), req.headers[IDEMPOTENCY_HEADER]);
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.view;
  }

  @Get('diagnostics/requests/:request_id')
  async getDiagnostic(@Req() req: IntegrationRequest, @Param('request_id') id: string) {
    return this.r3.getDiagnostic(req.integrationPeer!, id, header(req, DELEGATION_HEADER));
  }

  @Get('diagnostics/requests/:request_id/events')
  async diagnosticEvents(@Req() req: IntegrationRequest, @Param('request_id') id: string, @Query('after') after?: string) {
    return this.r3.events(req.integrationPeer!, 'diagnostic', id, after && /^\d{1,9}$/.test(after) ? Number(after) : 0, header(req, DELEGATION_HEADER));
  }

  @SignedApproval('plan')
  @ObjectScope('customer', 'endpoint', 'owner', 'peer')
  @Post('fixes')
  @HttpCode(201)
  async fix(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    const out = await this.r3.requestFix(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER), req.headers[IDEMPOTENCY_HEADER]);
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.view;
  }

  @Get('fixes/:request_id')
  async getFix(@Req() req: IntegrationRequest, @Param('request_id') id: string) {
    return this.r3.getFix(req.integrationPeer!, id, header(req, DELEGATION_HEADER));
  }

  @Get('fixes/:request_id/events')
  async fixEvents(@Req() req: IntegrationRequest, @Param('request_id') id: string, @Query('after') after?: string) {
    return this.r3.events(req.integrationPeer!, 'fix', id, after && /^\d{1,9}$/.test(after) ? Number(after) : 0, header(req, DELEGATION_HEADER));
  }

  @Post('remote/launch')
  @HttpCode(201)
  async launch(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    const out = await this.r3.requestLaunch(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER), req.headers[IDEMPOTENCY_HEADER]);
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.view;
  }

  @ObjectScope('customer', 'endpoint', 'owner', 'peer')
  @Post('handoffs')
  @HttpCode(201)
  async handoff(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    const out = await this.r3.recordHandoff(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER), req.headers[IDEMPOTENCY_HEADER]);
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.view;
  }

  @ObjectScope('endpoint', 'filtered', 'owner', 'peer')
  @Get('computers/:endpoint_id/summary')
  async summary(@Req() req: IntegrationRequest, @Param('endpoint_id') id: string, @Query('organization_id') org?: string) {
    return this.r3.summary(req.integrationPeer!, id, org, header(req, DELEGATION_HEADER));
  }
}

function header(req: IntegrationRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

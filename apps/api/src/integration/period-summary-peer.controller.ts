import { Controller, Get, Param, Query, Req, Res, UseFilters, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { Throttle } from '@nestjs/throttler';
import { Public } from '../common/decorators/public.decorator';
import { THROTTLER_BURST, THROTTLER_MAIN } from '../common/throttling';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { HDR } from './crypto';
import { IntegrationExceptionFilter } from './errors';
import { IntegrationAuthGuard, type IntegrationRequest } from './integration-auth.guard';
import { PeriodSummaryPeerService } from './period-summary-peer.service';
import { signResponse } from './signer';

const DELEGATION_HEADER = 'rem0te-delegation';

/**
 * 0.296 (§303): PROPOSED P32, period summaries and device change history for
 * ClientSt0r (INTEGRATION_COORDINATION.md §12N, NOT AGREED), behind P19's
 * double opt-in. Read only: two GETs, each behind the signature guard, each
 * needing a single-use delegation token for a technician mapped in the
 * organization asked for (PeriodSummaryPeerService says the rest). With the
 * feature off on either side both routes are 404.
 *
 * Each 200 body is serialised here, once, and signed `rem0te-http-resp-v1`
 * over the request's nonce and those exact bytes with rem0te's integration
 * key (`rem0te-key-id: rem0te/<kid>`, `rem0te-response-signature`), as P24's
 * reads are. An error goes through the contract's filter, unsigned.
 */
@NoStepUp()
@NoSignedApproval()
@Controller('api/integration/v1')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
@Throttle({ [THROTTLER_BURST]: { limit: 20, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 600, ttl: 60_000 } })
export class IntegrationPeriodSummaryController {
  constructor(private readonly summaries: PeriodSummaryPeerService) {}

  @ObjectScope('customer', 'filtered', 'owner', 'peer')
  @Get('organizations/:organization_id/period-summary')
  async periodSummary(@Req() req: IntegrationRequest, @Res() res: Response, @Param('organization_id') org: string, @Query('from') from?: string, @Query('to') to?: string) {
    signed(req, res, await this.summaries.periodSummary(req.integrationPeer!, org, from, to, header(req, DELEGATION_HEADER)));
  }

  @ObjectScope('endpoint', 'owner', 'peer')
  @Get('computers/:endpoint_id/changes')
  async changes(@Req() req: IntegrationRequest, @Res() res: Response, @Param('endpoint_id') id: string, @Query('organization_id') org?: string, @Query('after') after?: string) {
    signed(req, res, await this.summaries.changes(req.integrationPeer!, id, org, after, header(req, DELEGATION_HEADER)));
  }
}

/** Serialise once, sign those bytes over the request's nonce, send exactly them. */
function signed(req: IntegrationRequest, res: Response, payload: unknown) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  const nonce = String(req.headers[HDR.nonce] ?? '');
  const s = signResponse(nonce, body);
  res.status(200);
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader(HDR.keyId, s.keyIdHeader);
  res.setHeader(HDR.responseSignature, s.signature);
  res.setHeader('cache-control', 'no-store');
  res.end(body);
}

function header(req: IntegrationRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

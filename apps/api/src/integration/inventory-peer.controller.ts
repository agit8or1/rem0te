import { Controller, Get, Param, Query, Req, Res, UseFilters, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { Throttle } from '@nestjs/throttler';
import { Public } from '../common/decorators/public.decorator';
import { THROTTLER_BURST, THROTTLER_MAIN } from '../common/throttling';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { HDR } from './crypto';
import { IntegrationExceptionFilter } from './errors';
import { IntegrationAuthGuard, type IntegrationRequest } from './integration-auth.guard';
import { InventoryPeerService } from './inventory-peer.service';
import { signResponse } from './signer';

const DELEGATION_HEADER = 'rem0te-delegation';

/**
 * 0.289 (§296): PROPOSED P24, signed inventory snapshots for ClientSt0r
 * (INTEGRATION_COORDINATION.md §12F, NOT AGREED), behind P19's double opt-in.
 * Read only: three GETs, each behind the signature guard, each needing a
 * single-use delegation token with scope `inventory:read` for a technician
 * mapped in the organization asked for (InventoryPeerService says the rest).
 * With the feature off on either side every route is 404.
 *
 * Each 200 body is serialised here, once, and signed `rem0te-http-resp-v1`
 * over the request's nonce and those exact bytes with rem0te's integration
 * key (`rem0te-key-id: rem0te/<kid>`, `rem0te-response-signature`). An error
 * goes through the contract's filter, unsigned, as every other route's does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner', 'peer')
@Controller('api/integration/v1/inventory')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
@Throttle({ [THROTTLER_BURST]: { limit: 20, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 600, ttl: 60_000 } })
export class IntegrationInventoryController {
  constructor(private readonly inventory: InventoryPeerService) {}

  @Get('snapshots')
  async list(@Req() req: IntegrationRequest, @Res() res: Response, @Query('organization_id') org?: string, @Query('after') after?: string) {
    signed(req, res, await this.inventory.list(req.integrationPeer!, org, after, header(req, DELEGATION_HEADER)));
  }

  @Get('snapshots/:snapshot_id')
  async page(@Req() req: IntegrationRequest, @Res() res: Response, @Param('snapshot_id') id: string, @Query('organization_id') org?: string, @Query('cursor') cursor?: string) {
    signed(req, res, await this.inventory.page(req.integrationPeer!, org, id, cursor, header(req, DELEGATION_HEADER)));
  }

  @Get('events')
  async events(@Req() req: IntegrationRequest, @Res() res: Response, @Query('organization_id') org?: string, @Query('after') after?: string) {
    const n = after && /^\d{1,9}$/.test(after) ? Number(after) : 0;
    signed(req, res, await this.inventory.events(req.integrationPeer!, org, n, header(req, DELEGATION_HEADER)));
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

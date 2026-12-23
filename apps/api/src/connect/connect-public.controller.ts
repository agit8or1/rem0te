import { Controller, Get, Header, HttpCode, Param, Post, Req, Res, UseFilters } from '@nestjs/common';
import type { Request, Response } from 'express';
import { Public } from '../common/decorators/public.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import { ConnectInboundService } from './connect-inbound.service';
import { ConnectService } from './connect.service';
import { ConnectProtocolFilter, oauthError, protocolError } from './connect-errors';

/**
 * The Agit8or Connect protocol surface (0.271, §274): the routes a paired or
 * pairing peer calls, under /api/v1/connect. None of them uses a session:
 * each authenticates itself the way the protocol says (a pairing code, a
 * signed JWS, a private_key_jwt assertion with DPoP, a DPoP-bound token, a
 * signed event), after the two-layer source policy admitted the caller.
 * With AGIT8OR_CONNECT not `on` every route answers 404.
 *
 * Exposing these to the internet is an operator's decision (api.env and the
 * reverse proxy), never a console setting: the owner's rule is that no new
 * network service goes live in production without explicit approval.
 */
@NoStepUp()
@NoSignedApproval()
@UseFilters(ConnectProtocolFilter)
@Controller('connect')
export class ConnectPublicController {
  constructor(private readonly inbound: ConnectInboundService, private readonly connect: ConnectService) {}

  private static async run<T>(fn: () => Promise<T>): Promise<T> {
    try { return await fn(); } catch (e) { throw protocolError(e); }
  }

  @Get('.well-known/agit8or-connect')
  @Public()
  @ObjectScope('none')
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  discovery(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.discovery(req.ip));
  }

  /**
   * The conventional Quick Connect entry point (spec §5.2): a browser page,
   * so it is a 303 to the console's own review page on the same origin, which
   * needs the normal sign-in. It verifies nothing and fetches nothing.
   */
  @Get('agit8or-connect/qc-authorize')
  @Public()
  @ObjectScope('none')
  @RateLimit(30)
  @Header('Cache-Control', 'no-store')
  qcAuthorize(@Req() req: Request, @Res() res: Response) {
    if (!this.connect.enabled()) { res.status(404).json({ error: { code: 'not_found', message: '' } }); return; }
    const q = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
    res.redirect(303, `/settings/integrations/connected-applications/authorize${q.length <= 6000 ? q : ''}`);
  }

  @Get('v1/health')
  @Public()
  @ObjectScope('none')
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  health(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.health(req.ip));
  }

  @Post('v1/pairing/requests')
  @Public()
  @ObjectScope('credential')
  @HttpCode(202)
  @RateLimit(20)
  @Header('Cache-Control', 'no-store')
  pairing(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.pairing(req.ip, req.body));
  }

  @Post('v1/pairing/requests/:requestId/status')
  @Public()
  @ObjectScope('credential')
  @HttpCode(200)
  @RateLimit(30)
  @Header('Cache-Control', 'no-store')
  pairingStatus(@Req() req: Request, @Param('requestId') requestId: string) {
    return ConnectPublicController.run(() => this.inbound.pairingStatus(req.ip, requestId, req.body));
  }

  @Post('v1/qc/exchange')
  @Public()
  @ObjectScope('credential')
  @HttpCode(202)
  @RateLimit(10)
  @Header('Cache-Control', 'no-store')
  qcExchange(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.qcExchange(req.ip, req.body, String(req.headers.dpop ?? '')));
  }

  @Post('v1/token')
  @Public()
  @ObjectScope('credential')
  @HttpCode(200)
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  async token(@Req() req: Request) {
    try { return await this.inbound.token(req.ip, (req.body ?? {}) as Record<string, unknown>, String(req.headers.dpop ?? '')); } catch (e) { throw oauthError(e); }
  }

  @Get('v1/connections/:connectionId/jwks')
  @Public()
  @ObjectScope('none')
  @RateLimit(30)
  @Header('Cache-Control', 'no-store')
  jwks(@Req() req: Request, @Param('connectionId') connectionId: string) {
    return ConnectPublicController.run(() => this.inbound.jwks(req.ip, connectionId));
  }

  @Get('v1/capabilities')
  @Public()
  @ObjectScope('credential')
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  capabilities(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.capabilities(req.ip, req.headers));
  }

  @Post('v1/test')
  @Public()
  @ObjectScope('credential')
  @HttpCode(200)
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  test(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.test(req.ip, req.headers));
  }

  @Post('v1/qc/probe')
  @Public()
  @ObjectScope('credential')
  @HttpCode(200)
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  probe(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.probe(req.ip, req.headers, req.body));
  }

  /** 0.273 (§276, K3): customer-directory/1, exporter side: a DPoP-bound call with customers:discover, the explicit selection only. */
  @Get('v1/customer-directory')
  @Public()
  @ObjectScope('credential')
  @RateLimit(30)
  @Header('Cache-Control', 'no-store')
  customerDirectory(@Req() req: Request) {
    return ConnectPublicController.run(() => this.inbound.customerDirectory(req.ip, req.headers));
  }

  @Post('v1/events')
  @Public()
  @ObjectScope('credential')
  @HttpCode(200)
  @RateLimit(120)
  @Header('Cache-Control', 'no-store')
  events(@Req() req: Request & { rawBody?: Buffer }) {
    return ConnectPublicController.run(() => this.inbound.events(req.ip, req.headers, req.rawBody));
  }
}

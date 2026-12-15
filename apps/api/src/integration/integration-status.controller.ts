import { Controller, Get, Header, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { RateLimit } from '../common/throttling';
import { loadTrust } from './peers';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Whether this server has a ClientSt0r peer at all (0.102, UX P0-5; audit
 * F-4; docs/ux/STANDALONE_REQUIREMENTS.md S-1, S-2).
 *
 * The console reads this to leave out controls that can only ever work with
 * a peer (a notification policy's *Offer alerts to ClientSt0r*), instead of
 * drawing them on a server that has none. It is any signed-in person's, and
 * says only yes or no: no peer id, host or key (Platform Admins read those
 * from `GET /admin/integration/peers`). It reads the peers file the API
 * already loaded, contacts no peer and touches no database, so a down or
 * slow peer changes nothing here (P-3).
 *
 * `readable: false` is a peers file that is named but could not be loaded:
 * configured, and unusable, so a control keeps its place with that reason.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('none')
@AuthorizedInHandler('signed-in')
@Controller('integrations')
@UseGuards(JwtAuthGuard)
export class IntegrationStatusController {
  @Get('status')
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  status() {
    const named = !!process.env.INTEGRATION_PEERS_FILE;
    let peers = 0; let readable = true;
    try { peers = loadTrust()?.peers.size ?? 0; } catch { readable = false; }
    return { success: true, data: { clientst0r: { configured: named && (peers > 0 || !readable), readable } } };
  }
}

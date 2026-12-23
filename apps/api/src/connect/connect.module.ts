import { Module, type OnModuleDestroy, type OnModuleInit, Logger } from '@nestjs/common';
import { ConnectAdminController } from './connect-admin.controller';
import { ConnectPublicController } from './connect-public.controller';
import { ConnectInboundService } from './connect-inbound.service';
import { ConnectService } from './connect.service';
import { ConnectStore } from './connect-store.service';
import { trustedCatalog } from './connect-catalog';
import { connectEnabled, publicBase } from './connect-env';

/**
 * Agit8or Connect host (0.271, §274, K1). Off unless AGIT8OR_CONNECT=on in
 * api.env; with it off nothing is served, swept or drawn. Separate from the
 * ticket-rmm-v1 integration (src/integration), which it neither reads nor
 * changes: revoking one never touches the other (PROTOCOL.md §15).
 */
@Module({
  controllers: [ConnectAdminController, ConnectPublicController],
  providers: [ConnectService, ConnectInboundService, ConnectStore],
})
export class ConnectModule implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Connect');
  private timer: NodeJS.Timeout | null = null;
  constructor(private readonly inbound: ConnectInboundService) {}

  onModuleInit() {
    if (!connectEnabled()) return;
    const cat = trustedCatalog();
    if ('error' in cat) { this.logger.error(`Agit8or Connect stays off: the vendored catalog failed its trust anchor (${cat.error})`); return; }
    if (!publicBase()) { this.logger.error('Agit8or Connect stays off: CONNECT_PUBLIC_BASE is not a canonical https base ending in /api/v1/connect'); return; }
    this.logger.log(`Agit8or Connect on (catalog ${cat.catalog.version})`);
    // Expired single-use values, temporary pairing rules and Quick Connect grants; only ever removes access.
    this.timer = setInterval(() => { this.inbound.sweep().catch((e: Error) => this.logger.warn(`connect sweep: ${e.name}`)); }, 60_000);
    this.timer.unref();
  }

  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }
}

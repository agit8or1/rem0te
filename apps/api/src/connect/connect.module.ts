import { Module, type OnModuleDestroy, type OnModuleInit, Logger } from '@nestjs/common';
import { ConnectAdminController } from './connect-admin.controller';
import { ConnectPublicController } from './connect-public.controller';
import { ConnectInboundService } from './connect-inbound.service';
import { ConnectService } from './connect.service';
import { ConnectStore } from './connect-store.service';
import { trustedCatalog } from './connect-catalog';
import { connectEnabled, publicBase } from './connect-env';
import { ConnectSyncService } from './connect-sync.service';
import { registerTestProfileIfEnabled } from './connect-sync-test-profile';
import { ConnectDirectoryController } from './connect-directory.controller';
import { ConnectDirectoryService } from './connect-directory.service';
import { BusinessesModule } from '../businesses/businesses.module';

/**
 * Agit8or Connect host (0.271, §274, K1). Off unless AGIT8OR_CONNECT=on in
 * api.env; with it off nothing is served, swept or drawn. Separate from the
 * ticket-rmm-v1 integration (src/integration), which it neither reads nor
 * changes: revoking one never touches the other (PROTOCOL.md §15).
 */
@Module({
  // 0.273 (§276, K3): customer-directory/1 (the wizard's routes and the export); businesses are created through BusinessesService.
  imports: [BusinessesModule],
  controllers: [ConnectAdminController, ConnectPublicController, ConnectDirectoryController],
  providers: [ConnectService, ConnectInboundService, ConnectStore, ConnectSyncService, ConnectDirectoryService],
  exports: [ConnectSyncService],
})
export class ConnectModule implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Connect');
  private timer: NodeJS.Timeout | null = null;
  constructor(private readonly inbound: ConnectInboundService, private readonly sync: ConnectSyncService, private readonly directory: ConnectDirectoryService) {}

  onModuleInit() {
    if (!connectEnabled()) return;
    const cat = trustedCatalog();
    if ('error' in cat) { this.logger.error(`Agit8or Connect stays off: the vendored catalog failed its trust anchor (${cat.error})`); return; }
    if (!publicBase()) { this.logger.error('Agit8or Connect stays off: CONNECT_PUBLIC_BASE is not a canonical https base ending in /api/v1/connect'); return; }
    this.logger.log(`Agit8or Connect on (catalog ${cat.catalog.version})`);
    // Expired single-use values, temporary pairing rules and Quick Connect grants; only ever removes access.
    this.timer = setInterval(() => { this.inbound.sweep().catch((e: Error) => this.logger.warn(`connect sweep: ${e.name}`)); }, 60_000);
    this.timer.unref();
    // 0.272 (§275, K2): the sync engine. K2 registers no domain profile; the synthetic one only in a test process
    // (NODE_ENV=test and CONNECT_SYNC_TEST_PROFILE=on). The worker stops with CONNECT_SYNC_SWEEP=off (tests only).
    if (registerTestProfileIfEnabled()) this.logger.warn('Agit8or Connect: the synthetic TEST sync profile is registered (NODE_ENV=test)');
    this.sync.start();
    // 0.273 (§276, K3): scheduled directory previews (counts only, never applied), on the same switch.
    this.directory.start();
  }

  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }
}

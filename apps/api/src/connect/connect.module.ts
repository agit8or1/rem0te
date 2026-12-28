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
import { ConnectTicketsController } from './connect-tickets.controller';
import { ConnectTicketsService } from './connect-tickets.service';
import { registerClientst0rProfile } from './connect-clientst0r';
import { ConnectKillSwitch } from './connect-kill-switch.service';
import { ConnectAssetLinksService } from './connect-asset-links.service';
import { PrismaService } from '../prisma/prisma.service';
import { ConnectAuditTrail } from './connect-audit-trail';
import { loadKey } from '../audit/chain';
import { readFileSync } from 'node:fs';
import type { KeyObject } from 'node:crypto';

/**
 * Agit8or Connect host (0.271, §274, K1). Off unless AGIT8OR_CONNECT=on in
 * api.env; with it off nothing is served, swept or drawn. Separate from the
 * ticket-rmm-v1 integration (src/integration), which it neither reads nor
 * changes: revoking one never touches the other (PROTOCOL.md §15).
 */
@Module({
  // 0.273 (§276, K3): customer-directory/1 (the wizard's routes and the export); businesses are created through BusinessesService.
  imports: [BusinessesModule],
  // 0.274 (§277, K4): rem0te-clientst0r/1, the Alerts and tickets page and the per-business switch from ticket-rmm-v1.
  controllers: [ConnectAdminController, ConnectPublicController, ConnectDirectoryController, ConnectTicketsController],
    // 0.287 (§294, R11): the kill switch and asset links.
  providers: [ConnectService, ConnectInboundService, ConnectStore, ConnectSyncService, ConnectDirectoryService, ConnectTicketsService, ConnectKillSwitch, ConnectAssetLinksService],
  exports: [ConnectSyncService],
})
export class ConnectModule implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Connect');
  private timer: NodeJS.Timeout | null = null;
  private trail: ConnectAuditTrail;
  private checkpointKey: KeyObject | null = null;
  constructor(private readonly inbound: ConnectInboundService, private readonly sync: ConnectSyncService, private readonly directory: ConnectDirectoryService, private readonly store: ConnectStore, prisma: PrismaService) {
    this.trail = new ConnectAuditTrail(prisma);
  }

  /**
   * 0.307 (connect.audit-checkpoints): sealed Connect rows into the protocol's chain, and a signed
   * audit-checkpoint+jwt at its head every AUDIT_CHECKPOINT_INTERVAL_SECONDS when AUDIT_CHECKPOINT_KEY_FILE is set.
   * Stops with the ActivityLog sealer (AUDIT_SEALER=off): with nothing sealed there is nothing to project.
   */
  private auditTrail() {
    if (process.env.AUDIT_SEALER === 'off') return;
    this.trail.tick(this.checkpointKey).catch((e: Error) => this.logger.warn(`connect audit trail: ${e.name}`));
  }

  /** 0.302 (connect.master-key-rewrap): rewrap what is still under CONNECT_MASTER_KEY_PREVIOUS; a no-op without it. */
  private rewrap() {
    this.store.rewrapSealed()
      .then((r) => { if (r.keys || r.verifiers || r.queued || r.failed) this.logger.log(`Agit8or Connect: ${r.keys + r.verifiers} sealed values rewrapped and ${r.queued} queued bodies re-sealed under the current master key, ${r.failed} could not be`); })
      .catch((e: Error) => this.logger.warn(`connect rewrap: ${e.name}`));
  }

  onModuleInit() {
    if (!connectEnabled()) return;
    const cat = trustedCatalog();
    if ('error' in cat) { this.logger.error(`Agit8or Connect stays off: the vendored catalog failed its trust anchor (${cat.error})`); return; }
    if (!publicBase()) { this.logger.error('Agit8or Connect stays off: CONNECT_PUBLIC_BASE is not a canonical https base ending in /api/v1/connect'); return; }
    this.logger.log(`Agit8or Connect on (catalog ${cat.catalog.version})`);
    // Expired single-use values, temporary pairing rules and Quick Connect grants; only ever removes access.
    const keyFile = process.env.AUDIT_CHECKPOINT_KEY_FILE;
    if (keyFile) { try { this.checkpointKey = loadKey(readFileSync(keyFile, 'utf8')).priv; } catch { this.logger.error('Agit8or Connect: AUDIT_CHECKPOINT_KEY_FILE unusable; the Connect audit trail is kept but not checkpointed'); } }
    this.timer = setInterval(() => { this.inbound.sweep().catch((e: Error) => this.logger.warn(`connect sweep: ${e.name}`)); this.rewrap(); this.auditTrail(); }, 60_000);
    this.rewrap();
    this.timer.unref();
    // 0.272 (§275, K2): the sync engine. K2 registers no domain profile; the synthetic one only in a test process
    // (NODE_ENV=test and CONNECT_SYNC_TEST_PROFILE=on). The worker stops with CONNECT_SYNC_SWEEP=off (tests only).
    if (registerTestProfileIfEnabled()) this.logger.warn('Agit8or Connect: the synthetic TEST sync profile is registered (NODE_ENV=test)');
    // 0.274 (§277, K4): the one domain profile, rem0te-clientst0r/1 (alerts and device health out, ticket status in).
    // registerSyncProfile refuses it unless it is in the trusted catalog with a kit-candidate extension.
    try { registerClientst0rProfile(); } catch (e) { this.logger.error(`Agit8or Connect: rem0te-clientst0r/1 not registered (${(e as Error).message})`); }
    this.sync.start();
    // 0.273 (§276, K3): scheduled directory previews (counts only, never applied), on the same switch.
    this.directory.start();
  }

  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }
}

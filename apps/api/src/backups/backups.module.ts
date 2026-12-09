import { Module } from '@nestjs/common';
import { BackupConnectionsController, BackupPushController, BackupsController } from './backups.controller';
import { BackupsService } from './backups.service';
import { BackupIngestService } from './backup-ingest.service';
import { BackupSyncService } from './backup-sync.service';

/**
 * Backups (0.81 Vault, roadmap 4.1; docs/backups.md, invariant §91). The
 * only module that names a backup provider or reaches one, and the only
 * writer of the backup tables. The monitoring sweep reads them for the
 * BACKUP_* monitor kinds.
 */
@Module({
  // Connections before the page's controller: `backups/connections` must not be read as an asset route.
  controllers: [BackupConnectionsController, BackupPushController, BackupsController],
  providers: [BackupsService, BackupIngestService, BackupSyncService],
  // 0.141 (sec.score-health-permissions, §133): the security scores ask assetWhere, as the reader, for a device's backup verdicts.
  exports: [BackupsService],
})
export class BackupsModule {}

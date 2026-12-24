import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { InventorySnapshotsController } from './inventory-snapshots.controller';
import { InventorySnapshotsService } from './inventory-snapshots.service';

/**
 * 0.285 (§292): inventory snapshots. The daily snapshot is a step of the
 * (global) monitoring sweep; PrismaModule, RbacModule and MonitoringModule are
 * global. The public API reads through the exported service.
 */
@Module({
  imports: [AuditModule],
  controllers: [InventorySnapshotsController],
  providers: [InventorySnapshotsService],
  exports: [InventorySnapshotsService],
})
export class InventoryModule {}

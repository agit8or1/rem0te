import { Module } from '@nestjs/common';
import { BackupsModule } from '../backups/backups.module';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { DeviceFeedsController } from './device-feeds.controller';
import { DeviceFeedsService } from './device-feeds.service';

/**
 * Local feeds for ClientSt0r's 19-feature programme (0.286, §293): a device's
 * protection and backup summary (P33's read model), its network facts and its
 * device class suggestion. Read-only, shown locally; nothing is sent to a peer.
 */
@Module({
  imports: [BackupsModule, SecurityCenterModule],
  controllers: [DeviceFeedsController],
  providers: [DeviceFeedsService],
  exports: [DeviceFeedsService],
})
export class DeviceFeedsModule {}

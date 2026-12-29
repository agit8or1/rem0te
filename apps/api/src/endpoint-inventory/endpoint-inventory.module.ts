import { Module } from '@nestjs/common';
import { EndpointInventoryService } from './endpoint-inventory.service';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';

// Shared by two modules that must not import each other: the enrollment
// heartbeat writes what an endpoint reports, and the endpoints API reads it
// back and stages what to collect next.
// 0.126: SecurityCenterModule judges the Linux and macOS agents' security
// facts into findings (§119). It imports neither of the two modules above.
@Module({
  // 0.258 (§260): the read-only agent's UPDATE_SCAN on Linux is mapped into the Linux update inventory.
  imports: [SecurityCenterModule, LinuxUpdatesModule],
  providers: [EndpointInventoryService],
  exports: [EndpointInventoryService],
})
export class EndpointInventoryModule {}

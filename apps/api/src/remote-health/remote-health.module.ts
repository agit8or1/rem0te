import { Global, Module } from '@nestjs/common';
import { RemoteHealthController } from './remote-health.controller';
import { RemoteHealthService } from './remote-health.service';

/** Remote support and agent health (0.171, §161). Global: the stale sweep, Connect and the device list read it. */
@Global()
@Module({
  controllers: [RemoteHealthController],
  providers: [RemoteHealthService],
  exports: [RemoteHealthService],
})
export class RemoteHealthModule {}

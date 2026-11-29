import { Module } from '@nestjs/common';
import { AdminModule } from '../admin/admin.module';
import { SetupController } from './setup.controller';
import { SetupService } from './setup.service';

/** Guided setup (0.96). Reads through AdminModule's posture and status; UpdateTrust, Platform and Actions are global. */
@Module({
  imports: [AdminModule],
  controllers: [SetupController],
  providers: [SetupService],
})
export class SetupModule {}

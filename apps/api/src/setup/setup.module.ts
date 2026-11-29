import { Module } from '@nestjs/common';
import { AdminModule } from '../admin/admin.module';
import { EnrollmentModule } from '../enrollment/enrollment.module';
import { SetupController } from './setup.controller';
import { SetupService } from './setup.service';

/** Guided setup (0.96). Reads through AdminModule's posture and status; UpdateTrust, Platform and Actions are global. */
@Module({
  // EnrollmentModule: its shared hbbs peer snapshot (0.97).
  imports: [AdminModule, EnrollmentModule],
  controllers: [SetupController],
  providers: [SetupService],
})
export class SetupModule {}

import { Module } from '@nestjs/common';
import { AppControlController } from './app-control.controller';
import { AppControlService } from './app-control.service';
import { SecurityCenterModule } from '../security-center/security-center.module';

/** Application control (0.269, §272). ActionsService and SignerClient come from the global ActionsModule, BlackoutService from the global BlackoutModule; SecurityPoliciesService (who may configure a customer) from the Security & Compliance Center. */
@Module({
  imports: [SecurityCenterModule],
  controllers: [AppControlController],
  providers: [AppControlService],
})
export class AppControlModule {}

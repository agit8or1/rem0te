import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { ScriptRunModule } from '../script-run/script-run.module';
import { AutoRemediationController } from './auto-remediation.controller';
import { AutoRemediationService } from './auto-remediation.service';

/**
 * Automatic remediation (0.266, §269). ActionsService and SignerClient come
 * from the global ActionsModule; monitoring, containment, blackouts and group
 * membership from their global modules. Its pass runs inside the monitoring
 * sweep (MonitoringService.addSweepStep).
 */
@Module({
  imports: [AuditModule, ScriptRunModule],
  controllers: [AutoRemediationController],
  providers: [AutoRemediationService],
})
export class AutoRemediationModule {}

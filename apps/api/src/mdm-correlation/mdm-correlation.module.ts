import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { RbacModule } from '../rbac/rbac.module';
import { MdmCorrelationController } from './mdm-correlation.controller';
import { MdmCorrelationService } from './mdm-correlation.service';

/**
 * 0.282 (§289): endpoint ↔ MDM device correlation. Exported for the three
 * callers that change its inputs: the security_baseline report (identity),
 * archiving or moving a computer, and the MDM sync.
 */
@Module({
  imports: [AuditModule, RbacModule],
  controllers: [MdmCorrelationController],
  providers: [MdmCorrelationService],
  exports: [MdmCorrelationService],
})
export class MdmCorrelationModule {}

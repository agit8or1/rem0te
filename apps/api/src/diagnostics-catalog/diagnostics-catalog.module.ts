import { Global, Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { EndpointInventoryModule } from '../endpoint-inventory/endpoint-inventory.module';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { MdmCorrelationModule } from '../mdm-correlation/mdm-correlation.module';
import { DiagnosticsCatalogController, SnapshotScheduleController } from './diagnostics-catalog.controller';
import { DiagnosticsCatalogService } from './diagnostics-catalog.service';

// Global: the enrollment heartbeat hands runs out and takes their results.
@Global()
@Module({
  // 0.120: SecurityCenterModule judges each security check's result into findings (§114).
  // 0.282: MdmCorrelationModule records security_baseline's identity section (§289).
  imports: [AuditModule, EndpointInventoryModule, SecurityCenterModule, MdmCorrelationModule],
  controllers: [DiagnosticsCatalogController, SnapshotScheduleController],
  providers: [DiagnosticsCatalogService],
  exports: [DiagnosticsCatalogService],
})
export class DiagnosticsCatalogModule {}

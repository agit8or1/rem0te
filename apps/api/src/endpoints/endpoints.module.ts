import { Module } from '@nestjs/common';
import { MdmCorrelationModule } from '../mdm-correlation/mdm-correlation.module';
import { ConfigModule } from '@nestjs/config';
import { EndpointsService } from './endpoints.service';
import { TrmmResolverService } from './trmm-resolver.service';
import { EndpointsController, InventoryStateSettingsController } from './endpoints.controller';
import { EndpointListService } from './endpoint-list.service';
import { RotateAfterUseService } from './rotate-after-use.service';
import { AuditModule } from '../audit/audit.module';
import { RbacModule } from '../rbac/rbac.module';
import { EndpointInventoryModule } from '../endpoint-inventory/endpoint-inventory.module';
import { IntegrationLaunchModule } from '../integration/launch.controller';

@Module({
  // 0.282: MdmCorrelationModule, for archive, restore and a business move (§289).
  imports: [AuditModule, RbacModule, ConfigModule, EndpointInventoryModule, IntegrationLaunchModule, MdmCorrelationModule],
  controllers: [EndpointsController, InventoryStateSettingsController],
  providers: [EndpointsService, TrmmResolverService, EndpointListService, RotateAfterUseService],
  exports: [EndpointsService, TrmmResolverService, EndpointListService],
})
export class EndpointsModule {}

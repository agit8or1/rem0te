import { Module } from '@nestjs/common';
import { PublicApiController } from './public-api.controller';
import { ApiKeysModule } from '../apikeys/apikeys.module';
import { BusinessesModule } from '../businesses/businesses.module';
import { UsersModule } from '../users/users.module';
import { EndpointsModule } from '../endpoints/endpoints.module';
import { EnrollmentModule } from '../enrollment/enrollment.module';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { SecurityReadService } from './security-read.service';
import { SecurityRequestsService } from './security-requests.service';

@Module({
  imports: [ApiKeysModule, BusinessesModule, UsersModule, EndpointsModule, EnrollmentModule, SecurityCenterModule],
  controllers: [PublicApiController],
  // 0.149 (§141): DiagnosticsCatalogModule and ContainmentModule are global.
  providers: [SecurityReadService, SecurityRequestsService],
})
export class PublicApiModule {}

import { Module } from '@nestjs/common';
import { LocalAdminController } from './local-admin.controller';
import { LocalAdminService } from './local-admin.service';

/**
 * Local administrator passwords (0.268, §271). ActionsService and
 * SignerClient come from the global ActionsModule, ActorResolverService and
 * AccessControlService from the global RbacModule. Exports nothing: no other
 * module reads an escrowed password (§271).
 */
@Module({
  controllers: [LocalAdminController],
  providers: [LocalAdminService],
})
export class LocalAdminModule {}

import { Module } from '@nestjs/common';
import { EffectivePermissionsController } from './effective-permissions.controller';
import { EffectivePermissionsService } from './effective-permissions.service';

/** Effective permissions (0.172, §162). The ACL, the actor resolver and the technician resolver come from the global RbacModule. */
@Module({
  controllers: [EffectivePermissionsController],
  providers: [EffectivePermissionsService],
})
export class EffectivePermissionsModule {}

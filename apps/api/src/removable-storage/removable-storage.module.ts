import { Module } from '@nestjs/common';
import { RemovableStorageController } from './removable-storage.controller';
import { RemovableStorageService } from './removable-storage.service';
import { SecurityCenterModule } from '../security-center/security-center.module';

/** Removable storage (0.267, §270). ActionsService and SignerClient come from the global ActionsModule; the policy requirement from the Security & Compliance Center. */
@Module({
  imports: [SecurityCenterModule],
  controllers: [RemovableStorageController],
  providers: [RemovableStorageService],
})
export class RemovableStorageModule {}

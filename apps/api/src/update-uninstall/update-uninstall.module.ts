import { Module } from '@nestjs/common';
import { UpdateUninstallController } from './update-uninstall.controller';
import { UpdateUninstallService } from './update-uninstall.service';

/** Uninstalling an installed Windows update (0.252, §253). ActionsService and SignerClient come from the global ActionsModule. */
@Module({
  controllers: [UpdateUninstallController],
  providers: [UpdateUninstallService],
})
export class UpdateUninstallModule {}

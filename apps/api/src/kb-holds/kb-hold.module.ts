import { Global, Module } from '@nestjs/common';
import { KbHoldController } from './kb-hold.controller';
import { KbHoldService } from './kb-hold.service';

// Global: ActionsService (createPlan), PatchingService and the patch policy sweep read it.
@Global()
@Module({ controllers: [KbHoldController], providers: [KbHoldService], exports: [KbHoldService] })
export class KbHoldModule {}

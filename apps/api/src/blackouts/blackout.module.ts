import { Global, Module } from '@nestjs/common';
import { BlackoutController } from './blackout.controller';
import { BlackoutService } from './blackout.service';

// Global: ActionsService (requests and delivery) and the sweeps read activeFor.
@Global()
@Module({ controllers: [BlackoutController], providers: [BlackoutService], exports: [BlackoutService] })
export class BlackoutModule {}

import { Global, Module } from '@nestjs/common';
import { EventCollectionController } from './event-collection.controller';
import { EventCollectionService } from './event-collection.service';

// 0.316 (§327): global so the heartbeat and the device's batch route (enrollment) reach it.
// Prisma, audit, access control and MonitoringAdminService are global.
@Global()
@Module({ controllers: [EventCollectionController], providers: [EventCollectionService], exports: [EventCollectionService] })
export class EventCollectionModule {}

import { Module } from '@nestjs/common';
import { EventLogSearchController } from './event-log-search.controller';
import { EventLogSearchService } from './event-log-search.service';

// 0.265 (§268): Prisma, audit, access control and GroupMembershipService are global.
@Module({ controllers: [EventLogSearchController], providers: [EventLogSearchService] })
export class EventLogSearchModule {}

import { Module } from '@nestjs/common';
import { MonitoringModule } from '../monitoring/monitoring.module';
import { CollaborationController } from './collaboration.controller';
import { PresenceService } from './presence.service';
import { HandoffNotesService } from './handoff-notes.service';

/** Technician collaboration (0.278, §285): presence and handoff notes. Platform, email, audit and RBAC are global. */
@Module({
  imports: [MonitoringModule],
  controllers: [CollaborationController],
  providers: [PresenceService, HandoffNotesService],
})
export class CollaborationModule {}

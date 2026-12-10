import { Module } from '@nestjs/common';
import { AiModule } from '../ai/ai.module';
import { PsaConnectorsController, PsaTicketsController } from './psa.controller';
import { PsaService } from './psa.service';
import { TicketSubjectLinksController } from './subject-links.controller';
import { TicketSubjectLinksService } from './subject-links.service';

/** PSA tickets (0.48): connectors and "Create ticket"; 0.173 (§163) ticket links for findings and device state. */
@Module({
  imports: [AiModule],
  controllers: [PsaConnectorsController, PsaTicketsController, TicketSubjectLinksController],
  providers: [PsaService, TicketSubjectLinksService],
  // 0.51: the tray's support request becomes a ticket through PsaService.
  exports: [PsaService],
})
export class PsaModule {}

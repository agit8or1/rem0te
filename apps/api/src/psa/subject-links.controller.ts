import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Post } from '@nestjs/common';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { TicketSubjectLinksService } from './subject-links.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Ticket links for a computer's security findings and state (0.173,
 * cs.ticket-subject-links, §163). Three routes on their own controller, so
 * the device's tickets routes (0.48) are unchanged. The service resolves
 * scope first: another business's computer is a 404.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint')
@Controller('endpoints/:id/ticket-links')
@AuthorizedInHandler('service')
export class TicketSubjectLinksController {
  constructor(private readonly links: TicketSubjectLinksService) {}

  /** The open links with their freshness, and what could be linked. computers:view. */
  @Get()
  async list(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.links.list(a, id) };
  }

  /** Link a ticket this computer has to a finding on it or to its state. Also needs tickets:create. Sends nothing. */
  @Post()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async link(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.links.link(a, id, body) };
  }

  /** End one open link. tickets:create; never a fresh confirmation. */
  @Delete(':linkId')
  @RateLimit(30)
  async unlink(@Actor() a: ActorContext, @Param('id') id: string, @Param('linkId') linkId: string) {
    return { success: true, data: await this.links.unlink(a, id, linkId) };
  }
}

import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Post, Put, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { Actor } from '../common/decorators/actor.decorator';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { assertFresh } from '../security-controls/review';
import { AiSettingsService } from './ai-settings.service';
import { AiPolicyService } from './ai-policy.service';
import { AiService } from './ai.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Administration → AI (0.48). Platform Admin only (the guard, before anything is
 * read). Saving needs fresh authentication unless a Platform Admin turned
 * its catalog key (ai.settings) off: it holds a provider key and decides where
 * redacted event text goes.
 *
 * 0.263 (§266): the local endpoint list and AI per customer, under the same
 * class guard. Adding an endpoint, and a customer change that can switch AI
 * on, need fresh authentication naming ai.settings; removing an endpoint or
 * switching AI off never does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('ai/settings')
@UseGuards(PlatformAdminGuard)
export class AiSettingsController {
  constructor(private readonly settings: AiSettingsService, private readonly stepUp: StepUpService, private readonly policy: AiPolicyService) {}

  private fresh(req: Request, message: string) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    assertFresh(u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null, { action: 'ai.settings', message });
  }

  @Get()
  async get() { return { success: true, data: await this.settings.get() }; }

  @StepUp('ai.settings')
  @Put()
  @RateLimit(20)
  async put(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    assertFresh(u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null, { action: 'ai.settings', message: 'Confirm it is you to change the AI provider or its key.' });
    return { success: true, data: await this.settings.put(a, body) };
  }

  @Post('test')
  @HttpCode(HttpStatus.OK)
  @RateLimit(5)
  async test(@Actor() a: ActorContext) { return { success: true, data: await this.settings.test(a) }; }

  @Get('local-endpoints')
  async localEndpoints() { return { success: true, data: await this.policy.listEndpoints() }; }

  @StepUp('ai.settings')
  @Post('local-endpoints')
  @RateLimit(20)
  async addLocalEndpoint(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req, 'Confirm it is you to list a local AI endpoint: event text may then be sent to it.');
    return { success: true, data: await this.policy.addEndpoint(a, body) };
  }

  @Delete('local-endpoints/:id')
  @RateLimit(20)
  async removeLocalEndpoint(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.policy.removeEndpoint(a, id) };
  }

  @Get('customer-policy')
  async customerPolicy() { return { success: true, data: await this.policy.policy() }; }

  @StepUp('ai.settings')
  @Put('customer-policy/default')
  @RateLimit(20)
  async setCustomerDefault(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    if (AiPolicyService.enables(body)) this.fresh(req, 'Confirm it is you to switch AI on for customers.');
    return { success: true, data: await this.policy.setDefault(a, body) };
  }

  @StepUp('ai.settings')
  @Put('customer-policy/customers/:customerId')
  @RateLimit(30)
  async setCustomerPolicy(@Actor() a: ActorContext, @Param('customerId') customerId: string, @Body() body: unknown, @Req() req: Request) {
    if (AiPolicyService.enables(body)) this.fresh(req, 'Confirm it is you to switch AI on for this customer.');
    return { success: true, data: await this.policy.setCustomer(a, customerId, body) };
  }
}

/** Ask AI (0.48): availability for everyone signed in, and asking about one entry on one computer. */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint')
@Controller()
@AuthorizedInHandler('service')
export class AiController {
  constructor(private readonly ai: AiService, private readonly settings: AiSettingsService) {}

  /** Whether Ask AI is available, and the provider and model. Never the key or the base URL. */
  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Get('ai/status')
  async status() { return { success: true, data: await this.settings.status() }; }

  @Post('endpoints/:id/ai/explain')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async explain(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.ai.ask(a, id, body) };
  }

  /** 0.263 (§266): whether AI is on for this device's customer, for the button's reason. */
  @Get('endpoints/:id/ai/policy')
  @RateLimit(60)
  async policy(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.ai.policyFor(a, id) };
  }

  /** Exactly what would be sent, redacted. Sends nothing. */
  @Post('endpoints/:id/ai/preview')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async preview(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.ai.preview(a, id, body) };
  }
}

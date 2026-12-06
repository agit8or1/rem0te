import { Module } from '@nestjs/common';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { SecurityWebhooksController } from './security-webhooks.controller';
import { SecurityWebhooksService } from './security-webhooks.service';
import { SecurityWebhookSweepService } from './security-webhook-sweep.service';

/**
 * Security event webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md).
 * Signed events (a control that starts or stops failing, an exception
 * granted or ended, policy drift) queued from the Center's history by a
 * sweep and sent to a business's own HTTPS receivers through safe-https.
 *
 * Its own module and directory, on purpose: the Center (security-center/)
 * makes no outbound call but the vulnerability feed client (§118), and none
 * of its history writers knows a webhook exists. This module only reads
 * that history and writes its own three tables. It imports the Center for
 * SecurityExceptionsService.mayWiden, the whole-business reach rule.
 */
@Module({
  imports: [SecurityCenterModule],
  controllers: [SecurityWebhooksController],
  providers: [SecurityWebhooksService, SecurityWebhookSweepService],
})
export class SecurityWebhooksModule {}

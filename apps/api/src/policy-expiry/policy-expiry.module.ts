import { Global, Module } from '@nestjs/common';
import { PolicyExpiryService } from './policy-expiry.service';
import { PolicyExpiryController } from './policy-expiry.controller';

/** 0.188 (§178): signed policy expiry, the never-expire exception, reviews and reminders. */
// Global: patching, automation and restart windows all choose an expiry through it.
@Global()
@Module({
  controllers: [PolicyExpiryController],
  providers: [PolicyExpiryService],
  exports: [PolicyExpiryService],
})
export class PolicyExpiryModule {}

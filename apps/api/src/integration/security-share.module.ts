import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { SecurityShareController } from './security-share.controller';
import { SecurityShareService } from './security-share.service';

/**
 * 0.154 (cs.security, PROPOSED P17): a device's security summary sent to a
 * configured ClientSt0r peer that advertises `security_findings_v1`. Its own
 * module, so the integration module does not import the Security Center.
 */
@Module({
  imports: [AuditModule, SecurityCenterModule],
  controllers: [SecurityShareController],
  providers: [SecurityShareService],
})
export class SecurityShareModule {}

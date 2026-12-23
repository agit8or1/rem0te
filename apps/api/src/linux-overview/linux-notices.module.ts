import { Module } from '@nestjs/common';
import { LinuxNoticesService } from './linux-notices.service';

// 0.277 (§284): Linux patching notices. EmailService, PrismaService and AuditService are global.
@Module({ providers: [LinuxNoticesService], exports: [LinuxNoticesService] })
export class LinuxNoticesModule {}

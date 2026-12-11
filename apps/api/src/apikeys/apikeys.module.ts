import { Module } from '@nestjs/common';
import { DiscoveryModule } from '@nestjs/core';
import { ApiKeysService } from './apikeys.service';
import { ApiKeysController } from './apikeys.controller';
import { ApiKeyAuthGuard } from './apikey-auth.guard';
import { PrismaModule } from '../prisma/prisma.module';
import { AuditModule } from '../audit/audit.module';
import { MachineContextInterceptor } from './machine-context.interceptor';
import { ApiKeyRouteInventory } from './route-inventory';

@Module({
  // 0.161 (§152): DiscoveryModule for the route inventory, which refuses to
  // start the API when a route a key can reach declares no access.
  imports: [PrismaModule, AuditModule, DiscoveryModule],
  providers: [ApiKeysService, ApiKeyAuthGuard, MachineContextInterceptor, ApiKeyRouteInventory],
  controllers: [ApiKeysController],
  exports: [ApiKeysService, ApiKeyAuthGuard, MachineContextInterceptor],
})
export class ApiKeysModule {}

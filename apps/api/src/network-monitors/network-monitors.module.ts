import { Module } from '@nestjs/common';
import { NetworkMonitorsController } from './network-monitors.controller';
import { NetworkMonitorsService } from './network-monitors.service';

// 0.270 (§273): MonitoringModule is global (MonitoringService raises and resolves, MonitoringAdminService decides who may configure).
@Module({ controllers: [NetworkMonitorsController], providers: [NetworkMonitorsService] })
export class NetworkMonitorsModule {}

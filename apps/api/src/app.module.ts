import { SecurityControlsModule } from './security-controls/security-controls.module';
import { UpdateTrustModule } from './update-trust/update-trust.module';
import { ActionsModule } from './actions/actions.module';
import { PatchingModule } from './patching/patching.module';
import { TasksModule } from './tasks/tasks.module';
import { ContainmentModule } from './containment/containment.module';
import { AuditChainModule } from './audit/audit-chain.module';
import { MonitoringModule } from './monitoring/monitoring.module';
import { EmailModule } from './email/email.module';
import { AiModule } from './ai/ai.module';
import { PsaModule } from './psa/psa.module';
import { WarrantyModule } from './warranty/warranty.module';
import { BackupsModule } from './backups/backups.module';
import { MetricsModule } from './metrics/metrics.module';
import { RetentionModule } from './retention/retention.module';
import { ChatModule } from './chat/chat.module';
import { CollaborationModule } from './collaboration/collaboration.module';
import { MdmCorrelationModule } from './mdm-correlation/mdm-correlation.module';
import { ClientUpdatesModule } from './client-updates/client-updates.module';
import { GroupPolicyModule } from './group-policy/group-policy.module';
import { RemoteAccessModule } from './remote-access/remote-access.controller';
import { HealthModule } from './health/health.module';
import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { ThrottlerModule } from '@nestjs/throttler';
import { APP_GUARD, APP_FILTER, DiscoveryModule } from '@nestjs/core';
import { PermissionsGuard } from './common/guards/permissions.guard';
import { RouteAccessInventory } from './common/route-access-inventory';
import { RouteControlsInventory } from './common/route-controls-inventory';
import { JwtAuthGuard } from './common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from './common/guards/capabilities.guard';
import { BURST_DEFAULT, MAIN_DEFAULT, THROTTLER_BURST, THROTTLER_MAIN } from './common/throttling';
import { KeyAwareThrottlerGuard } from './common/key-throttler.guard';

import configuration from './config/configuration';
import { GlobalExceptionFilter } from './common/filters/global-exception.filter';

import { PrismaModule } from './prisma/prisma.module';
import { CommonModule } from './common/common.module';
import { AuthModule } from './auth/auth.module';
import { StepUpModule } from './auth/step-up.service';
import { ConfirmPolicyModule } from './security-controls/confirm-policy.module';
import { MfaModule } from './mfa/mfa.module';
import { RbacModule } from './rbac/rbac.module';
import { AuditModule } from './audit/audit.module';
import { TenantsModule } from './tenants/tenants.module';
import { UsersModule } from './users/users.module';
import { BusinessesModule } from './businesses/businesses.module';
import { SitesModule } from './sites/sites.module';
import { EndpointsModule } from './endpoints/endpoints.module';
import { InventoryModule } from './inventory/inventory.module';
import { SessionsModule } from './sessions/sessions.module';
import { SessionEventsModule } from './sessions/session-events.module';
import { RemoteHealthModule } from './remote-health/remote-health.module';
import { DeviceFeedsModule } from './device-feeds/device-feeds.module';
import { LauncherModule } from './launcher/launcher.module';
import { EnrollmentModule } from './enrollment/enrollment.module';
import { NotesModule } from './notes/notes.module';
import { DashboardModule } from './dashboard/dashboard.module';
import { ReportsModule } from './reports/reports.module';
import { SearchModule } from './search/search.module';
import { PendingApprovalsModule } from './pending-approvals/pending-approvals.module';
import { NavigationModule } from './navigation/navigation.module';
import { GeoipModule } from './geoip/geoip.module';
import { AdminModule } from './admin/admin.module';
import { SetupModule } from './setup/setup.module';
import { OnboardingModule } from './onboarding/onboarding.module';
import { DiagnosticsModule } from './diagnostics/diagnostics.module';
import { DiagnosticsCatalogModule } from './diagnostics-catalog/diagnostics-catalog.module';
import { ScriptLibraryModule } from './script-library/script-library.module';
import { ScriptRunModule } from './script-run/script-run.module';
import { SoftwareModule } from './software/software.module';
import { AutomationModule } from './automation/automation.module';
import { AutoRemediationModule } from './auto-remediation/auto-remediation.module';
import { PolicyExpiryModule } from './policy-expiry/policy-expiry.module';
import { RestartWindowsModule } from './restart-windows/restart-windows.module';
import { BlackoutModule } from './blackouts/blackout.module';
import { NetworkMonitorsModule } from './network-monitors/network-monitors.module';
import { KbHoldModule } from './kb-holds/kb-hold.module';
import { LinuxUpdatesModule } from './linux-updates/linux-updates.module';
import { ThirdPartyPatchingModule } from './third-party-patching/third-party-patching.module';
import { LocalAdminModule } from './local-admin/local-admin.module';
import { LinuxMaintenanceModule } from './linux-maintenance/linux-maintenance.module';
import { SessionRecordingsModule } from './session-recordings/session-recordings.module';
import { EventLogSearchModule } from './event-log-search/event-log-search.module';
import { EventCollectionModule } from './event-log-collection/event-collection.module';
import { ConnectModule } from './connect/connect.module';
import { ProxmoxModule } from './proxmox/proxmox.module';
import { LinuxOverviewModule } from './linux-overview/linux-overview.module';
import { LinuxNoticesModule } from './linux-overview/linux-notices.module';
import { DeviceControlModule } from './device-control/device-control.module';
import { AgentRemovalModule } from './agent-removal/agent-removal.module';
import { UpdateUninstallModule } from './update-uninstall/update-uninstall.module';
import { RemovableStorageModule } from './removable-storage/removable-storage.module';
import { AppControlModule } from './app-control/app-control.module';
import { DeviceViewsModule } from './device-views/device-views.module';
import { AdoptionModule } from './adoption/adoption.module';
import { AgentUpgradeModule } from './agent-upgrade/agent-upgrade.module';
import { AgentAutoUpdateModule } from './agent-auto-update/agent-auto-update.module';
import { AgentAutoMigrationModule } from './agent-auto-migration/agent-auto-migration.module';
import { MsaModule } from './msa/msa.module';
import { MsaGrantsModule } from './msa/msa-grants.module';
import { RemoteOpsModule } from './remote-ops/remote-ops.module';
// 0.80 Tablet: mobile devices through an MDM provider (read-only, §90).
import { MdmModule } from './mdm/mdm.module';
import { SupportRequestsModule } from './support-requests/support-requests.module';
import { OffboardingModule } from './offboarding/offboarding.module';
import { AccessRevocationEventsModule } from './offboarding/access-revocation-events';
import { SessionTermsEventsModule } from './security-controls/session-narrowing';
import { SsoModule } from './sso/sso.module';
import { PasskeysModule } from './passkeys/passkeys.module';
import { UpdateRolloutModule } from './admin/update-rollout.service';
import { PublicModule } from './public/public.module';
import { ApiKeysModule } from './apikeys/apikeys.module';
import { PublicApiModule } from './public-api/public-api.module';
import { SecurityWebhooksModule } from './security-webhooks/security-webhooks.module';
import { PlatformModule } from './platform/platform.module';
import { QuickConnectModule } from './quick-connect/quick-connect.module';
import { SupportInvitationsModule } from './support-invitations/support-invitations.module';
import { DownloadsModule } from './downloads/downloads.module';
import { TechniciansModule } from './technicians/technicians.module';
import { EffectivePermissionsModule } from './effective-permissions/effective-permissions.module';
import { InstallDetectModule } from './install-detect/install-detect.module';
import { IntegrationModule } from './integration/integration.module';
import { SecurityShareModule } from './integration/security-share.module';
import { TrayModule } from './tray/tray.module';

@Module({
  imports: [
    // 0.176 (§166): for the route access inventory, which refuses to start the
    // API when a route declares no access.
    DiscoveryModule,
    ConfigModule.forRoot({
      isGlobal: true,
      load: [configuration],
      envFilePath: ['.env'],
    }),
    // Names matter: a route's @Throttle/RateLimit override is matched to a
    // throttler by name, and an override naming a throttler that does not
    // exist is silently ignored. Both names come from common/throttling.ts,
    // which is also where RateLimit() builds its key.
    ThrottlerModule.forRoot([
      { name: THROTTLER_BURST, ...BURST_DEFAULT },
      { name: THROTTLER_MAIN, ...MAIN_DEFAULT },
    ]),
    PrismaModule,
    CommonModule,
    RbacModule,
    AuditModule,
    SecurityControlsModule,
    UpdateTrustModule,
    ActionsModule,
    PatchingModule,
    TasksModule,
    ContainmentModule,
    AuditChainModule,
    MonitoringModule,
    EmailModule,
    AiModule,
    PsaModule,
    WarrantyModule,
    BackupsModule,
    MetricsModule,
    RetentionModule,
    ChatModule,
    CollaborationModule,
    MdmCorrelationModule,
    TrayModule,
    ClientUpdatesModule,
    GroupPolicyModule,
    RemoteAccessModule,
    HealthModule,
    AuthModule,
    StepUpModule,
    ConfirmPolicyModule,
    MfaModule,
    TenantsModule,
    UsersModule,
    BusinessesModule,
    SitesModule,
    EndpointsModule,
    // 0.285 (§292): inventory snapshots and the Inventory counts report.
    InventoryModule,
    SessionsModule,
    SessionEventsModule,
    // 0.207 (§201): who lost access, heard by rotation and Managed Secure Access.
    AccessRevocationEventsModule,
    // 0.235 (§229): the launch policy narrowed, heard by Managed Secure Access.
    SessionTermsEventsModule,
    RemoteHealthModule,
    DeviceFeedsModule,
    LauncherModule,
    EnrollmentModule,
    NotesModule,
    DashboardModule,
    ReportsModule,
    SearchModule,
    PendingApprovalsModule,
    NavigationModule,
    GeoipModule,
    AdminModule,
    SetupModule,
    OnboardingModule,
    UpdateRolloutModule,
    DiagnosticsModule,
    DiagnosticsCatalogModule,
    ScriptLibraryModule,
    ScriptRunModule,
    SoftwareModule,
    AutomationModule,
    AutoRemediationModule,
    PolicyExpiryModule,
    RestartWindowsModule,
    BlackoutModule,
    // 0.270 (§273, mon.snmp-network): basic network monitors feeding the existing alerts.
    NetworkMonitorsModule,
    KbHoldModule,
    // 0.258 (§260): Linux update inventory, approval rules and package approvals.
    LinuxUpdatesModule,
    // 0.264 (§267): third-party application patching for the curated catalog.
    ThirdPartyPatchingModule,
    // 0.268 (§271): local administrator password rotation with escrow.
    LocalAdminModule,
    // 0.260 (§262): Linux maintenance schedules, decided in the patch policy sweep.
    LinuxMaintenanceModule,
    SessionRecordingsModule,
    // 0.265 (§268): central event-log search over what the server stores.
    EventLogSearchModule,
    // 0.316 (§327): event log collection, a per-customer opt-in.
    EventCollectionModule,
    // 0.271 (§274): Agit8or Connect host (K1), off unless AGIT8OR_CONNECT=on.
    ConnectModule,
    ProxmoxModule,
    // 0.277 (§283, §284): the Linux patching overview, report and notices.
    LinuxNoticesModule,
    LinuxOverviewModule,
    DeviceControlModule,
    AgentRemovalModule,
    UpdateUninstallModule,
    RemovableStorageModule,
    AppControlModule,
    AgentUpgradeModule,
    AgentAutoUpdateModule,
    AgentAutoMigrationModule,
    MsaModule,
    MsaGrantsModule,
    RemoteOpsModule,
    MdmModule,
    DeviceViewsModule,
    AdoptionModule,
    SupportRequestsModule,
    OffboardingModule,
    SsoModule,
    PasskeysModule,
    PublicModule,
    ApiKeysModule,
    PublicApiModule,
    SecurityWebhooksModule,
    PlatformModule,
    QuickConnectModule,
    SupportInvitationsModule,
    DownloadsModule,
    TechniciansModule,
    EffectivePermissionsModule,
    InstallDetectModule,
    IntegrationModule,
    SecurityShareModule,
  ],
  providers: [
    RouteAccessInventory,
    RouteControlsInventory,
    {
      provide: APP_GUARD,
      // 0.121: the throttler, counting a controller marked
      // @ThrottleByApiKey() per key rather than per client address.
      useClass: KeyAwareThrottlerGuard,
    },
    {
      provide: APP_GUARD,
      useClass: JwtAuthGuard,
    },
    {
      provide: APP_GUARD,
      useClass: PermissionsGuard,
    },
    {
      provide: APP_GUARD,
      useClass: CapabilitiesGuard,
    },
    {
      provide: APP_FILTER,
      useClass: GlobalExceptionFilter,
    },
  ],
})
export class AppModule {}

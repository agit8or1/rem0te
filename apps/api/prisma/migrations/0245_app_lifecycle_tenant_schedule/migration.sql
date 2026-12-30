-- 0.303 (sec.app-lifecycle-exports-tenant-schedule, §142): the owner's
-- decision of 2026-12-27. The End of support view's two exports read a
-- tenant (parseLifecycleQuery), so a Platform Admin may now schedule them at a
-- tenant's level too (reports/schedule-formats.ts TENANT_LEVEL_REPORTS).
-- 0139's CHECK with those two added; its shape is unchanged. No row is touched.
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_tenant_level";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_tenant_level" CHECK (
  "reportTenantId" IS NULL OR (
    "customerId" IS NULL AND "siteId" IS NULL AND "tenantId" = "reportTenantId"
    AND "report" IN ('security-summary', 'security-findings', 'security-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices')
  )
);

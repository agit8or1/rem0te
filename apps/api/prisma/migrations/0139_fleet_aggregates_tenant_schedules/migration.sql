-- 0.150 (§142): the dashboard and the device reports counted in the database
-- (ux.large-fleet-aggregates), and a report schedule at a tenant's level
-- (sec.reports-schedule-tenant-level). The rules in words:
-- docs/server-sizing.md and docs/security-reports.md.

-- ── ux.large-fleet-aggregates ──────────────────────────────────────────────
-- reports/fleet-sql.ts reads a signed patch posture's scan time as
-- COALESCE("patchScannedAt", the posture's own scannedAt), as
-- buildPatchSummary does. Its one writer, recordPatchPosture, always stores
-- "patchScannedAt" with the posture, so the fallback is never reached by what
-- it writes; a string PostgreSQL cannot read as a time is NULL here instead of
-- failing the whole dashboard. It reads only its argument and writes nothing.
CREATE OR REPLACE FUNCTION rem0te_try_timestamptz(t text) RETURNS timestamptz
LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN t::timestamptz;
EXCEPTION WHEN others THEN
  RETURN NULL;
END
$$;

-- ── sec.reports-schedule-tenant-level ──────────────────────────────────────
-- A schedule belongs to one customer, to every customer (both null), or from
-- 0.150 to one tenant: "reportTenantId", a Platform Admin's only, as a
-- tenant's level of the Security & Compliance Center is (§138). Only the
-- Center's three reports read a tenant (parseLevelQuery: the PDF, the findings
-- and the device scores), so only they may name one. A tenant's schedule names
-- no customer and no site, its "tenantId" is that tenant, and it goes with the
-- tenant. No existing row is touched.
ALTER TABLE "ReportSchedule" ADD COLUMN "reportTenantId" TEXT;
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_reportTenantId_fkey"
  FOREIGN KEY ("reportTenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE INDEX "ReportSchedule_reportTenantId_idx" ON "ReportSchedule"("reportTenantId");
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_tenant_level" CHECK (
  "reportTenantId" IS NULL OR (
    "customerId" IS NULL AND "siteId" IS NULL AND "tenantId" = "reportTenantId"
    AND "report" IN ('security-summary', 'security-findings', 'security-devices')
  )
);

-- 0.174 (rep.saved-filters, onb.first-customer, §164; docs/reports.md,
-- docs/setup.md).
--
-- 1. Saved report filters: a named set of one report's own filter keys, a
--    person's ("user") or shared with that customer's readers of the report
--    ("business"). The customer is the row's own column and never a key.
--    Only the keys of apps/api/src/reports/saved-filters.ts SAVED_FILTER_KEYS
--    may be stored, report by report; the service checks every value with the
--    report's own parser before the insert. Written only by
--    SavedFiltersService; a filter grants nothing.
-- 2. The onboarding checklist's optional steps widen by one, the pilot patch
--    policy (OPTIONAL_ONBOARDING_STEPS, in order): a customer whose updates
--    another tool manages may skip it. 0109's CHECK is re-made with it.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SAVED_REPORT_FILTER_CHANGED';

CREATE TABLE "SavedReportFilter" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "ownerId" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "report" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "filters" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SavedReportFilter_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SavedReportFilter_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SavedReportFilter_scope_check" CHECK ("scope" IN ('user', 'business')),
    -- A shared filter belongs to one customer; a personal one may name every customer (a Platform Admin's view).
    CONSTRAINT "SavedReportFilter_business_check" CHECK ("scope" <> 'business' OR "customerId" IS NOT NULL),
    CONSTRAINT "SavedReportFilter_report_check" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'endpoint-health', 'alert-frequency', 'offline-time', 'warranty', 'software-compliance', 'security-findings')),
    CONSTRAINT "SavedReportFilter_name_check" CHECK (char_length("name") BETWEEN 1 AND 80 AND "name" = btrim("name") AND "name" !~ '[[:cntrl:]]'),
    -- Only the report's own keys (SAVED_FILTER_KEYS), and nothing but an object.
    CONSTRAINT "SavedReportFilter_filters_check" CHECK (
      jsonb_typeof("filters") = 'object'
      AND ("filters" - (CASE "report"
            WHEN 'patch-compliance' THEN ARRAY['siteId']
            WHEN 'agent-coverage' THEN ARRAY['siteId', 'silentDays']
            WHEN 'endpoint-health' THEN ARRAY['siteId', 'silentDays']
            WHEN 'alert-frequency' THEN ARRAY['siteId', 'days']
            WHEN 'offline-time' THEN ARRAY['siteId', 'days']
            WHEN 'warranty' THEN ARRAY['siteId']
            WHEN 'software-compliance' THEN ARRAY['siteId']
            WHEN 'security-findings' THEN ARRAY['siteId', 'status', 'severity', 'category', 'controlId']
            ELSE ARRAY[]::TEXT[] END)::TEXT[]) = '{}'::jsonb
    )
);

CREATE INDEX "SavedReportFilter_ownerId_report_idx" ON "SavedReportFilter"("ownerId", "report");
CREATE INDEX "SavedReportFilter_customerId_report_idx" ON "SavedReportFilter"("customerId", "report");
-- One name per person per report, and one shared name per customer per report.
CREATE UNIQUE INDEX "SavedReportFilter_user_name_key" ON "SavedReportFilter"("ownerId", "report", lower("name")) WHERE "scope" = 'user';
CREATE UNIQUE INDEX "SavedReportFilter_business_name_key" ON "SavedReportFilter"("customerId", "report", lower("name")) WHERE "scope" = 'business';

-- A filter stored for a customer carries that customer's tenant.
CREATE OR REPLACE FUNCTION saved_report_filter_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS NOT NULL AND NEW."tenantId" IS DISTINCT FROM (SELECT "tenantId" FROM "Customer" WHERE "id" = NEW."customerId") THEN
    RAISE EXCEPTION 'A saved report filter carries its customer''s tenant';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER "SavedReportFilter_tenant_trg" BEFORE INSERT OR UPDATE ON "SavedReportFilter"
  FOR EACH ROW EXECUTE FUNCTION saved_report_filter_tenant();

ALTER TABLE "Customer" DROP CONSTRAINT "Customer_onboardingSkipped_check";
ALTER TABLE "Customer" ADD CONSTRAINT "Customer_onboardingSkipped_check"
  CHECK ("onboardingSkipped" <@ ARRAY['site', 'groups', 'pilot_patch']::TEXT[]
         AND cardinality("onboardingSkipped") <= 3);

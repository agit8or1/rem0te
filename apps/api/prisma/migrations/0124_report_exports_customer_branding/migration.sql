-- 0.135 (sec.reports-scheduled-exports, sec.reports-customer-branding, §127;
-- docs/security-reports.md): a report schedule may attach the Center's
-- findings and device-score exports as CSV or JSON, and each customer may
-- have its own name and logo on its own security report.

-- A Business Owner of the customer, or a Platform Admin, changed a customer's
-- report branding (its name, or its logo).
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'CUSTOMER_REPORT_BRANDING_CHANGED';

-- One customer's name and logo, printed on that customer's security report
-- in place of the MSP's (the MSP's name stays in the footer as "Prepared
-- by"). The same rules as 0120's ReportBranding: the logo is stored here
-- (never a URL, never fetched), a PNG or JPEG by its magic bytes, decoded in
-- full when it was uploaded (reports/pdf/logo.ts), at most 256 KB and 2000
-- pixels a side. One row per customer at most, deleted only with it.
CREATE TABLE "CustomerReportBranding" (
    "customerId" TEXT NOT NULL,
    "name" TEXT,
    "logo" BYTEA,
    "logoType" TEXT,
    "logoSha256" TEXT,
    "logoWidth" INTEGER,
    "logoHeight" INTEGER,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedById" TEXT,

    CONSTRAINT "CustomerReportBranding_pkey" PRIMARY KEY ("customerId"),
    CONSTRAINT "CustomerReportBranding_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

ALTER TABLE "CustomerReportBranding" ADD CONSTRAINT "CustomerReportBranding_name" CHECK (
  "name" IS NULL OR (char_length("name") BETWEEN 1 AND 80 AND "name" !~ '[[:cntrl:]]' AND "name" = btrim("name"))
);
ALTER TABLE "CustomerReportBranding" ADD CONSTRAINT "CustomerReportBranding_logo" CHECK (
  ("logo" IS NULL AND "logoType" IS NULL AND "logoSha256" IS NULL AND "logoWidth" IS NULL AND "logoHeight" IS NULL)
  OR (
    "logo" IS NOT NULL AND octet_length("logo") BETWEEN 1 AND 262144
    AND "logoType" IN ('image/png', 'image/jpeg')
    AND "logoSha256" ~ '^[0-9a-f]{64}$'
    AND "logoWidth" BETWEEN 1 AND 2000 AND "logoHeight" BETWEEN 1 AND 2000
  )
);

-- The row stays with its customer: it never moves to another customer, and
-- it is deleted only with the customer (the foreign key's cascade, after the
-- customer row is gone). Removing a name or a logo writes a null.
CREATE FUNCTION customer_report_branding_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW."customerId" IS DISTINCT FROM OLD."customerId" THEN
      RAISE EXCEPTION 'CustomerReportBranding: branding never moves to another customer' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RAISE EXCEPTION 'CustomerReportBranding: deleted only with its customer' USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER customer_report_branding_keep BEFORE UPDATE OR DELETE ON "CustomerReportBranding"
  FOR EACH ROW EXECUTE FUNCTION customer_report_branding_keep();

-- The attached file's format. Existing schedules keep what they attached:
-- the security report a PDF, every other report a CSV.
ALTER TABLE "ReportSchedule" ADD COLUMN "format" TEXT;
UPDATE "ReportSchedule" SET "format" = CASE WHEN "report" = 'security-summary' THEN 'pdf' ELSE 'csv' END;
ALTER TABLE "ReportSchedule" ALTER COLUMN "format" SET NOT NULL;

-- The Center's two exports join the schedulable reports (0120 named five),
-- the same list, in order, as SCHEDULABLE_REPORTS.
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_report";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_report" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'security-summary', 'security-findings', 'security-devices'));

-- Each report's formats, as SCHEDULE_FORMATS (reports/schedule-formats.ts).
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_format" CHECK (
  ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time') AND "format" = 'csv')
  OR ("report" = 'security-summary' AND "format" = 'pdf')
  OR ("report" IN ('security-findings', 'security-devices') AND "format" IN ('csv', 'json'))
);

-- A findings schedule's filters are the Center's closed filters and nothing
-- else (each value is checked against its list by the service).
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_findings_params" CHECK (
  "report" <> 'security-findings' OR ("params" - ARRAY['status', 'severity', 'category', 'controlId']) = '{}'::jsonb
);

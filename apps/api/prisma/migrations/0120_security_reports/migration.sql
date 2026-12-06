-- 0.131 (sec.reports, §123; docs/security-reports.md): the Security &
-- Compliance report as a PDF, the MSP branding printed on it, and the report
-- as a schedulable report.

-- A Platform Admin changed the branding (its name, or its logo).
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'REPORT_BRANDING_CHANGED';

-- The MSP's name and logo, printed in a report's header and nowhere else.
-- One row, never deleted. The logo is stored here (never a URL, never fetched):
-- a PNG or JPEG by its magic bytes, decoded in full when it was uploaded
-- (reports/pdf/logo.ts), at most 256 KB and 2000 pixels a side.
CREATE TABLE "ReportBranding" (
    "id" TEXT NOT NULL DEFAULT 'global',
    "name" TEXT,
    "logo" BYTEA,
    "logoType" TEXT,
    "logoSha256" TEXT,
    "logoWidth" INTEGER,
    "logoHeight" INTEGER,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedById" TEXT,

    CONSTRAINT "ReportBranding_pkey" PRIMARY KEY ("id")
);

ALTER TABLE "ReportBranding" ADD CONSTRAINT "ReportBranding_one_row" CHECK ("id" = 'global');
ALTER TABLE "ReportBranding" ADD CONSTRAINT "ReportBranding_name" CHECK (
  "name" IS NULL OR (char_length("name") BETWEEN 1 AND 80 AND "name" !~ '[[:cntrl:]]' AND "name" = btrim("name"))
);
ALTER TABLE "ReportBranding" ADD CONSTRAINT "ReportBranding_logo" CHECK (
  ("logo" IS NULL AND "logoType" IS NULL AND "logoSha256" IS NULL AND "logoWidth" IS NULL AND "logoHeight" IS NULL)
  OR (
    "logo" IS NOT NULL AND octet_length("logo") BETWEEN 1 AND 262144
    AND "logoType" IN ('image/png', 'image/jpeg')
    AND "logoSha256" ~ '^[0-9a-f]{64}$'
    AND "logoWidth" BETWEEN 1 AND 2000 AND "logoHeight" BETWEEN 1 AND 2000
  )
);

INSERT INTO "ReportBranding" ("id") VALUES ('global');

CREATE OR REPLACE FUNCTION report_branding_keep() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'ReportBranding is never deleted';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER report_branding_keep BEFORE DELETE ON "ReportBranding"
  FOR EACH ROW EXECUTE FUNCTION report_branding_keep();

-- The security report joins the schedulable reports (0054 named four).
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_report";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_report" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'security-summary'));

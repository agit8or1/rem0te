-- 0.284 (§291; rep.patch-compliance-history, rep.availability-history,
-- rep.period-summary): history that did not exist. Additive: two tables, their
-- CHECKs, and the report schedule CHECKs re-made with `period-summary`. No
-- backfill: a day before this migration was never observed, so it has no row
-- and every reader counts it as unknown.
--
-- EndpointPatchDaily: one row per computer per UTC day, written by the score
-- sweep beside EndpointScoreDaily. Unknown is never compliant: a row is
-- compliant only with a scan behind it (scanAt), and a stale or missing scan
-- is `unknown`.
--
-- EndpointAvailabilityDaily: per computer per UTC day, the minutes the
-- staleness sweep observed it online, agent silent or offline; coverage is the
-- minutes observed at all, never more than a day.
--
-- Both are kept 400 days (retention-policy.ts, the owner's security-history
-- decision of 2026-12-08), pruned by the retention sweep.

-- CreateTable
CREATE TABLE "EndpointPatchDaily" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "day" DATE NOT NULL,
    "state" TEXT NOT NULL,
    "detail" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "pendingCount" INTEGER,
    "pendingSecurity" INTEGER,
    "scanAt" TIMESTAMP(3),
    "scanAgeHours" REAL,
    "computedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EndpointPatchDaily_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EndpointAvailabilityDaily" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "day" DATE NOT NULL,
    "onlineMinutes" INTEGER NOT NULL DEFAULT 0,
    "agentSilentMinutes" INTEGER NOT NULL DEFAULT 0,
    "offlineMinutes" INTEGER NOT NULL DEFAULT 0,
    "coverageMinutes" INTEGER NOT NULL DEFAULT 0,
    "firstObservedAt" TIMESTAMP(3) NOT NULL,
    "lastObservedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EndpointAvailabilityDaily_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "EndpointPatchDaily_customerId_day_idx" ON "EndpointPatchDaily"("customerId", "day");

-- CreateIndex
CREATE INDEX "EndpointPatchDaily_day_idx" ON "EndpointPatchDaily"("day");

-- CreateIndex
CREATE UNIQUE INDEX "EndpointPatchDaily_endpointId_day_key" ON "EndpointPatchDaily"("endpointId", "day");

-- CreateIndex
CREATE INDEX "EndpointAvailabilityDaily_customerId_day_idx" ON "EndpointAvailabilityDaily"("customerId", "day");

-- CreateIndex
CREATE INDEX "EndpointAvailabilityDaily_day_idx" ON "EndpointAvailabilityDaily"("day");

-- CreateIndex
CREATE UNIQUE INDEX "EndpointAvailabilityDaily_endpointId_day_key" ON "EndpointAvailabilityDaily"("endpointId", "day");

-- AddForeignKey
ALTER TABLE "EndpointPatchDaily" ADD CONSTRAINT "EndpointPatchDaily_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EndpointAvailabilityDaily" ADD CONSTRAINT "EndpointAvailabilityDaily_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Unknown is never compliant (§291).
ALTER TABLE "EndpointPatchDaily" ADD CONSTRAINT "EndpointPatchDaily_state" CHECK ("state" IN ('compliant', 'not_compliant', 'unknown'));
ALTER TABLE "EndpointPatchDaily" ADD CONSTRAINT "EndpointPatchDaily_compliant_has_scan" CHECK ("state" <> 'compliant' OR ("scanAt" IS NOT NULL AND "pendingSecurity" = 0));
ALTER TABLE "EndpointPatchDaily" ADD CONSTRAINT "EndpointPatchDaily_counts" CHECK (("pendingCount" IS NULL OR "pendingCount" >= 0) AND ("pendingSecurity" IS NULL OR ("pendingSecurity" >= 0 AND ("pendingCount" IS NULL OR "pendingSecurity" <= "pendingCount"))));

-- Minutes add up, and a day has at most 1,440 of them (§291).
ALTER TABLE "EndpointAvailabilityDaily" ADD CONSTRAINT "EndpointAvailabilityDaily_minutes" CHECK (
  "onlineMinutes" >= 0 AND "agentSilentMinutes" >= 0 AND "offlineMinutes" >= 0
  AND "onlineMinutes" + "agentSilentMinutes" + "offlineMinutes" = "coverageMinutes"
  AND "coverageMinutes" <= 1440
);

-- The schedulable reports, the same list, in order, as SCHEDULABLE_REPORTS.
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_report";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_report" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'period-summary', 'security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices'));

-- Each report's formats, as SCHEDULE_FORMATS (reports/schedule-formats.ts).
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_format";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_format" CHECK (
  ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time') AND "format" = 'csv')
  OR ("report" = 'security-summary' AND "format" = 'pdf')
  OR ("report" IN ('security-findings', 'security-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-vulnerabilities', 'security-vulnerable-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-app-lifecycle', 'security-app-lifecycle-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-third-party', 'security-third-party-devices') AND "format" IN ('csv', 'json'))
  OR ("report" = 'period-summary' AND "format" = 'json')
);

-- A period summary is one customer's: never every customer, a tenant or a site, and no filter.
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_period_summary" CHECK (
  "report" <> 'period-summary' OR ("customerId" IS NOT NULL AND "siteId" IS NULL AND "reportTenantId" IS NULL AND "params" = '{}'::jsonb)
);

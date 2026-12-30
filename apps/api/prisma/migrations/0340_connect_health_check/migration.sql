-- 0.314 (connect.scheduled-health-rotation, §322): the scheduled connection
-- health check (CONNECTION_HEALTH.md §4). Additive: five nullable or defaulted
-- columns on the connection's sync state. nextHealthCheckAt is the
-- compare-and-set claim (one API process checks each connection per period);
-- the other four are what the console shows in the check's own row. No
-- backfill, no UPDATE, no DELETE.
ALTER TABLE "ConnectSyncState" ADD COLUMN "nextHealthCheckAt" TIMESTAMP(3);
ALTER TABLE "ConnectSyncState" ADD COLUMN "lastHealthCheckAt" TIMESTAMP(3);
ALTER TABLE "ConnectSyncState" ADD COLUMN "healthCheckResult" TEXT;
ALTER TABLE "ConnectSyncState" ADD COLUMN "healthCheckCode" TEXT;
ALTER TABLE "ConnectSyncState" ADD COLUMN "healthCheckFailures" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "ConnectSyncState" ADD CONSTRAINT "ConnectSyncState_healthCheckResult_check"
  CHECK ("healthCheckResult" IS NULL OR "healthCheckResult" IN ('passed', 'degraded', 'offline', 'blocked'));

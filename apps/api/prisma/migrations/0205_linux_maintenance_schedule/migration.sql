-- 0.260 (§262, pm.linux-schedule-policy, pm.linux-schedule-assignment,
-- pm.linux-schedule-sweep): Linux maintenance policies (separate scan,
-- download, install and reboot windows in an IANA zone), their assignments
-- by customer, site, tag, group and computer, and the runs the patch policy
-- sweep records. Plus a customer's own time zone. Additive: three tables, one
-- nullable column, six audit actions. No backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_POLICY_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_POLICY_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_POLICY_DELETED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_ASSIGNED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_UNASSIGNED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_MAINTENANCE_TIMEZONE_CHANGED';

ALTER TABLE "Customer" ADD COLUMN "timezone" TEXT;
ALTER TABLE "Customer" ADD CONSTRAINT "Customer_timezone_check" CHECK ("timezone" IS NULL OR "timezone" ~ '^[A-Za-z][A-Za-z0-9_+/-]{0,63}$');

CREATE TABLE "LinuxMaintenancePolicy" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "schedule" JSONB NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "createdById" TEXT NOT NULL,
    "updatedById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxMaintenancePolicy_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxMaintenancePolicy_name_check" CHECK (char_length("name") BETWEEN 1 AND 100),
    CONSTRAINT "LinuxMaintenancePolicy_schema_check" CHECK ("schedule"->>'schema' = 'rem0te-linux-maintenance/1'),
    CONSTRAINT "LinuxMaintenancePolicy_revision_check" CHECK ("revision" >= 1)
);
CREATE UNIQUE INDEX "LinuxMaintenancePolicy_customerId_name_key" ON "LinuxMaintenancePolicy"("customerId", "name");
CREATE INDEX "LinuxMaintenancePolicy_customerId_idx" ON "LinuxMaintenancePolicy"("customerId");
ALTER TABLE "LinuxMaintenancePolicy" ADD CONSTRAINT "LinuxMaintenancePolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxMaintenanceAssignment" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "policyId" TEXT,
    "targetKind" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "mode" TEXT NOT NULL,
    "priority" INTEGER,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxMaintenanceAssignment_pkey" PRIMARY KEY ("id"),
    -- Batch 12 adds 'cluster', 'node' and 'container' here, with their models.
    CONSTRAINT "LinuxMaintenanceAssignment_kind_check" CHECK ("targetKind" IN ('customer', 'site', 'tag', 'group', 'endpoint')),
    CONSTRAINT "LinuxMaintenanceAssignment_mode_check" CHECK (("mode" = 'assign' AND "policyId" IS NOT NULL) OR ("mode" = 'exclude' AND "policyId" IS NULL)),
    CONSTRAINT "LinuxMaintenanceAssignment_customer_self" CHECK ("targetKind" <> 'customer' OR "targetId" = "customerId"),
    CONSTRAINT "LinuxMaintenanceAssignment_priority_check" CHECK (("targetKind" IN ('group', 'tag') AND "priority" BETWEEN 1 AND 999) OR ("targetKind" NOT IN ('group', 'tag') AND "priority" IS NULL))
);
CREATE UNIQUE INDEX "LinuxMaintenanceAssignment_customerId_targetKind_targetId_key" ON "LinuxMaintenanceAssignment"("customerId", "targetKind", "targetId");
CREATE UNIQUE INDEX "LinuxMaintenanceAssignment_priority_unique" ON "LinuxMaintenanceAssignment"("customerId", "targetKind", "priority") WHERE "priority" IS NOT NULL;
CREATE INDEX "LinuxMaintenanceAssignment_policyId_idx" ON "LinuxMaintenanceAssignment"("policyId");
ALTER TABLE "LinuxMaintenanceAssignment" ADD CONSTRAINT "LinuxMaintenanceAssignment_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "LinuxMaintenanceAssignment" ADD CONSTRAINT "LinuxMaintenanceAssignment_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "LinuxMaintenancePolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxMaintenanceRun" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "policyId" TEXT NOT NULL,
    "siteId" TEXT,
    "phase" TEXT NOT NULL,
    "windowKey" TEXT NOT NULL,
    "windowStart" TIMESTAMP(3) NOT NULL,
    "windowEnd" TIMESTAMP(3) NOT NULL,
    "plannedAt" TIMESTAMP(3) NOT NULL,
    "status" TEXT NOT NULL,
    "attempt" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3),
    "catchUp" BOOLEAN NOT NULL DEFAULT false,
    "jobId" TEXT,
    "code" TEXT,
    "message" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxMaintenanceRun_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxMaintenanceRun_phase_check" CHECK ("phase" IN ('scan', 'download', 'install', 'reboot')),
    CONSTRAINT "LinuxMaintenanceRun_status_check" CHECK ("status" IN ('waiting', 'retry', 'dispatched', 'succeeded', 'failed', 'unavailable', 'missed')),
    CONSTRAINT "LinuxMaintenanceRun_window_check" CHECK ("windowEnd" > "windowStart"),
    -- The jittered start is inside the window it was planned for.
    CONSTRAINT "LinuxMaintenanceRun_planned_inside" CHECK ("catchUp" OR ("plannedAt" >= "windowStart" AND "plannedAt" < "windowEnd")),
    -- Only a scan is ever caught up after its window (it changes nothing).
    CONSTRAINT "LinuxMaintenanceRun_catchup_scan_only" CHECK (NOT "catchUp" OR "phase" = 'scan'),
    CONSTRAINT "LinuxMaintenanceRun_attempt_check" CHECK ("attempt" BETWEEN 0 AND 6)
);
CREATE UNIQUE INDEX "LinuxMaintenanceRun_endpointId_phase_windowKey_key" ON "LinuxMaintenanceRun"("endpointId", "phase", "windowKey");
CREATE INDEX "LinuxMaintenanceRun_policyId_phase_status_idx" ON "LinuxMaintenanceRun"("policyId", "phase", "status");
CREATE INDEX "LinuxMaintenanceRun_customerId_windowStart_idx" ON "LinuxMaintenanceRun"("customerId", "windowStart");
ALTER TABLE "LinuxMaintenanceRun" ADD CONSTRAINT "LinuxMaintenanceRun_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "LinuxMaintenanceRun" ADD CONSTRAINT "LinuxMaintenanceRun_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "LinuxMaintenancePolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE;

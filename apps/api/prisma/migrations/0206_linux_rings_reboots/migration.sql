-- 0.261 (§263, pm.linux-rings, pm.linux-reboot-policy, pm.linux-reboot,
-- pm.linux-reboot-verify, pm.linux-services-restart): Linux deployment rings
-- on the existing PatchDeployment (a platform column and the Linux ring
-- settings), each customer's Linux reboot policy, and Linux reboots from
-- request to the check after them. Additive: two columns with defaults that
-- keep every existing deployment exactly as it was ('windows', no settings),
-- two tables, ten audit actions. No backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_POLICY_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_DEFERRED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_ESCALATED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_SCHEDULED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_VERIFIED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_FAILED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_RECOVERED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_REBOOT_CHECK_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_SERVICES_RESTART_REQUESTED';

ALTER TABLE "PatchDeployment" ADD COLUMN "platform" TEXT NOT NULL DEFAULT 'windows';
ALTER TABLE "PatchDeployment" ADD COLUMN "linux" JSONB;
ALTER TABLE "PatchDeployment" ADD CONSTRAINT "PatchDeployment_platform_check" CHECK ("platform" IN ('windows', 'linux'));
ALTER TABLE "PatchDeployment" ADD CONSTRAINT "PatchDeployment_linux_settings_check" CHECK (("platform" = 'linux') = ("linux" IS NOT NULL));

CREATE TABLE "LinuxRebootPolicy" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "policy" JSONB NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxRebootPolicy_pkey" PRIMARY KEY ("customerId")
);
ALTER TABLE "LinuxRebootPolicy" ADD CONSTRAINT "LinuxRebootPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxReboot" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "jobId" TEXT,
    "basis" TEXT NOT NULL,
    "trigger" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "reason" TEXT,
    "requestedById" TEXT,
    "graceMinutes" INTEGER NOT NULL,
    "ignoreSessions" BOOLEAN NOT NULL DEFAULT false,
    "expectedKernel" TEXT,
    "requiredUnits" JSONB NOT NULL DEFAULT '[]',
    "rebootRequired" BOOLEAN,
    "kernelRunning" TEXT,
    "bootIdBefore" TEXT,
    "scheduledFor" TIMESTAMP(3),
    "returnDeadline" TIMESTAMP(3),
    "check" JSONB,
    "checkedAt" TIMESTAMP(3),
    "failures" JSONB NOT NULL DEFAULT '[]',
    "resolvedById" TEXT,
    "resolvedAt" TIMESTAMP(3),
    "resolveNote" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "LinuxReboot_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxReboot_basis_check" CHECK ("basis" IN ('required', 'authorized')),
    CONSTRAINT "LinuxReboot_trigger_check" CHECK ("trigger" IN ('person', 'schedule')),
    CONSTRAINT "LinuxReboot_state_check" CHECK ("state" IN ('requested', 'scheduled', 'verified', 'failed', 'recovered', 'deferred', 'escalated', 'refused', 'canceled')),
    CONSTRAINT "LinuxReboot_grace_check" CHECK ("graceMinutes" BETWEEN 1 AND 240),
    -- Unknown never reboots on its own: a reboot on the "required" basis was
    -- decided on a scan that said true.
    CONSTRAINT "LinuxReboot_required_basis_check" CHECK ("basis" <> 'required' OR "rebootRequired" IS TRUE),
    -- Automation (a schedule) only ever asks on the "required" basis.
    CONSTRAINT "LinuxReboot_schedule_basis_check" CHECK ("trigger" <> 'schedule' OR "basis" = 'required')
);
CREATE UNIQUE INDEX "LinuxReboot_jobId_key" ON "LinuxReboot"("jobId");
CREATE INDEX "LinuxReboot_endpointId_createdAt_idx" ON "LinuxReboot"("endpointId", "createdAt");
CREATE INDEX "LinuxReboot_customerId_state_idx" ON "LinuxReboot"("customerId", "state");
-- One reboot in flight per computer.
CREATE UNIQUE INDEX "LinuxReboot_one_in_flight" ON "LinuxReboot"("endpointId") WHERE "state" IN ('requested', 'scheduled');
ALTER TABLE "LinuxReboot" ADD CONSTRAINT "LinuxReboot_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

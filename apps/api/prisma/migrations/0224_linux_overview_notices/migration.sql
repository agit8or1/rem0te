-- 0.277 (§283, §284; pm.linux-dashboard, pm.linux-notices): when a Linux
-- computer's required reboot started (for "overdue"), and the Linux patching
-- notices. Additive: one nullable column, one table and two audit actions. No
-- backfill: a reboot already required has no start until the next scan, and
-- is never called overdue before then.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_NOTICE_OPENED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_NOTICE_RESOLVED';

ALTER TABLE "LinuxUpdateInventory" ADD COLUMN "rebootRequiredSince" TIMESTAMP(3);

CREATE TABLE "LinuxPatchNotice" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "subjectKey" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "detail" TEXT NOT NULL,
    "openedAt" TIMESTAMP(3) NOT NULL,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "resolvedAt" TIMESTAMP(3),
    "notifiedAt" TIMESTAMP(3),
    "notifyResult" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxPatchNotice_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxPatchNotice_kind_check" CHECK ("kind" IN ('rollout_halted', 'ring_halted', 'step_failed', 'backup_stale', 'reboot_overdue'))
);
CREATE UNIQUE INDEX "LinuxPatchNotice_customerId_kind_subjectKey_key" ON "LinuxPatchNotice"("customerId", "kind", "subjectKey");
CREATE INDEX "LinuxPatchNotice_customerId_resolvedAt_idx" ON "LinuxPatchNotice"("customerId", "resolvedAt");
ALTER TABLE "LinuxPatchNotice" ADD CONSTRAINT "LinuxPatchNotice_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

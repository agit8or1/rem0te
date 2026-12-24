-- 0.276 (§281, §282; pve.backup-prerequisites, pve.pre-patch-snapshot): a
-- Proxmox VE cluster's backup policy, and the snapshots Rem0te asked a node to
-- take before patching. Additive: one nullable column, one table and three
-- audit actions. No backfill, no UPDATE, no DELETE. There is no restore, and
-- no column or table records one.
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_BACKUP_POLICY_SET';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_SNAPSHOT_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_SNAPSHOT_RECORDED';

ALTER TABLE "PveCluster" ADD COLUMN "backupPolicy" JSONB;

CREATE TABLE "PveSnapshot" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "guestId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "takenAt" TIMESTAMP(3),
    "verified" BOOLEAN,
    "result" JSONB,
    "requestedById" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMP(3),
    CONSTRAINT "PveSnapshot_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PveSnapshot_kind_check" CHECK ("kind" IN ('qemu', 'lxc')),
    CONSTRAINT "PveSnapshot_status_check" CHECK ("status" IN ('requested', 'succeeded', 'failed', 'refused', 'canceled')),
    CONSTRAINT "PveSnapshot_name_check" CHECK ("name" ~ '^rem0te-g[1-9][0-9]{0,5}-[1-9][0-9]{0,5}$')
);
CREATE UNIQUE INDEX "PveSnapshot_jobId_key" ON "PveSnapshot"("jobId");
CREATE UNIQUE INDEX "PveSnapshot_guestId_name_key" ON "PveSnapshot"("guestId", "name");
CREATE INDEX "PveSnapshot_guestId_createdAt_idx" ON "PveSnapshot"("guestId", "createdAt");
-- One snapshot of a guest at a time.
CREATE UNIQUE INDEX "PveSnapshot_one_in_flight" ON "PveSnapshot"("guestId") WHERE "status" = 'requested';
ALTER TABLE "PveSnapshot" ADD CONSTRAINT "PveSnapshot_guestId_fkey" FOREIGN KEY ("guestId") REFERENCES "PveGuest"("id") ON DELETE CASCADE ON UPDATE CASCADE;

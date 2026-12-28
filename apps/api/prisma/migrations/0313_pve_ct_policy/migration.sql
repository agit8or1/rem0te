-- 0.311 (pm.pve-ct-approval-rules, §317): per-container approval rules and
-- maintenance windows for LXC Method B, for SCAN and PREVIEW only. A rule is
-- bound to one container identity: cluster, CTID and the container's own
-- creation time, so a new container under a reused CTID never inherits it.
-- It never asks for an install. Written only by ProxmoxService, audited.
CREATE TABLE "PveCtPolicy" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "clusterId" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "ctime" TEXT NOT NULL,
    "policy" JSONB NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "createdById" TEXT NOT NULL,
    "updatedById" TEXT NOT NULL,
    "scanKey" TEXT,
    "scanJobId" TEXT,
    "previewKey" TEXT,
    "previewJobId" TEXT,
    "lastCode" TEXT,
    "lastMessage" TEXT,
    "lastAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "PveCtPolicy_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PveCtPolicy_ctime_check" CHECK ("ctime" ~ '^[0-9]{1,12}$'),
    CONSTRAINT "PveCtPolicy_vmid_check" CHECK ("vmid" BETWEEN 100 AND 999999999)
);
CREATE UNIQUE INDEX "PveCtPolicy_clusterId_vmid_ctime_key" ON "PveCtPolicy"("clusterId", "vmid", "ctime");
CREATE INDEX "PveCtPolicy_customerId_idx" ON "PveCtPolicy"("customerId");
ALTER TABLE "PveCtPolicy" ADD CONSTRAINT "PveCtPolicy_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "PveCluster"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_CT_POLICY_SET';

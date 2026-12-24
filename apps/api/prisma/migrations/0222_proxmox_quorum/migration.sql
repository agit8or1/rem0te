-- 0.275 (§278, §279, §280; pve.discovery, pve.cluster-model, pve.rolling-maintenance,
-- pve.lxc-method-b, pve.ct-identity): Proxmox VE clusters, nodes and guests as
-- the Linux management worker's signed discovery shows them, rolling node
-- maintenance one node per cluster, and LXC Method B requests. Additive: five
-- tables and fourteen audit actions. No backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_DISCOVERY_RECORDED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_DISCOVERY_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_GUEST_MIGRATED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_GUEST_REPLACED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_GUEST_LINKED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_DISCOVER_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_CT_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_CT_SCAN_RECORDED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_STEP';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_HALTED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_RESUMED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_CANCELED';
ALTER TYPE "ActivityAction" ADD VALUE 'PVE_ROLLOUT_COMPLETED';

CREATE TABLE "PveCluster" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "standalone" BOOLEAN NOT NULL,
    "discovery" JSONB NOT NULL,
    "discoveredAt" TIMESTAMP(3) NOT NULL,
    "sourceEndpointId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "PveCluster_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "PveCluster_customerId_key_key" ON "PveCluster"("customerId", "key");
ALTER TABLE "PveCluster" ADD CONSTRAINT "PveCluster_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PveNode" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "clusterId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "endpointId" TEXT,
    "discoveredAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "PveNode_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "PveNode_endpointId_key" ON "PveNode"("endpointId");
CREATE UNIQUE INDEX "PveNode_clusterId_name_key" ON "PveNode"("clusterId", "name");
ALTER TABLE "PveNode" ADD CONSTRAINT "PveNode_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "PveCluster"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PveGuest" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "clusterId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "generation" INTEGER NOT NULL DEFAULT 1,
    "node" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "template" BOOLEAN NOT NULL DEFAULT false,
    "lock" TEXT,
    "haState" TEXT,
    "unprivileged" BOOLEAN,
    "ostype" TEXT,
    "uuid" TEXT,
    "ctime" TEXT,
    "hwaddrs" JSONB NOT NULL DEFAULT '[]',
    "fingerprint" TEXT,
    "linkedEndpointId" TEXT,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    "missingSince" TIMESTAMP(3),
    "movedFrom" TEXT,
    "movedAt" TIMESTAMP(3),
    "retiredAt" TIMESTAMP(3),
    "retiredReason" TEXT,
    "scan" JSONB,
    "scannedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "PveGuest_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PveGuest_kind_check" CHECK ("kind" IN ('qemu', 'lxc')),
    CONSTRAINT "PveGuest_vmid_check" CHECK ("vmid" BETWEEN 100 AND 999999999),
    CONSTRAINT "PveGuest_generation_check" CHECK ("generation" >= 1)
);
CREATE INDEX "PveGuest_clusterId_kind_vmid_idx" ON "PveGuest"("clusterId", "kind", "vmid");
CREATE INDEX "PveGuest_customerId_idx" ON "PveGuest"("customerId");
-- One live identity per VMID in a cluster: a reused VMID retires the old row first.
CREATE UNIQUE INDEX "PveGuest_one_live_per_vmid" ON "PveGuest"("clusterId", "kind", "vmid") WHERE "retiredAt" IS NULL;
ALTER TABLE "PveGuest" ADD CONSTRAINT "PveGuest_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "PveCluster"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PveRollout" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "clusterId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "policy" JSONB NOT NULL,
    "current" INTEGER NOT NULL DEFAULT 0,
    "step" TEXT NOT NULL DEFAULT 'enter',
    "stepState" TEXT NOT NULL DEFAULT 'waiting',
    "stepJobId" TEXT,
    "stepAt" TIMESTAMP(3),
    "holdReason" TEXT,
    "soakUntil" TIMESTAMP(3),
    "facts" JSONB NOT NULL DEFAULT '{}',
    "events" JSONB NOT NULL DEFAULT '[]',
    "haltCode" TEXT,
    "haltReason" TEXT,
    "haltedAt" TIMESTAMP(3),
    "requestedById" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "completedAt" TIMESTAMP(3),
    CONSTRAINT "PveRollout_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PveRollout_state_check" CHECK ("state" IN ('running', 'halted', 'completed', 'canceled')),
    CONSTRAINT "PveRollout_step_check" CHECK ("step" IN ('enter', 'install', 'reboot', 'exit', 'soak')),
    CONSTRAINT "PveRollout_stepState_check" CHECK ("stepState" IN ('waiting', 'requested'))
);
CREATE INDEX "PveRollout_customerId_state_idx" ON "PveRollout"("customerId", "state");
-- One node per cluster under maintenance: at most one running or halted rollout per cluster.
CREATE UNIQUE INDEX "PveRollout_one_active_per_cluster" ON "PveRollout"("clusterId") WHERE "state" IN ('running', 'halted');
ALTER TABLE "PveRollout" ADD CONSTRAINT "PveRollout_clusterId_fkey" FOREIGN KEY ("clusterId") REFERENCES "PveCluster"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PveCtTxn" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "guestId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "containerId" TEXT NOT NULL,
    "fingerprint" TEXT,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "manifest" JSONB,
    "manifestSha256" TEXT,
    "packages" JSONB NOT NULL DEFAULT '[]',
    "result" JSONB,
    "previewOfId" TEXT,
    "requestedById" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMP(3),
    CONSTRAINT "PveCtTxn_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PveCtTxn_kind_check" CHECK ("kind" IN ('scan', 'preview', 'verify', 'install', 'restart')),
    CONSTRAINT "PveCtTxn_status_check" CHECK ("status" IN ('requested', 'succeeded', 'failed', 'refused', 'canceled'))
);
CREATE UNIQUE INDEX "PveCtTxn_jobId_key" ON "PveCtTxn"("jobId");
CREATE INDEX "PveCtTxn_guestId_createdAt_idx" ON "PveCtTxn"("guestId", "createdAt");
-- One change in flight per container: an install or a restart.
CREATE UNIQUE INDEX "PveCtTxn_one_change_in_flight" ON "PveCtTxn"("guestId") WHERE "status" = 'requested' AND "kind" IN ('install', 'restart');
ALTER TABLE "PveCtTxn" ADD CONSTRAINT "PveCtTxn_guestId_fkey" FOREIGN KEY ("guestId") REFERENCES "PveGuest"("id") ON DELETE CASCADE ON UPDATE CASCADE;

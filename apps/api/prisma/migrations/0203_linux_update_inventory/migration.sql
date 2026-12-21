-- 0.258 (§260, pm.linux-update-inventory, pm.linux-approval-rules,
-- pm.linux-package-approvals): a per-computer Linux update inventory (from the
-- management worker's signed rem0te-linux-scan/1 statement, or mapped from the
-- read-only agent's UPDATE_SCAN), each customer's approval rules, and package
-- approvals bound to an exact version. Additive: four tables, nine audit
-- actions. No backfill, no UPDATE, no DELETE of existing rows.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_SCAN_KEY_PINNED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_SCAN_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_SCAN_KEY_FORGOTTEN';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_APPROVAL_RULES_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_UPDATE_APPROVAL_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_UPDATE_APPROVED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_UPDATE_DENIED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_UPDATE_DEFERRED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_UPDATE_APPROVAL_REVOKED';

CREATE TABLE "LinuxUpdateInventory" (
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "scannedAt" TIMESTAMP(3) NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "statementSha256" TEXT,
    "resultKey" TEXT,
    "keyIdentity" TEXT,
    "keyPinnedAt" TIMESTAMP(3),
    "bootId" TEXT,
    "uptimeSec" INTEGER,
    "os" JSONB,
    "arch" TEXT,
    "kernelRunning" TEXT,
    "kernelNewest" TEXT,
    "virt" JSONB,
    "proxmox" JSONB,
    "pmKind" TEXT,
    "pmVersion" TEXT,
    "pmCaps" JSONB,
    "securityCoverage" TEXT,
    "refreshAt" TIMESTAMP(3),
    "refreshOk" BOOLEAN,
    "refreshErrors" JSONB NOT NULL DEFAULT '[]',
    "holds" JSONB NOT NULL DEFAULT '[]',
    "rebootRequired" BOOLEAN,
    "rebootReason" TEXT,
    "rebootMechanism" TEXT,
    "restartServices" JSONB,
    "autoUpdaters" JSONB NOT NULL DEFAULT '[]',
    "health" JSONB,
    "errors" JSONB NOT NULL DEFAULT '[]',
    "scanOk" BOOLEAN NOT NULL,
    "updateCount" INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT "LinuxUpdateInventory_pkey" PRIMARY KEY ("endpointId"),
    CONSTRAINT "LinuxUpdateInventory_source_check" CHECK ("source" IN ('worker_signed', 'readonly_agent')),
    CONSTRAINT "LinuxUpdateInventory_coverage_check" CHECK ("securityCoverage" IS NULL OR "securityCoverage" IN ('full', 'partial', 'none')),
    -- The read-only agent never knows security: its inventory can never claim it.
    CONSTRAINT "LinuxUpdateInventory_readonly_unknown" CHECK ("source" <> 'readonly_agent' OR ("securityCoverage" IS NULL AND "resultKey" IS NULL AND "statementSha256" IS NULL)),
    -- A signed inventory names the key and the identity it was verified under.
    CONSTRAINT "LinuxUpdateInventory_signed_key" CHECK ("source" <> 'worker_signed' OR ("resultKey" IS NOT NULL AND "keyIdentity" ~ '^[0-9a-f]{64}$' AND "statementSha256" ~ '^[0-9a-f]{64}$')),
    CONSTRAINT "LinuxUpdateInventory_count_check" CHECK ("updateCount" >= 0)
);
CREATE INDEX "LinuxUpdateInventory_customerId_idx" ON "LinuxUpdateInventory"("customerId");
ALTER TABLE "LinuxUpdateInventory" ADD CONSTRAINT "LinuxUpdateInventory_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxPackageUpdate" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "arch" TEXT NOT NULL,
    "installed" TEXT,
    "candidate" TEXT NOT NULL,
    "repo" TEXT NOT NULL,
    "origin" TEXT,
    "sizeBytes" BIGINT,
    "security" BOOLEAN,
    "severity" TEXT,
    "cves" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "advisories" JSONB NOT NULL DEFAULT '[]',
    "kernel" BOOLEAN NOT NULL DEFAULT false,
    "essential" BOOLEAN NOT NULL DEFAULT false,
    "held" BOOLEAN NOT NULL DEFAULT false,
    "protected" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL,
    "lastSeenAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "LinuxPackageUpdate_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxPackageUpdate_source_check" CHECK ("source" IN ('worker_signed', 'readonly_agent')),
    CONSTRAINT "LinuxPackageUpdate_severity_check" CHECK ("severity" IS NULL OR "severity" IN ('critical', 'important', 'moderate', 'low', 'none')),
    -- The read-only agent never knows security or severity.
    CONSTRAINT "LinuxPackageUpdate_readonly_unknown" CHECK ("source" <> 'readonly_agent' OR ("security" IS NULL AND "severity" IS NULL)),
    CONSTRAINT "LinuxPackageUpdate_size_check" CHECK ("sizeBytes" IS NULL OR "sizeBytes" >= 0)
);
CREATE UNIQUE INDEX "LinuxPackageUpdate_endpointId_name_arch_key" ON "LinuxPackageUpdate"("endpointId", "name", "arch");
CREATE INDEX "LinuxPackageUpdate_customerId_idx" ON "LinuxPackageUpdate"("customerId");
ALTER TABLE "LinuxPackageUpdate" ADD CONSTRAINT "LinuxPackageUpdate_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxApprovalRuleSet" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "rules" JSONB NOT NULL,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxApprovalRuleSet_pkey" PRIMARY KEY ("customerId"),
    CONSTRAINT "LinuxApprovalRuleSet_revision_check" CHECK ("revision" >= 1)
);
ALTER TABLE "LinuxApprovalRuleSet" ADD CONSTRAINT "LinuxApprovalRuleSet_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LinuxPackageApproval" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "arch" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "repo" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "requestedById" TEXT,
    "requestedAt" TIMESTAMP(3),
    "requestReason" TEXT,
    "decidedById" TEXT,
    "decidedAt" TIMESTAMP(3),
    "reason" TEXT,
    "deferUntil" TIMESTAMP(3),
    "expiresAt" TIMESTAMP(3),
    "endedById" TEXT,
    "endedAt" TIMESTAMP(3),
    "endReason" TEXT,
    "bulkId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LinuxPackageApproval_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxPackageApproval_kind_check" CHECK ("kind" IN ('package', 'kernel')),
    CONSTRAINT "LinuxPackageApproval_status_check" CHECK ("status" IN ('requested', 'approved', 'denied', 'deferred', 'revoked', 'lapsed')),
    -- No self-approval: an approval names a request by someone else, a decider and an expiry.
    CONSTRAINT "LinuxPackageApproval_no_self_approval" CHECK ("status" <> 'approved' OR ("requestedById" IS NOT NULL AND "decidedById" IS NOT NULL AND "requestedById" <> "decidedById" AND "expiresAt" IS NOT NULL AND "decidedAt" IS NOT NULL)),
    CONSTRAINT "LinuxPackageApproval_denied_reason" CHECK ("status" <> 'denied' OR ("decidedById" IS NOT NULL AND "reason" IS NOT NULL)),
    CONSTRAINT "LinuxPackageApproval_deferred_until" CHECK ("status" <> 'deferred' OR ("decidedById" IS NOT NULL AND "reason" IS NOT NULL AND "deferUntil" IS NOT NULL)),
    CONSTRAINT "LinuxPackageApproval_requested_by" CHECK ("status" <> 'requested' OR ("requestedById" IS NOT NULL AND "requestedAt" IS NOT NULL))
);
-- At most one record in force per package version on a computer.
CREATE UNIQUE INDEX "LinuxPackageApproval_one_open" ON "LinuxPackageApproval"("endpointId", "name", "arch", "version") WHERE "status" IN ('requested', 'approved', 'denied', 'deferred');
CREATE INDEX "LinuxPackageApproval_endpointId_name_arch_idx" ON "LinuxPackageApproval"("endpointId", "name", "arch");
CREATE INDEX "LinuxPackageApproval_customerId_status_idx" ON "LinuxPackageApproval"("customerId", "status");
ALTER TABLE "LinuxPackageApproval" ADD CONSTRAINT "LinuxPackageApproval_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

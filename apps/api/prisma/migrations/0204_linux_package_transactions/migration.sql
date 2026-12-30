-- 0.259 (§261, pm.linux-package-actions, pm.linux-install-history): the Linux
-- management worker's package actions as transactions. One row per signed
-- plan (scan, refresh, preview, verify, download, install), with what was
-- asked, the exact manifest an install or download carries, and the device's
-- result; one item row per package for the installation history. Additive:
-- two tables, two audit actions. No backfill, no UPDATE, no DELETE of existing rows.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_PACKAGES_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_PACKAGES_RESULT';

CREATE TABLE "LinuxPackageTxn" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "reason" TEXT,
    "detail" TEXT,
    "requestedById" TEXT,
    "requestReason" TEXT NOT NULL,
    "previewOfId" TEXT,
    "downloadOnly" BOOLEAN NOT NULL DEFAULT false,
    "manifestSha256" TEXT,
    "manifest" JSONB,
    "packages" JSONB NOT NULL,
    "downloadBytes" BIGINT,
    "kernel" BOOLEAN NOT NULL DEFAULT false,
    "result" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "LinuxPackageTxn_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxPackageTxn_kind_check" CHECK ("kind" IN ('scan', 'refresh', 'preview', 'verify', 'download', 'install')),
    CONSTRAINT "LinuxPackageTxn_status_check" CHECK ("status" IN ('requested', 'succeeded', 'failed', 'refused', 'uncertain', 'not_executed', 'unknown', 'canceled')),
    -- A download or an install always carries the exact manifest it was approved with.
    CONSTRAINT "LinuxPackageTxn_manifest_bound" CHECK ("kind" NOT IN ('download', 'install') OR ("manifestSha256" IS NOT NULL AND "manifest" IS NOT NULL AND "previewOfId" IS NOT NULL)),
    CONSTRAINT "LinuxPackageTxn_sha_shape" CHECK ("manifestSha256" IS NULL OR "manifestSha256" ~ '^[0-9a-f]{64}$')
);

CREATE TABLE "LinuxPackageTxnItem" (
    "id" TEXT NOT NULL,
    "txnId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "arch" TEXT NOT NULL,
    "op" TEXT NOT NULL,
    "fromVersion" TEXT,
    "toVersion" TEXT NOT NULL,
    "outcome" TEXT NOT NULL,
    "installedAfter" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LinuxPackageTxnItem_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LinuxPackageTxnItem_op_check" CHECK ("op" IN ('upgrade', 'install', 'verify')),
    CONSTRAINT "LinuxPackageTxnItem_outcome_check" CHECK ("outcome" IN ('planned', 'installed', 'not_installed', 'unverified', 'downloaded', 'verified', 'not_verified'))
);

CREATE UNIQUE INDEX "LinuxPackageTxn_jobId_key" ON "LinuxPackageTxn"("jobId");
-- Idempotency: one waiting download or install per device and manifest.
CREATE UNIQUE INDEX "LinuxPackageTxn_one_waiting_manifest" ON "LinuxPackageTxn"("endpointId", "kind", "manifestSha256") WHERE "status" = 'requested' AND "kind" IN ('download', 'install');
CREATE INDEX "LinuxPackageTxn_endpointId_createdAt_idx" ON "LinuxPackageTxn"("endpointId", "createdAt");
CREATE INDEX "LinuxPackageTxn_customerId_createdAt_idx" ON "LinuxPackageTxn"("customerId", "createdAt");
CREATE INDEX "LinuxPackageTxn_endpointId_kind_manifestSha256_idx" ON "LinuxPackageTxn"("endpointId", "kind", "manifestSha256");
CREATE INDEX "LinuxPackageTxnItem_endpointId_name_createdAt_idx" ON "LinuxPackageTxnItem"("endpointId", "name", "createdAt");
CREATE INDEX "LinuxPackageTxnItem_txnId_idx" ON "LinuxPackageTxnItem"("txnId");
ALTER TABLE "LinuxPackageTxn" ADD CONSTRAINT "LinuxPackageTxn_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "LinuxPackageTxnItem" ADD CONSTRAINT "LinuxPackageTxnItem_txnId_fkey" FOREIGN KEY ("txnId") REFERENCES "LinuxPackageTxn"("id") ON DELETE CASCADE ON UPDATE CASCADE;

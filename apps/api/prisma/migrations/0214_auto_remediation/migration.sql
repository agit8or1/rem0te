-- 0.266 (§269, au.remediation): automatic remediation. A customer's switch
-- (off by default: no row is off), remediation rules (the signed document
-- and the portal's mirror of its status on the approval signer), and every
-- attempt (dry run, skip, run and its outcome). Additive: three tables, one
-- enum, eight audit actions. No backfill, no UPDATE, no DELETE.
-- CreateEnum
CREATE TYPE "AutoRemediationRuleStatus" AS ENUM ('AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'REVOKED', 'EXPIRED');

ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_SETTING_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_RULE_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_RULE_UPDATED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_RULE_REVOKED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_TRIGGERED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_SKIPPED';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_OUTCOME';
ALTER TYPE "ActivityAction" ADD VALUE 'AUTO_REMEDIATION_ESCALATED';

-- CreateTable
CREATE TABLE "AutoRemediationSetting" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AutoRemediationSetting_pkey" PRIMARY KEY ("customerId")
);

-- CreateTable
CREATE TABLE "AutoRemediationRule" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "taskKind" TEXT NOT NULL,
    "monitorKey" TEXT,
    "document" JSONB NOT NULL,
    "digest" TEXT NOT NULL,
    "status" "AutoRemediationRuleStatus" NOT NULL DEFAULT 'AWAITING_APPROVAL',
    "mode" TEXT NOT NULL DEFAULT 'dry_run',
    "direct" BOOLEAN NOT NULL DEFAULT false,
    "approvalUrl" TEXT NOT NULL,
    "approvals" JSONB,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdById" TEXT NOT NULL,
    "revokedAt" TIMESTAMP(3),
    "revokedById" TEXT,
    "revokeReason" TEXT,
    "signerRevokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AutoRemediationRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AutoRemediationAttempt" (
    "id" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "alertId" TEXT NOT NULL,
    "attempt" INTEGER NOT NULL,
    "state" TEXT NOT NULL,
    "code" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "jobId" TEXT,
    "resultAt" TIMESTAMP(3),
    "verifyBy" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),
    "seen" INTEGER NOT NULL DEFAULT 1,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AutoRemediationAttempt_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AutoRemediationRule_customerId_status_idx" ON "AutoRemediationRule"("customerId", "status");

-- CreateIndex
CREATE INDEX "AutoRemediationRule_status_idx" ON "AutoRemediationRule"("status");

-- CreateIndex
CREATE UNIQUE INDEX "AutoRemediationAttempt_jobId_key" ON "AutoRemediationAttempt"("jobId");

-- CreateIndex
CREATE INDEX "AutoRemediationAttempt_alertId_createdAt_idx" ON "AutoRemediationAttempt"("alertId", "createdAt");

-- CreateIndex
CREATE INDEX "AutoRemediationAttempt_ruleId_endpointId_createdAt_idx" ON "AutoRemediationAttempt"("ruleId", "endpointId", "createdAt");

-- CreateIndex
CREATE INDEX "AutoRemediationAttempt_state_idx" ON "AutoRemediationAttempt"("state");

-- AddForeignKey
ALTER TABLE "AutoRemediationSetting" ADD CONSTRAINT "AutoRemediationSetting_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AutoRemediationRule" ADD CONSTRAINT "AutoRemediationRule_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AutoRemediationAttempt" ADD CONSTRAINT "AutoRemediationAttempt_ruleId_fkey" FOREIGN KEY ("ruleId") REFERENCES "AutoRemediationRule"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AutoRemediationAttempt" ADD CONSTRAINT "AutoRemediationAttempt_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "MonitorAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- One run per (rule, alert, attempt number): two sweepers cannot both ask for attempt 2.
CREATE UNIQUE INDEX "AutoRemediationAttempt_one_run" ON "AutoRemediationAttempt"("ruleId", "alertId", "attempt") WHERE "attempt" > 0;
-- One note per (rule, alert, reason) for dry runs and skips; a repeat counts in "seen".
CREATE UNIQUE INDEX "AutoRemediationAttempt_one_note" ON "AutoRemediationAttempt"("ruleId", "alertId", "code") WHERE "attempt" = 0;
ALTER TABLE "AutoRemediationRule" ADD CONSTRAINT "AutoRemediationRule_mode_check" CHECK ("mode" IN ('dry_run', 'live'));
ALTER TABLE "AutoRemediationAttempt" ADD CONSTRAINT "AutoRemediationAttempt_state_check" CHECK ("state" IN ('dry_run', 'skipped', 'refused', 'running', 'verifying', 'cleared', 'not_cleared', 'failed', 'escalated'));
-- A note (dry run, skip, refusal, escalation) is attempt 0; a run is 1, 2, … and carries its plan.
ALTER TABLE "AutoRemediationAttempt" ADD CONSTRAINT "AutoRemediationAttempt_note_check" CHECK (("attempt" = 0) = ("state" IN ('dry_run', 'skipped', 'refused', 'escalated')));
ALTER TABLE "AutoRemediationAttempt" ADD CONSTRAINT "AutoRemediationAttempt_run_job_check" CHECK ("attempt" = 0 OR "jobId" IS NOT NULL);

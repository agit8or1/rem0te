-- 0.280 (§287, au.recovery-verification): whether the alert a ClientSt0r
-- proposal or fix was raised for actually cleared after the plan succeeded,
-- by the monitor's next evaluation of that alert on the same computer.
-- Local only: nothing here is in a ticket-rmm-v1 response or event.
-- Additive: five nullable columns on ActionJob, one index and one audit
-- action. No backfill, no UPDATE, no DELETE of existing rows; a plan made
-- before this migration has no verdict and is never looked at.

ALTER TYPE "ActivityAction" ADD VALUE 'ACTION_RECOVERY_VERIFIED';

ALTER TABLE "ActionJob" ADD COLUMN "recoveryAlertId" TEXT,
ADD COLUMN "recoveryVerification" TEXT,
ADD COLUMN "recoveryReason" TEXT,
ADD COLUMN "recoveryVerifyBy" TIMESTAMP(3),
ADD COLUMN "recoveryCheckedAt" TIMESTAMP(3);

-- The verdict is one of four words, and a reason is a short code.
ALTER TABLE "ActionJob" ADD CONSTRAINT "ActionJob_recoveryVerification_check"
  CHECK ("recoveryVerification" IS NULL OR "recoveryVerification" IN ('pending', 'verified', 'unresolved', 'unavailable'));
ALTER TABLE "ActionJob" ADD CONSTRAINT "ActionJob_recoveryReason_check"
  CHECK ("recoveryReason" IS NULL OR "recoveryReason" ~ '^[a-z_]{3,40}$');

-- CreateIndex
CREATE INDEX "ActionJob_recoveryVerification_recoveryCheckedAt_idx" ON "ActionJob"("recoveryVerification", "recoveryCheckedAt");
